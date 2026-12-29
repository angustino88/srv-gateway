"""Who is calling: clients (devices and services) and operators."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from ..core import metrics
from ..core.crypto import hash_secret, new_secret, same_digest, verify_password
from ..core.errors import Conflict, Forbidden, GatewayError, InvalidRequest, NotFound, Unauthenticated
from ..core.tokens import AUDIENCE_ACCESS, AUDIENCE_OPERATOR, TokenSigner
from ..db.models import App, Client, EnrollmentToken, Operator, OtpChallenge, RefreshToken, utcnow
from ..db.session import Database
from ..services import limits
from ..services.audit import record
from ..services.limits import Limiter
from ..settings import Settings
from .scopes import has_role

log = structlog.get_logger(__name__)

CLIENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@$-]{0,127}")
_BAD_CREDENTIALS = "Invalid credentials"


@dataclass(frozen=True)
class Principal:
    """An authenticated client."""

    client_id: uuid.UUID
    name: str
    app_id: uuid.UUID
    app: str
    kind: str
    scopes: frozenset[str]
    channel: str
    epoch: int

    @property
    def actor(self) -> str:
        return f"client:{self.app}/{self.name}"

    def require(self, scope: str) -> None:
        if scope not in self.scopes:
            raise Forbidden(f"This client needs the scope {scope}.", code="insufficient_scope")


@dataclass(frozen=True)
class OperatorPrincipal:
    username: str
    role: str

    @property
    def actor(self) -> str:
        return f"operator:{self.username}"

    def require(self, role: str) -> None:
        if not has_role(self.role, role):
            raise Forbidden(f"This action needs the role {role}.", code="insufficient_role")


@dataclass(frozen=True)
class TokenPair:
    client: str
    access: str
    refresh: str
    expires_in: int
    scopes: list[str]


def effective_scopes(app: App, client: Client) -> list[str]:
    """A client without its own secret only gets what the application grants to anyone on its network."""
    return list(client.scopes if client.secret_hash else app.passwordless_scopes)


def _in_networks(address: str | None, networks: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in ipaddress.ip_network(network, strict=False) for network in networks)


async def get_app(session: AsyncSession, slug: str, *, with_package: bool = False) -> App:
    query = select(App).where(App.slug == slug)
    if with_package:
        query = query.options(joinedload(App.package))
    app = await session.scalar(query)
    if app is None or not app.enabled:
        raise NotFound(f"There is no application {slug!r}.", code="app_not_found")
    return app


class IdentityService:
    def __init__(self, db: Database, signer: TokenSigner, limiter: Limiter, settings: Settings) -> None:
        self._db = db
        self._signer = signer
        self._limiter = limiter
        self._settings = settings

    # ---------------------------------------------------------------- clients

    async def sign_in(self, app_slug: str, name: str, secret: str | None, ip: str | None) -> TokenPair:
        """Exchange a client's name and secret for tokens.

        Without a secret this only works for applications that allow it, from their networks, and for
        clients that never had a secret.
        """
        await self._limiter.hit(limits.SIGN_IN_BY_ADDRESS, ip or "unknown")
        await self._limiter.hit(limits.SIGN_IN_BY_CLIENT, app_slug, name[:128], ip or "unknown")
        method = "secret" if secret else "passwordless"
        try:
            async with self._db.transaction() as session:
                app = await get_app(session, app_slug)
                client = await self._find_client(session, app, name)
                if secret:
                    if client is None or not client.secret_hash:
                        raise Unauthenticated(_BAD_CREDENTIALS, code="invalid_credentials")
                    if not same_digest(client.secret_hash, hash_secret(secret)):
                        raise Unauthenticated(_BAD_CREDENTIALS, code="invalid_credentials")
                else:
                    self._check_passwordless(app, client, ip)
                    client = client or await self._register(session, app, name)
                if not client.enabled:
                    raise Unauthenticated("This client is disabled.", code="client_disabled")
                pair = self._issue(session, app, client, uuid.uuid7(), ip)
        except NotFound:
            raise  # not counted: the label would hold an arbitrary application name
        except GatewayError as exc:
            metrics.SIGN_INS.labels(app_slug, method, exc.code).inc()
            log.warning("sign_in_refused", app=app_slug, client=name[:128], reason=exc.code)
            raise
        metrics.SIGN_INS.labels(app_slug, method, "ok").inc()
        return pair

    async def refresh(self, app_slug: str, token: str, ip: str | None) -> TokenPair:
        """Exchange a refresh token for new tokens. Each refresh token works once.

        Presenting a used token again means two parties hold it, so the whole sign-in is revoked.
        """
        await self._limiter.hit(limits.SIGN_IN_BY_ADDRESS, ip or "unknown")
        now = utcnow()
        invalid = Unauthenticated("Token is invalid or expired", code="refresh_token_invalid")
        async with self._db.transaction() as session:
            stored = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_secret(token)))
            if stored is None or stored.expires_at <= now:
                raise invalid
            client = await session.scalar(
                select(Client).where(Client.id == stored.client_id).options(joinedload(Client.app))
            )
            if client is None or client.app.slug != app_slug or not client.enabled or not client.app.enabled:
                raise invalid
            if not client.secret_hash:
                self._check_passwordless(client.app, client, ip)

            claimed: CursorResult[Any] = await session.execute(  # type: ignore[assignment]
                update(RefreshToken)
                .where(RefreshToken.id == stored.id, RefreshToken.used_at.is_(None))
                .values(used_at=now)
                .execution_options(synchronize_session=False)
            )
            reused = False
            if claimed.rowcount == 0:
                await session.refresh(stored)
                grace = timedelta(seconds=self._settings.refresh_reuse_grace)
                reused = stored.used_at is None or now - stored.used_at > grace
            if reused:
                await session.execute(delete(RefreshToken).where(RefreshToken.client_id == client.id))
                client.token_epoch += 1
                record(session, "system", "refresh_token.reused", app=app_slug, target=client.name)
            else:
                pair = self._issue(session, client.app, client, stored.family_id, ip)
        if reused:  # raised after the commit, so the revocation is kept
            log.warning("refresh_token_reused", app=app_slug, client=client.name)
            raise invalid
        return pair

    async def enroll(self, app_slug: str, token: str, name: str, ip: str | None) -> tuple[Client, str]:
        """Give a device its own secret in exchange for an enrollment token. Returns the secret once."""
        await self._limiter.hit(limits.SIGN_IN_BY_ADDRESS, ip or "unknown")
        now = utcnow()
        async with self._db.transaction() as session:
            app = await get_app(session, app_slug)
            client = await self._find_client(session, app, name)
            grant = await session.scalar(
                select(EnrollmentToken).where(
                    EnrollmentToken.app_id == app.id, EnrollmentToken.token_hash == hash_secret(token)
                )
            )
            invalid = Unauthenticated("The enrollment token is not valid.", code="enrollment_token_invalid")
            if grant is None:
                raise invalid
            # The conditions are part of the update, so parallel enrollments cannot exceed max_uses.
            claimed: CursorResult[Any] = await session.execute(  # type: ignore[assignment]
                update(EnrollmentToken)
                .where(
                    EnrollmentToken.id == grant.id,
                    EnrollmentToken.uses < EnrollmentToken.max_uses,
                    EnrollmentToken.expires_at > now,
                    EnrollmentToken.revoked_at.is_(None),
                )
                .values(uses=EnrollmentToken.uses + 1)
                .execution_options(synchronize_session=False)
            )
            if claimed.rowcount == 0:
                raise invalid
            if client is None:
                client = await self._register(session, app, name, channel=grant.channel)
            elif client.secret_hash:
                raise Conflict(
                    "This client already has a secret. An operator can reset it.", code="client_already_enrolled"
                )
            elif not client.enabled:
                raise Forbidden("This client is disabled.", code="client_disabled")
            secret = await assign_secret(session, client)
            client.scopes = list(grant.scopes)
            client.last_ip, client.last_seen_at = ip, now
            record(
                session,
                f"client:{app_slug}/{name}",
                "client.enrolled",
                app=app_slug,
                target=name,
                detail={"enrollment_token": str(grant.id)},
            )
        return client, secret

    async def authenticate(self, token: str) -> Principal:
        """Validate an access token against the current state of its client.

        Scopes, the enabled flags and the epoch come from the database rather than the token, so an
        operator's change applies to the next request.
        """
        claims = self._signer.verify(token, AUDIENCE_ACCESS)
        return await self.load_principal(claims["sub"], claims.get("epoch"))

    async def load_principal(self, client_id: str, epoch: int | None) -> Principal:
        async with self._db.sessions() as session:
            client = await session.scalar(
                select(Client).where(Client.id == uuid.UUID(client_id)).options(joinedload(Client.app))
            )
        if (
            client is None
            or not client.enabled
            or not client.app.enabled
            or client.token_epoch != epoch
            or not (client.secret_hash or client.app.allow_passwordless)
        ):
            raise Unauthenticated("The token has been revoked.", code="token_revoked")
        return Principal(
            client_id=client.id,
            name=client.name,
            app_id=client.app_id,
            app=client.app.slug,
            kind=client.kind,
            scopes=frozenset(effective_scopes(client.app, client)),
            channel=client.channel,
            epoch=client.token_epoch,
        )

    @staticmethod
    def _check_passwordless(app: App, client: Client | None, ip: str | None) -> None:
        if not app.allow_passwordless or (client is not None and client.secret_hash):
            raise Unauthenticated(_BAD_CREDENTIALS, code="secret_required")
        if not _in_networks(ip, app.passwordless_networks):
            raise Unauthenticated(_BAD_CREDENTIALS, code="network_not_allowed")

    @staticmethod
    async def _find_client(session: AsyncSession, app: App, name: str) -> Client | None:
        if not CLIENT_NAME.fullmatch(name):
            raise InvalidRequest("The client name has unsupported characters or length.", code="invalid_name")
        return await session.scalar(select(Client).where(Client.app_id == app.id, Client.name == name))

    @staticmethod
    async def _register(session: AsyncSession, app: App, name: str, channel: str = "stable") -> Client:
        client = Client(app_id=app.id, name=name, channel=channel, scopes=[], token_epoch=0, secret_hash="")
        try:
            async with session.begin_nested():
                session.add(client)
        except IntegrityError:  # the same device signed in twice at once
            existing = await session.scalar(select(Client).where(Client.app_id == app.id, Client.name == name))
            if existing is None:
                raise
            return existing
        return client

    def _issue(
        self, session: AsyncSession, app: App, client: Client, family_id: uuid.UUID, ip: str | None
    ) -> TokenPair:
        now = utcnow()
        refresh = new_secret("gwr")
        session.add(
            RefreshToken(
                client_id=client.id,
                family_id=family_id,
                token_hash=hash_secret(refresh),
                expires_at=now + timedelta(seconds=self._settings.refresh_token_ttl),
            )
        )
        client.last_ip, client.last_seen_at = ip, now
        scopes = effective_scopes(app, client)
        ttl = self._settings.access_token_ttl
        access = self._signer.issue(
            AUDIENCE_ACCESS,
            str(client.id),
            ttl,
            {
                "app": app.slug,
                "name": client.name,
                "kind": client.kind,
                "scope": " ".join(scopes),
                "epoch": client.token_epoch,
            },
        )
        return TokenPair(client.name, access, refresh, ttl, scopes)

    # ---------------------------------------------------------------- operators

    async def operator_sign_in(self, username: str, password: str, ip: str | None) -> tuple[str, OperatorPrincipal]:
        await self._limiter.hit(limits.OPERATOR_BY_ADDRESS, ip or "unknown")
        await self._limiter.hit(limits.OPERATOR_BY_NAME, username[:64], ip or "unknown")
        async with self._db.sessions() as session:
            operator = await session.scalar(select(Operator).where(Operator.username == username))
        stored = operator.password_hash if operator else None
        valid = await asyncio.to_thread(verify_password, stored, password)
        async with self._db.transaction() as session:
            if operator is None or not valid or not operator.enabled:
                record(session, f"operator:{username[:64]}", "operator.sign_in_failed")
            else:
                await session.execute(update(Operator).where(Operator.id == operator.id).values(last_login_at=utcnow()))
                record(session, f"operator:{username}", "operator.signed_in")
        if operator is None or not valid or not operator.enabled:
            metrics.SIGN_INS.labels("-", "operator", "invalid_credentials").inc()
            raise Unauthenticated(_BAD_CREDENTIALS, code="invalid_credentials")
        metrics.SIGN_INS.labels("-", "operator", "ok").inc()
        token = self._signer.issue(
            AUDIENCE_OPERATOR, str(operator.id), self._settings.operator_token_ttl, {"epoch": operator.token_epoch}
        )
        return token, OperatorPrincipal(operator.username, operator.role)

    async def authenticate_operator(self, token: str) -> OperatorPrincipal:
        claims = self._signer.verify(token, AUDIENCE_OPERATOR)
        async with self._db.sessions() as session:
            operator = await session.get(Operator, uuid.UUID(claims["sub"]))
        if operator is None or not operator.enabled or operator.token_epoch != claims.get("epoch"):
            raise Unauthenticated("The session has ended.", code="token_revoked")
        return OperatorPrincipal(operator.username, operator.role)

    # ---------------------------------------------------------------- maintenance

    async def delete_expired(self) -> int:
        """Remove expired refresh tokens and passcodes. Safe to run on every replica."""
        now = utcnow()
        removed = 0
        async with self._db.transaction() as session:
            for statement in (
                delete(RefreshToken).where(RefreshToken.expires_at < now),
                delete(OtpChallenge).where(OtpChallenge.expires_at < now - timedelta(days=1)),
            ):
                result: CursorResult[Any] = await session.execute(statement)  # type: ignore[assignment]
                removed += result.rowcount
        return removed


async def revoke_tokens(session: AsyncSession, client: Client) -> None:
    """End every session of a client: access tokens at once, refresh tokens for good."""
    client.token_epoch += 1
    await session.execute(delete(RefreshToken).where(RefreshToken.client_id == client.id))


async def assign_secret(session: AsyncSession, client: Client) -> str:
    """Set a new secret and end the sessions that used the old one (or none)."""
    secret = new_secret("gws")
    client.secret_hash = hash_secret(secret)
    await revoke_tokens(session, client)
    return secret
