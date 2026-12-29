"""Changes operators make. Shared by the admin API and the command line, so both validate and audit alike."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr, model_validator
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from ..core.crypto import SecretBox, hash_password, hash_secret, new_secret
from ..core.errors import Conflict, InvalidRequest, NotFound
from ..core.versioning import Version
from ..db.models import App, Channel, Client, EnrollmentToken, Operator, PackageSource, utcnow
from ..identity.scopes import DEFAULT, validate_scopes
from ..identity.service import CLIENT_NAME, assign_secret, revoke_tokens
from ..releases.service import DEFAULT_CHANNEL, credential_context
from ..releases.signature import load_public_key
from ..releases.source import origin
from .audit import record
from .config import find_setting, put_setting

_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*")


def _version(value: str) -> str:
    return str(Version(value))


def _network(value: str) -> str:
    return str(ipaddress.ip_network(value.strip(), strict=False))


def _public_key(value: str) -> str:
    load_public_key(value)
    return value.strip()


def _path(value: str) -> str:
    value = value.strip().strip("/")
    if not _PATH.fullmatch(value) or ".." in value:
        raise ValueError("must be a plain relative path")
    return value


def _base_url(value: str) -> str:
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise ValueError("must be an http(s) URL without credentials or query")
    return value.strip().rstrip("/")


Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")]
ChannelName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")]
Scopes = Annotated[list[str], AfterValidator(validate_scopes)]
VersionText = Annotated[str, AfterValidator(_version)]
RelativePath = Annotated[str, Field(max_length=256), AfterValidator(_path)]
Role = Literal["viewer", "operator", "admin"]
Password = Annotated[SecretStr, Field(min_length=12, max_length=256)]


class Spec(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthSpec(Spec):
    allow_passwordless: bool = False
    passwordless_networks: list[Annotated[str, AfterValidator(_network)]] = []
    passwordless_scopes: Scopes = []


class AppSpec(Spec):
    slug: Slug
    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    auth: AuthSpec = AuthSpec()


class AppPatch(Spec):
    name: str | None = Field(None, min_length=1, max_length=128)
    enabled: bool | None = None
    auth: AuthSpec | None = None


class PackageSpec(Spec):
    base_url: Annotated[str, Field(max_length=512), AfterValidator(_base_url)]
    repository: RelativePath
    package_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    metadata_dir: RelativePath = "tool-metadata"
    package_dir: RelativePath = "tool-packages"
    username: str = Field("", max_length=128)
    # Omitted: keep the stored value. Empty: remove it.
    credential: SecretStr | None = None
    signature_mode: Literal["off", "warn", "require"] = "require"
    public_keys: list[Annotated[str, AfterValidator(_public_key)]] = []
    delivery: Literal["proxy", "direct"] = "proxy"
    direct_credential: SecretStr | None = None

    @model_validator(mode="after")
    def _check_keys(self) -> PackageSpec:
        if self.signature_mode == "require" and not self.public_keys:
            raise ValueError("signature_mode 'require' needs at least one public key")
        return self


class ChannelSpec(Spec):
    include_prerelease: bool = False
    pinned_version: VersionText | None = None
    minimum_version: VersionText | None = None
    blocked_versions: list[VersionText] = []
    rollout_percent: int = Field(100, ge=0, le=100)

    @model_validator(mode="after")
    def _check_pin(self) -> ChannelSpec:
        blocked = {Version(version) for version in self.blocked_versions}
        if self.pinned_version and Version(self.pinned_version) in blocked:
            raise ValueError("the pinned version is also blocked")
        return self


class ClientSpec(Spec):
    name: Annotated[str, Field(pattern=f"^(?:{CLIENT_NAME.pattern})$")]
    kind: Literal["device", "service"] = "device"
    scopes: Scopes = DEFAULT
    channel: ChannelName = DEFAULT_CHANNEL


class ClientPatch(Spec):
    enabled: bool | None = None
    scopes: Scopes | None = None
    channel: ChannelName | None = None


class EnrollmentSpec(Spec):
    description: str = Field("", max_length=255)
    scopes: Scopes = DEFAULT
    channel: ChannelName = DEFAULT_CHANNEL
    max_uses: int = Field(1, ge=1, le=10_000)
    expires_in_hours: int = Field(24, ge=1, le=24 * 90)


class OperatorSpec(Spec):
    username: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")]
    password: Password
    role: Role = "viewer"


class OperatorPatch(Spec):
    password: Password | None = None
    role: Role | None = None
    enabled: bool | None = None


class Management:
    """Every method works in the caller's transaction and records an audit event in it."""

    def __init__(self, session: AsyncSession, box: SecretBox, actor: str) -> None:
        self._session = session
        self._box = box
        self._actor = actor

    def _record(self, action: str, app: App | None, target: str = "", **detail: Any) -> None:
        record(self._session, self._actor, action, app=app.slug if app else None, target=target, detail=detail)

    # ---------------------------------------------------------------- applications

    async def app(self, slug: str) -> App:
        app = await self._session.scalar(select(App).where(App.slug == slug).options(joinedload(App.package)))
        if app is None:
            raise NotFound(f"There is no application {slug!r}.", code="app_not_found")
        return app

    async def create_app(self, spec: AppSpec) -> App:
        if await self._session.scalar(select(App.id).where(App.slug == spec.slug)):
            raise Conflict(f"The application {spec.slug!r} already exists.", code="app_exists")
        app = App(slug=spec.slug, name=spec.name, enabled=spec.enabled, package=None)
        self._apply_auth(app, spec.auth)
        self._session.add(app)
        await self._session.flush()
        self._session.add(Channel(app_id=app.id, name=DEFAULT_CHANNEL))
        self._record("app.created", app, app.slug, **spec.model_dump(mode="json"))
        return app

    async def update_app(self, app: App, patch: AppPatch) -> App:
        if patch.name is not None:
            app.name = patch.name
        if patch.enabled is not None:
            app.enabled = patch.enabled
        if patch.auth is not None:
            self._apply_auth(app, patch.auth)
        self._record("app.updated", app, app.slug, **patch.model_dump(mode="json", exclude_unset=True))
        return app

    @staticmethod
    def _apply_auth(app: App, auth: AuthSpec) -> None:
        app.allow_passwordless = auth.allow_passwordless
        app.passwordless_networks = list(auth.passwordless_networks)
        app.passwordless_scopes = list(auth.passwordless_scopes)

    async def set_package(self, app: App, spec: PackageSpec) -> PackageSource:
        package = app.package
        if package is None:
            package = PackageSource(app_id=app.id)
            app.package = package
        elif (
            spec.credential is None
            and package.credential_encrypted
            and origin(package.base_url) != origin(spec.base_url)
        ):
            # Otherwise a stored credential could be read by pointing the source at another server.
            raise InvalidRequest("Enter the credential again to use another server.", code="credential_required")
        for name in (
            "base_url", "repository", "package_name", "metadata_dir", "package_dir",
            "username", "signature_mode", "delivery",
        ):  # fmt: skip
            setattr(package, name, getattr(spec, name))
        package.public_keys = list(spec.public_keys)
        for name in ("credential", "direct_credential"):
            value: SecretStr | None = getattr(spec, name)
            if value is not None:
                plain = value.get_secret_value()
                sealed = self._box.encrypt(plain, credential_context(app, name)) if plain else ""
                setattr(package, f"{name}_encrypted", sealed)
        self._record(
            "package.updated", app, app.slug,
            **spec.model_dump(mode="json", exclude={"credential", "direct_credential"}),
            credential_changed=spec.credential is not None,
            direct_credential_changed=spec.direct_credential is not None,
        )  # fmt: skip
        return package

    # ---------------------------------------------------------------- channels

    async def _channel(self, app: App, name: str) -> Channel | None:
        return await self._session.scalar(select(Channel).where(Channel.app_id == app.id, Channel.name == name))

    async def _require_channel(self, app: App, name: str) -> None:
        if name != DEFAULT_CHANNEL and await self._channel(app, name) is None:
            raise InvalidRequest(f"There is no channel {name!r}.", code="unknown_channel")

    async def put_channel(self, app: App, name: str, spec: ChannelSpec) -> Channel:
        channel = await self._channel(app, name)
        if channel is None:
            channel = Channel(app_id=app.id, name=name)
            self._session.add(channel)
        for field, value in spec.model_dump().items():
            setattr(channel, field, value)
        self._record("channel.updated", app, name, **spec.model_dump())
        return channel

    async def delete_channel(self, app: App, name: str) -> None:
        channel = await self._channel(app, name)
        if channel is None:
            raise NotFound(f"There is no channel {name!r}.")
        if name == DEFAULT_CHANNEL:
            raise Conflict("The stable channel cannot be removed.", code="channel_required")
        # Clients and open enrollment tokens of the channel continue on stable.
        for model in (Client, EnrollmentToken):
            await self._session.execute(
                update(model)
                .where(model.app_id == app.id, model.channel == name)
                .values(channel=DEFAULT_CHANNEL)
                .execution_options(synchronize_session=False)
            )
        await self._session.delete(channel)
        self._record("channel.deleted", app, name)

    # ---------------------------------------------------------------- settings

    async def put_setting(self, app: App, key: str, value: Any, *, secret: bool) -> None:
        try:
            row = await put_setting(self._session, self._box, app, key, value, secret=secret, actor=self._actor)
        except ValueError as exc:
            raise InvalidRequest(str(exc), code="invalid_setting") from exc
        self._record("setting.updated", app, key, **({"secret": True} if row.is_secret else {"value": value}))

    async def delete_setting(self, app: App, key: str) -> None:
        row = await find_setting(self._session, app.id, key)
        if row is None:
            raise NotFound(f"There is no setting {key!r}.")
        await self._session.delete(row)
        self._record("setting.deleted", app, key)

    # ---------------------------------------------------------------- clients

    async def client(self, app: App, client_id: uuid.UUID) -> Client:
        client = await self._session.scalar(select(Client).where(Client.app_id == app.id, Client.id == client_id))
        if client is None:
            raise NotFound("There is no such client.")
        return client

    async def clients(self, app: App, *, search: str, limit: int, after: str) -> tuple[list[Client], int]:
        query = select(Client).where(Client.app_id == app.id)
        if search:
            query = query.where(Client.name.icontains(search, autoescape=True))
        total = await self._session.scalar(select(func.count()).select_from(query.subquery()))
        rows = await self._session.scalars(query.where(Client.name > after).order_by(Client.name).limit(limit))
        return list(rows), total or 0

    async def create_client(self, app: App, spec: ClientSpec) -> tuple[Client, str]:
        await self._require_channel(app, spec.channel)
        if await self._session.scalar(select(Client.id).where(Client.app_id == app.id, Client.name == spec.name)):
            raise Conflict(f"The client {spec.name!r} already exists.", code="client_exists")
        client = Client(
            app_id=app.id, name=spec.name, kind=spec.kind, scopes=spec.scopes, channel=spec.channel, token_epoch=0
        )
        self._session.add(client)
        await self._session.flush()
        secret = await assign_secret(self._session, client)
        self._record("client.created", app, client.name, kind=spec.kind, scopes=spec.scopes, channel=spec.channel)
        return client, secret

    async def update_client(self, app: App, client: Client, patch: ClientPatch) -> Client:
        if patch.channel is not None:
            await self._require_channel(app, patch.channel)
            client.channel = patch.channel
        if patch.scopes is not None:
            client.scopes = list(patch.scopes)
        if patch.enabled is not None:
            client.enabled = patch.enabled
            if not patch.enabled:
                await revoke_tokens(self._session, client)
        self._record("client.updated", app, client.name, **patch.model_dump(exclude_unset=True))
        return client

    async def reset_client_secret(self, app: App, client: Client) -> str:
        if not client.secret_hash and not client.scopes:
            client.scopes = list(DEFAULT)  # moving from passwordless access to its own credential
        secret = await assign_secret(self._session, client)
        self._record("client.secret_reset", app, client.name)
        return secret

    async def revoke_client_sessions(self, app: App, client: Client) -> None:
        await revoke_tokens(self._session, client)
        self._record("client.sessions_revoked", app, client.name)

    # ---------------------------------------------------------------- enrollment

    async def create_enrollment_token(self, app: App, spec: EnrollmentSpec) -> tuple[EnrollmentToken, str]:
        await self._require_channel(app, spec.channel)
        secret = new_secret("gwe")
        token = EnrollmentToken(
            app_id=app.id,
            token_hash=hash_secret(secret),
            description=spec.description,
            scopes=spec.scopes,
            channel=spec.channel,
            max_uses=spec.max_uses,
            expires_at=utcnow() + timedelta(hours=spec.expires_in_hours),
            created_by=self._actor,
        )
        self._session.add(token)
        await self._session.flush()
        self._record("enrollment_token.created", app, str(token.id), **spec.model_dump())
        return token, secret

    async def enrollment_tokens(self, app: App) -> list[EnrollmentToken]:
        rows = await self._session.scalars(
            select(EnrollmentToken)
            .where(EnrollmentToken.app_id == app.id)
            .order_by(EnrollmentToken.id.desc())
            .limit(200)
        )
        return list(rows)

    async def revoke_enrollment_token(self, app: App, token_id: uuid.UUID) -> None:
        token = await self._session.scalar(
            select(EnrollmentToken).where(EnrollmentToken.app_id == app.id, EnrollmentToken.id == token_id)
        )
        if token is None:
            raise NotFound("There is no such enrollment token.")
        token.revoked_at = token.revoked_at or utcnow()
        self._record("enrollment_token.revoked", app, str(token.id))

    # ---------------------------------------------------------------- operators

    async def create_operator(self, spec: OperatorSpec) -> Operator:
        if await self._session.scalar(select(Operator.id).where(Operator.username == spec.username)):
            raise Conflict(f"The operator {spec.username!r} already exists.", code="operator_exists")
        operator = Operator(
            username=spec.username,
            password_hash=hash_password(spec.password.get_secret_value()),
            role=spec.role,
            token_epoch=0,
        )
        self._session.add(operator)
        await self._session.flush()
        self._record("operator.created", None, spec.username, role=spec.role)
        return operator

    async def update_operator(self, username: str, patch: OperatorPatch) -> Operator:
        operator = await self._session.scalar(select(Operator).where(Operator.username == username))
        if operator is None:
            raise NotFound(f"There is no operator {username!r}.")
        if patch.password is not None:
            operator.password_hash = hash_password(patch.password.get_secret_value())
        if patch.role is not None:
            operator.role = patch.role
        if patch.enabled is not None:
            operator.enabled = patch.enabled
        operator.token_epoch += 1  # a changed account signs in again
        await self._session.flush()
        if not await self._session.scalar(
            select(Operator.id).where(Operator.role == "admin", Operator.enabled.is_(True)).limit(1)
        ):
            raise Conflict("At least one enabled admin must remain.", code="last_admin")
        self._record(
            "operator.updated", None, username,
            password_changed=patch.password is not None, role=patch.role, enabled=patch.enabled,
        )  # fmt: skip
        return operator

    # ---------------------------------------------------------------- keys

    async def reencrypt(self) -> int:
        """Move every stored secret to the current encryption key. Returns how many changed."""
        from ..db.models import Setting
        from .config import setting_context

        changed = 0
        packages = await self._session.scalars(
            select(PackageSource)
            .where(or_(PackageSource.credential_encrypted != "", PackageSource.direct_credential_encrypted != ""))
            .options(joinedload(PackageSource.app))
        )
        for package in packages:
            for name in ("credential", "direct_credential"):
                sealed = getattr(package, f"{name}_encrypted")
                if sealed and self._box.needs_rotation(sealed):
                    context = credential_context(package.app, name)
                    setattr(
                        package, f"{name}_encrypted", self._box.encrypt(self._box.decrypt(sealed, context), context)
                    )
                    changed += 1
        for setting in await self._session.scalars(select(Setting).where(Setting.is_secret.is_(True))):
            if self._box.needs_rotation(setting.value_encrypted):
                context = setting_context(setting.app_id, setting.key)
                setting.value_encrypted = self._box.encrypt(
                    self._box.decrypt(setting.value_encrypted, context), context
                )
                changed += 1
        self._record("secrets.reencrypted", None, detail_count=changed)
        return changed
