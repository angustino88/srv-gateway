"""Administration. Viewers read, operators run releases and clients, admins hold secrets and accounts."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import func, select

from ...core.errors import GatewayError
from ...core.versioning import Version
from ...db.models import App, AuditEvent, Channel, Client, Operator, Setting
from ...identity.service import OperatorPrincipal
from ...releases.policy import channel_head
from ...releases.service import load_policy
from ...services.management import (
    AppPatch,
    AppSpec,
    AuthSpec,
    ChannelName,
    ChannelSpec,
    ClientPatch,
    ClientSpec,
    EnrollmentSpec,
    Management,
    OperatorPatch,
    OperatorSpec,
    PackageSpec,
    Slug,
)
from ..deps import ClientIp, CurrentOperator, Services

router = APIRouter(prefix="/v2/admin", tags=["Administration"])


async def _management(services: Services, operator: CurrentOperator) -> AsyncIterator[Management]:
    async with services.db.transaction() as session:
        yield Management(session, services.box, operator.actor)


# "function" scope commits before the response is sent, so a client never sees success for a failed commit.
Manage = Annotated[Management, Depends(_management, scope="function")]


def _requires(role: str) -> Any:
    async def check(operator: CurrentOperator) -> OperatorPrincipal:
        operator.require(role)
        return operator

    return Depends(check)


VIEWER, OPERATOR, ADMIN = _requires("viewer"), _requires("operator"), _requires("admin")
AppSlug = Annotated[Slug, Path()]


class View(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------- session


class Credentials(BaseModel):
    username: str = Field(max_length=64)
    password: SecretStr = Field(max_length=256)


class Session(BaseModel):
    token: str
    expires_in: int
    username: str
    role: str


@router.post("/session")
async def sign_in(body: Credentials, services: Services, ip: ClientIp) -> Session:
    token, operator = await services.identity.operator_sign_in(body.username, body.password.get_secret_value(), ip)
    return Session(
        token=token,
        expires_in=services.settings.operator_token_ttl,
        username=operator.username,
        role=operator.role,
    )


@router.get("/session")
async def read_session(operator: CurrentOperator) -> dict[str, str]:
    return {"username": operator.username, "role": operator.role}


# ---------------------------------------------------------------- applications


class PackageView(View):
    base_url: str
    repository: str
    package_name: str
    metadata_dir: str
    package_dir: str
    username: str
    signature_mode: str
    public_keys: list[str]
    delivery: str
    credential_set: bool
    direct_credential_set: bool


class AppView(BaseModel):
    slug: str
    name: str
    enabled: bool
    auth: AuthSpec
    package: PackageView | None
    updated_at: datetime

    @classmethod
    def of(cls, app: App) -> AppView:
        package = app.package
        return cls(
            slug=app.slug,
            name=app.name,
            enabled=app.enabled,
            auth=AuthSpec(
                allow_passwordless=app.allow_passwordless,
                passwordless_networks=list(app.passwordless_networks),
                passwordless_scopes=list(app.passwordless_scopes),
            ),
            package=PackageView(
                **{
                    name: getattr(package, name)
                    for name in PackageView.model_fields
                    if name not in ("credential_set", "direct_credential_set")
                },
                credential_set=bool(package.credential_encrypted),
                direct_credential_set=bool(package.direct_credential_encrypted),
            )
            if package
            else None,
            updated_at=app.updated_at,
        )


class AppSummary(BaseModel):
    slug: str
    name: str
    enabled: bool
    clients: int


@router.get("/apps", dependencies=[VIEWER])
async def list_apps(services: Services) -> list[AppSummary]:
    async with services.db.sessions() as session:
        rows = await session.execute(
            select(App, func.count(Client.id)).outerjoin(Client).group_by(App.id).order_by(App.name)
        )
        return [AppSummary(slug=a.slug, name=a.name, enabled=a.enabled, clients=count) for a, count in rows]


@router.post("/apps", status_code=201, dependencies=[ADMIN])
async def create_app(spec: AppSpec, manage: Manage) -> AppView:
    return AppView.of(await manage.create_app(spec))


@router.get("/apps/{slug}", dependencies=[VIEWER])
async def read_app(slug: AppSlug, manage: Manage) -> AppView:
    return AppView.of(await manage.app(slug))


@router.patch("/apps/{slug}", dependencies=[ADMIN])
async def update_app(slug: AppSlug, patch: AppPatch, manage: Manage) -> AppView:
    return AppView.of(await manage.update_app(await manage.app(slug), patch))


@router.put("/apps/{slug}/package", dependencies=[ADMIN])
async def set_package(slug: AppSlug, spec: PackageSpec, manage: Manage) -> AppView:
    app = await manage.app(slug)
    await manage.set_package(app, spec)
    return AppView.of(app)


# ---------------------------------------------------------------- releases


class ChannelView(View, ChannelSpec):
    model_config = ConfigDict(from_attributes=True)
    name: str


class ChannelStatus(BaseModel):
    channel: ChannelView
    head: str | None = Field(description="Release the channel points to now.")


class CatalogRelease(BaseModel):
    version: str
    prerelease: bool
    devices: int = Field(description="Clients that last reported this version.")


class CatalogView(BaseModel):
    signature: str | None
    published_latest: str | None
    channels: list[ChannelStatus]
    releases: list[CatalogRelease]
    error: str | None = Field(description="Why the release index could not be read.")


@router.get("/apps/{slug}/catalog", dependencies=[VIEWER])
async def read_catalog(slug: AppSlug, manage: Manage, services: Services, refresh: bool = False) -> CatalogView:
    """Published versions, where each channel points, and how many clients run each version."""
    app = await manage.app(slug)
    async with services.db.sessions() as session:
        rows = list(await session.scalars(select(Channel).where(Channel.app_id == app.id).order_by(Channel.name)))
        policies = {row.name: await load_policy(session, app, row.name) for row in rows}
        counts = await session.execute(
            select(Client.last_version, func.count())
            .where(Client.app_id == app.id, Client.last_version.is_not(None))
            .group_by(Client.last_version)
        )
        installed = {row[0]: row[1] for row in counts}
    index, error = None, None
    try:
        index = await services.releases.index(services.releases.source_of(app), fresh=refresh)
    except GatewayError as exc:
        error = exc.detail
    return CatalogView(
        signature=index.signature if index else None,
        published_latest=index.latest if index else None,
        channels=[
            ChannelStatus(
                channel=ChannelView.model_validate(row),
                head=str(head) if index and (head := channel_head(index, policies[row.name])) else None,
            )
            for row in rows
        ],
        releases=[
            CatalogRelease(
                version=entry.version,
                prerelease=Version(entry.version).is_prerelease,
                devices=installed.get(entry.version, 0),
            )
            for entry in index.versions
        ]
        if index
        else [],
        error=error,
    )


@router.put("/apps/{slug}/channels/{name}", dependencies=[OPERATOR])
async def put_channel(slug: AppSlug, name: ChannelName, spec: ChannelSpec, manage: Manage) -> ChannelView:
    return ChannelView.model_validate(await manage.put_channel(await manage.app(slug), name, spec))


@router.delete("/apps/{slug}/channels/{name}", status_code=204, dependencies=[OPERATOR])
async def delete_channel(slug: AppSlug, name: ChannelName, manage: Manage) -> Response:
    await manage.delete_channel(await manage.app(slug), name)
    return Response(status_code=204)


# ---------------------------------------------------------------- settings


class SettingView(View):
    key: str
    is_secret: bool
    value: Any = Field(description="Always null for a secret.")
    updated_at: datetime
    updated_by: str


class SettingBody(BaseModel):
    value: Any
    secret: bool = False


@router.get("/apps/{slug}/settings", dependencies=[VIEWER])
async def list_settings(slug: AppSlug, manage: Manage, services: Services) -> list[SettingView]:
    app = await manage.app(slug)
    async with services.db.sessions() as session:
        rows = await session.scalars(select(Setting).where(Setting.app_id == app.id).order_by(Setting.key))
        return [SettingView.model_validate(row) for row in rows]


@router.put("/apps/{slug}/settings/{key}", status_code=204)
async def put_setting(
    slug: AppSlug,
    key: Annotated[str, Path(max_length=128)],
    body: SettingBody,
    manage: Manage,
    operator: CurrentOperator,
    services: Services,
) -> Response:
    """Secrets need the admin role, and so does replacing a secret with a plain value."""
    app = await manage.app(slug)
    async with services.db.sessions() as session:
        stored = await session.scalar(select(Setting.is_secret).where(Setting.app_id == app.id, Setting.key == key))
    operator.require("admin" if body.secret or stored else "operator")
    await manage.put_setting(app, key, body.value, secret=body.secret)
    return Response(status_code=204)


@router.delete("/apps/{slug}/settings/{key}", status_code=204, dependencies=[ADMIN])
async def delete_setting(slug: AppSlug, key: Annotated[str, Path(max_length=128)], manage: Manage) -> Response:
    await manage.delete_setting(await manage.app(slug), key)
    return Response(status_code=204)


# ---------------------------------------------------------------- clients


class ClientView(View):
    id: uuid.UUID
    name: str
    kind: str
    enabled: bool
    has_secret: bool
    scopes: list[str]
    channel: str
    last_version: str | None
    last_ip: str | None
    last_seen_at: datetime | None
    created_at: datetime

    @classmethod
    def of(cls, client: Client) -> ClientView:
        fields = {name: getattr(client, name) for name in cls.model_fields if name != "has_secret"}
        return cls(**fields, has_secret=bool(client.secret_hash))


class ClientList(BaseModel):
    items: list[ClientView]
    total: int
    next_after: str | None


class NewSecret(BaseModel):
    client: ClientView
    client_secret: str = Field(description="Shown once.")


ClientId = Annotated[uuid.UUID, Path()]


@router.get("/apps/{slug}/clients", dependencies=[VIEWER])
async def list_clients(
    slug: AppSlug,
    manage: Manage,
    search: Annotated[str, Query(max_length=128)] = "",
    after: Annotated[str, Query(max_length=255)] = "",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ClientList:
    rows, total = await manage.clients(await manage.app(slug), search=search, limit=limit + 1, after=after)
    page = rows[:limit]
    return ClientList(
        items=[ClientView.of(row) for row in page], total=total, next_after=page[-1].name if len(rows) > limit else None
    )


@router.post("/apps/{slug}/clients", status_code=201, dependencies=[ADMIN])
async def create_client(slug: AppSlug, spec: ClientSpec, manage: Manage) -> NewSecret:
    client, secret = await manage.create_client(await manage.app(slug), spec)
    return NewSecret(client=ClientView.of(client), client_secret=secret)


@router.patch("/apps/{slug}/clients/{client_id}", dependencies=[OPERATOR])
async def update_client(
    slug: AppSlug, client_id: ClientId, patch: ClientPatch, manage: Manage, operator: CurrentOperator
) -> ClientView:
    """Changing scopes needs the admin role."""
    if patch.scopes is not None:
        operator.require("admin")
    app = await manage.app(slug)
    return ClientView.of(await manage.update_client(app, await manage.client(app, client_id), patch))


@router.post("/apps/{slug}/clients/{client_id}/secret", dependencies=[ADMIN])
async def reset_secret(slug: AppSlug, client_id: ClientId, manage: Manage) -> NewSecret:
    """Issue a new secret and end the client's sessions."""
    app = await manage.app(slug)
    client = await manage.client(app, client_id)
    secret = await manage.reset_client_secret(app, client)
    return NewSecret(client=ClientView.of(client), client_secret=secret)


@router.delete("/apps/{slug}/clients/{client_id}/sessions", status_code=204, dependencies=[OPERATOR])
async def revoke_sessions(slug: AppSlug, client_id: ClientId, manage: Manage) -> Response:
    """Sign the client out everywhere."""
    app = await manage.app(slug)
    await manage.revoke_client_sessions(app, await manage.client(app, client_id))
    return Response(status_code=204)


# ---------------------------------------------------------------- enrollment


class EnrollmentView(View):
    id: uuid.UUID
    description: str
    scopes: list[str]
    channel: str
    max_uses: int
    uses: int
    expires_at: datetime
    revoked_at: datetime | None
    created_by: str


class NewEnrollment(BaseModel):
    enrollment: EnrollmentView
    token: str = Field(description="Shown once.")


@router.get("/apps/{slug}/enrollment-tokens", dependencies=[VIEWER])
async def list_enrollment_tokens(slug: AppSlug, manage: Manage) -> list[EnrollmentView]:
    return [EnrollmentView.model_validate(row) for row in await manage.enrollment_tokens(await manage.app(slug))]


@router.post("/apps/{slug}/enrollment-tokens", status_code=201, dependencies=[ADMIN])
async def create_enrollment_token(slug: AppSlug, spec: EnrollmentSpec, manage: Manage) -> NewEnrollment:
    row, secret = await manage.create_enrollment_token(await manage.app(slug), spec)
    return NewEnrollment(enrollment=EnrollmentView.model_validate(row), token=secret)


@router.delete("/apps/{slug}/enrollment-tokens/{token_id}", status_code=204, dependencies=[ADMIN])
async def revoke_enrollment_token(slug: AppSlug, token_id: uuid.UUID, manage: Manage) -> Response:
    await manage.revoke_enrollment_token(await manage.app(slug), token_id)
    return Response(status_code=204)


# ---------------------------------------------------------------- operators and audit


class OperatorView(View):
    username: str
    role: str
    enabled: bool
    last_login_at: datetime | None


@router.get("/operators", dependencies=[ADMIN])
async def list_operators(services: Services) -> list[OperatorView]:
    async with services.db.sessions() as session:
        rows = await session.scalars(select(Operator).order_by(Operator.username))
        return [OperatorView.model_validate(row) for row in rows]


@router.post("/operators", status_code=201, dependencies=[ADMIN])
async def create_operator(spec: OperatorSpec, manage: Manage) -> OperatorView:
    return OperatorView.model_validate(await manage.create_operator(spec))


@router.patch("/operators/{username}", dependencies=[ADMIN])
async def update_operator(
    username: Annotated[str, Path(max_length=64)], patch: OperatorPatch, manage: Manage
) -> OperatorView:
    return OperatorView.model_validate(await manage.update_operator(username, patch))


class AuditView(View):
    id: uuid.UUID
    at: datetime
    actor: str
    action: str
    app_slug: str | None
    target: str
    ip: str | None
    request_id: str | None
    detail: dict[str, Any]


@router.get("/audit", dependencies=[VIEWER])
async def read_audit(
    services: Services,
    app: Annotated[str | None, Query(max_length=64)] = None,
    before: Annotated[
        uuid.UUID | None, Query(description="Continue after the last event of the previous page.")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditView]:
    """Newest first. Event ids are time-ordered."""
    query = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if app:
        query = query.where(AuditEvent.app_slug == app)
    if before:
        query = query.where(AuditEvent.id < before)
    async with services.db.sessions() as session:
        return [AuditView.model_validate(row) for row in await session.scalars(query)]
