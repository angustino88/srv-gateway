"""Endpoints a client uses for its own application: configuration, releases, updates and passcodes."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator, BaseModel, Field

from ...core.errors import NotFound, Unauthenticated
from ...core.versioning import Version
from ...identity.scopes import CONFIG_READ, OTP_SEND, PACKAGE_READ, SECRET_READ
from ...identity.service import get_app
from ...releases.catalog import Release
from ...releases.service import Download
from ...releases.store import CachedFile
from ..deps import AppClient, BaseUrl, Services

router = APIRouter(prefix="/v2/apps/{app}")
_download_bearer = HTTPBearer(auto_error=False, scheme_name="Download", description="Token from an update check.")


def _valid_version(value: str) -> str:
    return str(Version(value))


VersionText = Annotated[str, AfterValidator(_valid_version)]
ChannelQuery = Annotated[str | None, Query(max_length=32, description="Default: the channel assigned to the client.")]


# ---------------------------------------------------------------- configuration


class Config(BaseModel):
    revision: str
    settings: dict[str, Any]


@router.get("/config", tags=["Configuration"], responses={304: {"description": "Not modified"}})
async def read_config(principal: AppClient, services: Services, request: Request, response: Response) -> Any:
    """All non-secret settings. Send ``If-None-Match`` to get 304 while nothing has changed."""
    principal.require(CONFIG_READ)
    settings = await services.config.public(principal.app_id)
    revision = hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()[:32]
    headers = {"ETag": f'"{revision}"', "Cache-Control": "private, no-cache"}
    known = {tag.strip().removeprefix("W/") for tag in request.headers.get("if-none-match", "").split(",")}
    if known & {headers["ETag"], "*"}:
        return Response(status_code=304, headers=headers)
    response.headers.update(headers)
    return Config(revision=revision, settings=settings)


class SecretValue(BaseModel):
    key: str
    value: str


@router.get("/secrets/{key}", tags=["Configuration"])
async def read_secret(
    key: Annotated[str, Path(max_length=128)], principal: AppClient, services: Services
) -> SecretValue:
    """One secret setting."""
    principal.require(SECRET_READ)
    value = await services.config.get(principal.app_id, key)
    if value is None:
        raise NotFound(f"There is no setting {key!r}.")
    return SecretValue(key=key, value=str(value))


# ---------------------------------------------------------------- releases


class ReleaseView(BaseModel):
    name: str
    version: str
    released_at: str | None
    filename: str
    size_bytes: int | None
    checksum: str
    checksum_algorithm: str
    requires: dict[str, Any] | None
    changelog: list[str]
    signature: str = Field(description="valid, invalid, missing or unchecked: the signature of the release index.")
    metadata_pinned: bool = Field(description="The signature also covers this release's checksum.")

    @classmethod
    def of(cls, release: Release) -> ReleaseView:
        return cls(**release.model_dump(exclude={"download_url"}))


class DownloadView(BaseModel):
    url: str
    token: str | None = Field(description="Send as a bearer token to `url`.")
    expires_in: int | None

    @classmethod
    def of(cls, download: Download) -> DownloadView:
        return cls(url=download.url, token=download.token, expires_in=download.expires_in)


class ReleaseWithDownload(BaseModel):
    release: ReleaseView
    download: DownloadView


class ReleaseList(BaseModel):
    channel: str
    items: list[ReleaseView]
    next_offset: int | None


@router.get("/releases", tags=["Releases"])
async def list_releases(
    principal: AppClient,
    services: Services,
    channel: ChannelQuery = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> ReleaseList:
    """Releases of a channel, newest first."""
    principal.require(PACKAGE_READ)
    name = channel or principal.channel
    source, versions = await services.releases.list_versions(principal.app, name)
    page = await services.releases.details(source, versions[offset : offset + limit])
    more = offset + limit < len(versions)
    return ReleaseList(
        channel=name, items=[ReleaseView.of(item) for item in page], next_offset=offset + limit if more else None
    )


async def _release(
    principal: AppClient, services: Services, base_url: str, channel: str | None, version: Version | None
) -> ReleaseWithDownload:
    principal.require(PACKAGE_READ)
    name = channel or principal.channel
    source, release = await services.releases.visible(principal.app, name, version)
    download = services.releases.download_for(source, release, principal, name, base_url)
    return ReleaseWithDownload(release=ReleaseView.of(release), download=DownloadView.of(download))


@router.get("/releases/latest", tags=["Releases"])
async def latest_release(
    principal: AppClient, services: Services, base_url: BaseUrl, channel: ChannelQuery = None
) -> ReleaseWithDownload:
    """The release a channel points to. Clients that update themselves should use the update check, which
    also applies staged rollout."""
    return await _release(principal, services, base_url, channel, None)


@router.get("/releases/{version}", tags=["Releases"])
async def read_release(
    version: VersionText, principal: AppClient, services: Services, base_url: BaseUrl, channel: ChannelQuery = None
) -> ReleaseWithDownload:
    return await _release(principal, services, base_url, channel, Version(version))


@router.get(
    "/releases/{version}/files/{filename}",
    tags=["Releases"],
    response_class=Response,
    responses={200: {"content": {"application/octet-stream": {}}}, 206: {"description": "Partial content"}},
)
async def download_file(
    app: Annotated[str, Path(max_length=64)],
    version: VersionText,
    filename: Annotated[str, Path(max_length=200)],
    services: Services,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_download_bearer)],
) -> Response:
    """Download a release file with the token from an update check. Supports range requests once cached."""
    if credentials is None:
        raise Unauthenticated("Send the download token as a bearer token.")
    release, content = await services.releases.open_file(app, Version(version), filename, credentials.credentials)
    headers = {
        "ETag": f'"{release.checksum}"',
        "Cache-Control": "private, no-transform",
        "X-Checksum": f"{release.checksum_algorithm}:{release.checksum}",
    }
    if isinstance(content, CachedFile):
        return FileResponse(
            content.path, filename=release.filename, media_type="application/octet-stream", headers=headers
        )
    headers["Content-Disposition"] = f'attachment; filename="{release.filename}"'
    if content.size is not None:
        headers["Content-Length"] = str(content.size)
    if request.method == "HEAD":
        await content.chunks.aclose()  # type: ignore[attr-defined]
        return Response(headers=headers, media_type="application/octet-stream")
    return StreamingResponse(content.chunks, media_type="application/octet-stream", headers=headers)


class UpdateRequest(BaseModel):
    current_version: VersionText | None = Field(None, examples=["2.6.0"])
    channel: str | None = Field(None, max_length=32, description="Default: the channel assigned to the client.")
    os: str | None = Field(None, max_length=32, examples=["windows"])
    arch: str | None = Field(None, max_length=32, examples=["x86_64"])
    allow_downgrade: bool = False


class UpdateAnswer(BaseModel):
    channel: str
    current_version: str | None
    target_version: str | None = Field(description="The release this client should run.")
    update_available: bool
    mandatory: bool = Field(description="Install without asking: below the minimum version, or recalled.")
    reason: str = Field(
        description="update, mandatory, recalled, up_to_date, rollout_pending, incompatible or no_release."
    )
    update_type: str | None
    release: ReleaseView | None
    download: DownloadView | None


@router.post("/updates/check", tags=["Releases"])
async def check_update(
    body: UpdateRequest, principal: AppClient, services: Services, base_url: BaseUrl
) -> UpdateAnswer:
    """Which release this client should run, taking channel, rollout, pins and recalls into account."""
    principal.require(PACKAGE_READ)
    check = await services.releases.check(
        principal,
        current=Version(body.current_version) if body.current_version else None,
        base_url=base_url,
        channel=body.channel,
        allow_downgrade=body.allow_downgrade,
        os=body.os,
        arch=body.arch,
    )
    offered = check.decision.update_available
    return UpdateAnswer(
        channel=check.channel,
        current_version=body.current_version,
        target_version=str(check.decision.target) if check.decision.target else None,
        update_available=offered,
        mandatory=check.decision.mandatory,
        reason=check.decision.reason,
        update_type=check.decision.update_type,
        release=ReleaseView.of(check.release) if offered and check.release else None,
        download=DownloadView.of(check.download) if offered and check.download else None,
    )


# ---------------------------------------------------------------- passcodes


class ChallengeRequest(BaseModel):
    username: str = Field(max_length=64, description="Mail goes to this name at the application's mail domain.")


class Challenge(BaseModel):
    challenge_id: uuid.UUID
    expires_at: datetime


class CodeCheck(BaseModel):
    code: str = Field(min_length=4, max_length=64)


class CodeResult(BaseModel):
    verified: bool


@router.post("/otp/challenges", status_code=201, tags=["Passcodes"])
async def start_challenge(body: ChallengeRequest, principal: AppClient, services: Services) -> Challenge:
    """Mail a one-time passcode. The code itself is not returned."""
    principal.require(OTP_SEND)
    async with services.db.sessions() as session:
        app = await get_app(session, principal.app)
    challenge = await services.otp.start(principal, app.name, body.username)
    return Challenge(challenge_id=challenge.id, expires_at=challenge.expires_at)


@router.post("/otp/challenges/{challenge_id}/verify", tags=["Passcodes"])
async def verify_challenge(
    challenge_id: uuid.UUID, body: CodeCheck, principal: AppClient, services: Services
) -> CodeResult:
    """Check a passcode. Allows five attempts and succeeds once."""
    principal.require(OTP_SEND)
    return CodeResult(verified=await services.otp.verify(principal, challenge_id, body.code))
