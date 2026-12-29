"""First API version, kept for deployed clients: ``/api/<app>/...``.

Paths, field names and status codes follow the service this gateway replaces, so existing clients keep
working after only a server change. ``docs/api-v1.md`` lists the deliberate differences.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request

from ..core.errors import InvalidRequest
from ..core.versioning import Version
from ..identity.scopes import CONFIG_READ, OTP_SEND, PACKAGE_READ, SECRET_READ
from ..identity.service import get_app
from ..releases.catalog import Release
from ..releases.service import UpdateCheck
from ..services.config import BACKEND_URL, FRONTEND_URL, OTP_MASTER_CODE, SAFE_MODE, SERVER_API_KEY
from .deps import AppClient, BaseUrl, ClientIp, Services

router = APIRouter(prefix="/api/{app}", tags=["Version 1 (existing clients)"])


async def _parameters(request: Request) -> dict[str, Any]:
    """Query parameters, overridden by the JSON body of a POST."""
    values: dict[str, Any] = dict(request.query_params)
    if request.method == "POST" and await request.body():
        try:
            body = await request.json()
        except ValueError as exc:
            raise InvalidRequest("The body is not valid JSON.") from exc
        if not isinstance(body, dict):
            raise InvalidRequest("The body must be a JSON object.")
        values.update(body)
    return values


Parameters = Annotated[dict[str, Any], Depends(_parameters)]


def _text(parameters: dict[str, Any], name: str) -> str:
    value = parameters.get(name)
    return value.strip() if isinstance(value, str) else ""


def _flag(parameters: dict[str, Any], name: str, default: bool = False) -> bool:
    value = parameters.get(name)
    if value is None:
        return default
    return value if isinstance(value, bool) else str(value).lower() in ("1", "true", "yes", "y")


# ---------------------------------------------------------------- authentication


@router.post("/login")
async def login(app: str, parameters: Parameters, services: Services, ip: ClientIp) -> dict[str, str]:
    """``password`` carries the client secret. Without it, the application must allow passwordless sign-in."""
    username = _text(parameters, "username")
    if not username:
        raise InvalidRequest("Missing username")
    pair = await services.identity.sign_in(app, username, _text(parameters, "password") or None, ip)
    return {"username": pair.client, "access": pair.access, "refresh": pair.refresh}


@router.post("/token/refresh")
async def refresh(app: str, parameters: Parameters, services: Services, ip: ClientIp) -> dict[str, str]:
    token = _text(parameters, "refresh")
    if not token:
        raise InvalidRequest("Missing refresh")
    pair = await services.identity.refresh(app, token, ip)
    return {"access": pair.access, "refresh": pair.refresh}


# ---------------------------------------------------------------- configuration


@router.get("/prod-server-config")
async def prod_server_config(principal: AppClient, services: Services) -> dict[str, str]:
    """``api_key`` is empty for clients without the ``secret:read`` scope."""
    principal.require(CONFIG_READ)
    settings = await services.config.public(principal.app_id)
    may_read_key = SECRET_READ in principal.scopes
    api_key = await services.config.get(principal.app_id, SERVER_API_KEY) if may_read_key else None
    return {
        "frontend_url": str(settings.get(FRONTEND_URL) or ""),
        "backend_url": str(settings.get(BACKEND_URL) or ""),
        "api_key": str(api_key or ""),
    }


@router.get("/safe-mode-status")
async def safe_mode_status(principal: AppClient, services: Services) -> dict[str, bool]:
    principal.require(CONFIG_READ)
    return {"safe_mode_enabled": await services.config.get(principal.app_id, SAFE_MODE) is True}


@router.get("/otp-master-code")
async def otp_master_code(principal: AppClient, services: Services) -> dict[str, str]:
    principal.require(SECRET_READ)
    return {"otp_code": str(await services.config.get(principal.app_id, OTP_MASTER_CODE) or "")}


@router.post("/send-otp")
async def send_otp(parameters: Parameters, principal: AppClient, services: Services) -> dict[str, str]:
    principal.require(OTP_SEND)
    username, otp = _text(parameters, "username"), _text(parameters, "otp")
    if not username or not otp:
        raise InvalidRequest("Missing username or otp")
    async with services.db.sessions() as session:
        app = await get_app(session, principal.app)
    address = await services.otp.relay(principal, app.name, username, otp)
    return {"message": f"OTP sent to {address}"}


# ---------------------------------------------------------------- packages


def _package(release: Release) -> dict[str, Any]:
    return {
        "name": release.name,
        "version": release.version,
        "download_url": release.download_url,
        "checksum": release.checksum,
        "checksum_algorithm": release.checksum_algorithm,
        "size_bytes": release.size_bytes,
        "released_at": release.released_at,
        "requires": release.requires,
    }


@router.get("/package/latest")
async def package_latest(principal: AppClient, services: Services) -> dict[str, Any]:
    principal.require(PACKAGE_READ)
    _, release = await services.releases.visible(principal.app, principal.channel, None)
    return _package(release)


@router.get("/package/list")
async def package_list(parameters: Parameters, principal: AppClient, services: Services) -> list[dict[str, Any]]:
    principal.require(PACKAGE_READ)
    source, versions = await services.releases.list_versions(
        principal.app, principal.channel, refresh=_flag(parameters, "force_refresh")
    )
    if not _flag(parameters, "include_details", True):
        return [{"name": source.package_name, "version": str(version)} for version in versions]
    return [_package(release) for release in await services.releases.details(source, versions)]


@router.get("/package/update", operation_id="package_update_query")
@router.post("/package/update", operation_id="package_update")
async def package_update(
    parameters: Parameters, principal: AppClient, services: Services, base_url: BaseUrl
) -> dict[str, Any]:
    principal.require(PACKAGE_READ)
    requested = _text(parameters, "requested_version")
    if requested and Version.parse(requested) is None:
        raise InvalidRequest(f"Invalid requested_version {requested[:80]!r}")
    current_text = _text(parameters, "current_version")
    check = await services.releases.check(
        principal,
        current=Version.parse(current_text),
        base_url=base_url,
        requested=Version.parse(requested),
        minimum=Version.parse(_text(parameters, "min_version")),
        allow_downgrade=_flag(parameters, "allow_downgrade"),
        refresh=_flag(parameters, "force_refresh"),
    )
    return _update_body(check, parameters, current_text)


def _update_body(check: UpdateCheck, parameters: dict[str, Any], current_text: str) -> dict[str, Any]:
    release, download, decision = check.release, check.download, check.decision
    with_versions = _flag(parameters, "include_versions_list", True)
    versions = [str(version) for version in check.versions]
    body: dict[str, Any] = {
        "app_name": release.name if release else None,
        "current_version": current_text or None,
        "latest_version": release.version if release else None,
        "update_available": decision.update_available,
        "update_type": decision.update_type,
        "download_url": download.url if download else None,
        "download_token": download.token if download else None,
        "checksum": release.checksum if release else None,
        "checksum_algorithm": release.checksum_algorithm if release else None,
        "size_bytes": release.size_bytes if release else None,
        "released_at": release.released_at if release else None,
        "changelog": release.changelog or None if release else None,
        "requires": release.requires if release else None,
        # True only when a signature was checked. Left out when the application has no public key.
        "signature_valid": release.signature == "valid" if release and release.signature != "unchecked" else None,
    }
    if _flag(parameters, "compact", True):
        body["versions"] = versions if with_versions else None
    else:
        body |= {
            "mode": "metadata",
            "requested_version": _text(parameters, "requested_version") or None,
            "allow_downgrade": _flag(parameters, "allow_downgrade"),
            "min_version": _text(parameters, "min_version") or None,
            "all_versions": versions if with_versions else None,
        }
    return {name: value for name, value in body.items() if value is not None}
