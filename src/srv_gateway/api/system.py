"""Health, metrics and the service banner."""

from __future__ import annotations

from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Header, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .. import __version__
from ..core.crypto import same_digest
from ..core.errors import Unauthenticated
from .deps import Services

router = APIRouter(tags=["System"])
log = structlog.get_logger(__name__)


@router.get("/")
async def banner() -> dict[str, str]:
    return {"service": "srv-gateway", "version": __version__}


@router.get("/livez")
async def alive() -> dict[str, str]:
    """The process answers. Does not look at dependencies, so an outage elsewhere does not restart it."""
    return {"status": "ok"}


@router.get("/readyz")
async def ready(services: Services, response: Response) -> dict[str, Any]:
    """Whether to send traffic here. Redis is optional: without it the gateway works, only slower."""
    checks = {"database": "ok", "cache": "ok" if await services.cache.ping() else "degraded"}
    try:
        await services.db.ping()
    except Exception as exc:  # any driver error means not ready
        log.error("database_unreachable", error=type(exc).__name__)
        checks["database"] = "failed"
        response.status_code = 503
    return {"status": "ok" if response.status_code != 503 else "unavailable", "checks": checks}


@router.get("/metrics", include_in_schema=False)
async def prometheus(services: Services, authorization: Annotated[str, Header()] = "") -> Response:
    expected = services.settings.metrics_token.get_secret_value()
    if expected and not same_digest(f"Bearer {expected}", authorization):
        raise Unauthenticated()
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
