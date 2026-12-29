"""The ASGI application."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import structlog
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from . import __version__
from .api import problems, system, v1
from .api.middleware import RequestContextMiddleware
from .api.v2 import admin, apps, auth
from .container import Container
from .core.logging import configure_logging
from .settings import Settings, get_settings

log = structlog.get_logger(__name__)
_CLEANUP_INTERVAL = 3600


async def _cleanup(container: Container) -> None:
    while True:
        try:
            removed = await container.identity.delete_expired()
            log.info("expired_records_removed", count=removed)
        except Exception:
            log.exception("cleanup_failed")
        await asyncio.sleep(_CLEANUP_INTERVAL)


def create_app(settings: Settings | None = None, *, upstream: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_format)
    # Spans go nowhere until the standard OTEL_* variables and FASTAPI_OTEL_AUTO_CONFIGURE are set.
    HTTPXClientInstrumentor().instrument()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        container = Container(settings, upstream=upstream)
        app.state.container = container
        await asyncio.to_thread(container.store.prepare)
        cleanup = asyncio.create_task(_cleanup(container))
        log.info("started", version=__version__, environment=settings.environment)
        try:
            yield
        finally:
            cleanup.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cleanup
            await container.close()

    app = FastAPI(
        title="Service Gateway",
        version=__version__,
        summary="Identity, signed updates, configuration and one-time passcodes for desktop tools.",
        lifespan=lifespan,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        redirect_slashes=False,
        max_body_size=settings.max_body_bytes,
        telemetry={"exclude": lambda scope: scope["path"] in ("/livez", "/readyz", "/metrics")},
    )
    problems.install(app)
    for router in (system.router, auth.well_known, auth.router, apps.router, admin.router, v1.router):
        app.include_router(router)
    app.mount("/console", StaticFiles(directory=Path(__file__).parent / "console", html=True), name="console")

    app.add_middleware(RequestContextMiddleware)
    # Added last, so it runs first: everything behind it sees the client's real address and scheme.
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=settings.trusted_proxies)
    return app
