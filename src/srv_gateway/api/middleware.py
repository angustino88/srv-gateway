"""Request context, access log, metrics and security headers."""

from __future__ import annotations

import re
import time
import uuid

import structlog
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..core import metrics

log = structlog.get_logger("srv_gateway.access")

_REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{8,64}")
_QUIET_PATHS = frozenset({"/livez", "/readyz", "/metrics"})
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
_CONSOLE_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class RequestContextMiddleware:
    """Pure ASGI, so streamed downloads pass through unbuffered."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = scope["path"]
        offered = Headers(scope=scope).get("x-request-id", "")
        request_id = offered if _REQUEST_ID.fullmatch(offered) else uuid.uuid7().hex
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=request_id, client_ip=scope["client"][0] if scope.get("client") else None
        )
        status = 500
        sent = 0

        async def send_with_headers(message: Message) -> None:
            nonlocal status, sent
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                for name, value in _SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
                if path.startswith("/console"):
                    headers["Content-Security-Policy"] = _CONSOLE_POLICY
                elif path.startswith(("/api/", "/v2/")):
                    # Answers hold tokens and configuration; the config endpoint sets its own policy.
                    headers.setdefault("Cache-Control", "no-store")
            elif message["type"] == "http.response.body":
                sent += len(message.get("body", b""))
            await send(message)

        started = time.perf_counter()
        completed = False
        metrics.IN_FLIGHT.inc()
        try:
            await self._app(scope, receive, send_with_headers)
            completed = True
        finally:
            elapsed = time.perf_counter() - started
            metrics.IN_FLIGHT.dec()
            route = getattr(scope.get("route"), "path_format", None) or "unmatched"
            metrics.REQUESTS.labels(scope["method"], route, str(status)).observe(elapsed)
            if path not in _QUIET_PATHS:
                log.info(
                    "request",
                    method=scope["method"],
                    path=path,
                    status=status,
                    duration_ms=round(elapsed * 1000, 1),
                    bytes_sent=sent,
                    completed=completed,
                )
