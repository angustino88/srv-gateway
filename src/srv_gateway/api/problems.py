"""Error responses: RFC 9457 problems, or the ``{"error": ...}`` shape for the first API version."""

from __future__ import annotations

from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException

from ..core.errors import GatewayError, SignatureInvalid

log = structlog.get_logger(__name__)


def _respond(
    request: Request,
    status: int,
    code: str,
    title: str,
    detail: str,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> Response:
    if request.url.path.startswith("/api/"):
        body = {"error": detail, "detail": detail, "code": code, **extra}
        return JSONResponse(body, status, headers=headers)
    body = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
        "code": code,
        "request_id": structlog.contextvars.get_contextvars().get("request_id"),
        **extra,
    }
    return JSONResponse(body, status, headers=headers, media_type="application/problem+json")


async def _gateway_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, GatewayError)  # noqa: S101 - registered for this type
    status, extra = exc.status, {}
    if isinstance(exc, SignatureInvalid) and request.url.path.startswith("/api/"):
        status, extra = 400, {"signature_valid": False}  # documented for the first API version
    return _respond(request, status, exc.code, exc.title, exc.detail, exc.headers, **extra)


async def _http_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, HTTPException)  # noqa: S101
    headers = dict(exc.headers) if exc.headers else None
    return _respond(request, exc.status_code, "http_error", str(exc.detail), str(exc.detail), headers)


async def _validation_error(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, RequestValidationError)  # noqa: S101
    # The rejected input stays out of the answer; it may hold a secret.
    errors = [
        {
            "field": ".".join(str(part) for part in error["loc"][1:]) or str(error["loc"][0]),
            "message": error["msg"].removeprefix("Value error, "),
        }
        for error in exc.errors()
    ]
    detail = "; ".join(f"{error['field']}: {error['message']}" for error in errors)
    return _respond(request, 422, "validation_failed", "Invalid request", detail, errors=errors)


async def _unexpected(request: Request, exc: Exception) -> Response:
    log.error("unhandled_error", exc_info=exc)
    return _respond(request, 500, "internal_error", "Internal error", "The gateway could not process the request.")


def install(app: FastAPI) -> None:
    app.add_exception_handler(GatewayError, _gateway_error)
    app.add_exception_handler(HTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(Exception, _unexpected)
