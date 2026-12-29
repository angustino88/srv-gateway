"""Errors raised by the domain code. The API layer turns them into RFC 9457 problem responses."""

from __future__ import annotations


class GatewayError(Exception):
    """Base error. ``detail`` is sent to the client, so it never holds secrets or upstream bodies."""

    status = 500
    code = "internal_error"
    title = "Internal error"

    def __init__(self, detail: str = "", *, code: str | None = None, headers: dict[str, str] | None = None) -> None:
        super().__init__(detail or self.title)
        self.detail = detail or self.title
        self.code = code or self.code
        self.headers = headers or {}


class InvalidRequest(GatewayError):
    status, code, title = 400, "invalid_request", "Invalid request"


class Unauthenticated(GatewayError):
    status, code, title = 401, "unauthenticated", "Authentication required"

    def __init__(self, detail: str = "", *, code: str | None = None) -> None:
        super().__init__(detail, code=code, headers={"WWW-Authenticate": "Bearer"})


class Forbidden(GatewayError):
    status, code, title = 403, "forbidden", "Not allowed"


class NotFound(GatewayError):
    status, code, title = 404, "not_found", "Not found"


class Conflict(GatewayError):
    status, code, title = 409, "conflict", "Conflict"


class RateLimited(GatewayError):
    status, code, title = 429, "rate_limited", "Too many requests"

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"Try again in {retry_after} s.", headers={"Retry-After": str(retry_after)})


class UpstreamError(GatewayError):
    """Artifactory answered, but with something the gateway cannot use."""

    status, code, title = 502, "upstream_error", "Upstream error"


class SignatureInvalid(UpstreamError):
    code, title = "signature_invalid", "Signature verification failed"


class Unavailable(GatewayError):
    status, code, title = 503, "unavailable", "Temporarily unavailable"
