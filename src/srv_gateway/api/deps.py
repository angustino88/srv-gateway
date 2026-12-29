"""Request dependencies."""

from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import Depends, Path, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..container import Container
from ..core.errors import NotFound, Unauthenticated
from ..identity.service import OperatorPrincipal, Principal

_bearer = HTTPBearer(auto_error=False, description="Access token from `/v2/auth/token`.")
_operator_bearer = HTTPBearer(auto_error=False, scheme_name="Operator", description="Token from `/v2/admin/session`.")


def get_container(request: Request) -> Container:
    container: Container = request.app.state.container
    return container


Services = Annotated[Container, Depends(get_container)]


def client_ip(request: Request) -> str | None:
    """Address of the caller. ProxyHeadersMiddleware has already applied X-Forwarded-For from trusted proxies."""
    return request.client.host if request.client else None


def base_url(request: Request, services: Services) -> str:
    return services.settings.public_url or str(request.base_url).rstrip("/")


BaseUrl = Annotated[str, Depends(base_url)]
ClientIp = Annotated[str | None, Depends(client_ip)]


async def current_client(
    services: Services, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]
) -> Principal:
    if credentials is None:
        raise Unauthenticated("Send an access token as a bearer token.")
    principal = await services.identity.authenticate(credentials.credentials)
    structlog.contextvars.bind_contextvars(app=principal.app, client=principal.name)
    return principal


CurrentClient = Annotated[Principal, Depends(current_client)]


async def client_of_app(app: Annotated[str, Path(max_length=64)], principal: CurrentClient) -> Principal:
    """The caller, who must belong to the application in the path."""
    if principal.app != app:
        # The same answer as for an unknown application, so clients cannot probe which ones exist.
        raise NotFound(f"There is no application {app!r}.", code="app_not_found")
    return principal


AppClient = Annotated[Principal, Depends(client_of_app)]


async def current_operator(
    services: Services, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_operator_bearer)]
) -> OperatorPrincipal:
    if credentials is None:
        raise Unauthenticated("Sign in first.")
    operator = await services.identity.authenticate_operator(credentials.credentials)
    structlog.contextvars.bind_contextvars(operator=operator.username)
    return operator


CurrentOperator = Annotated[OperatorPrincipal, Depends(current_operator)]
