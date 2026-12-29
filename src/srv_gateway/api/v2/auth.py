"""Sign-in, enrollment and token verification."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import BaseModel, Field, SecretStr

from ...core.errors import Forbidden
from ...identity.service import TokenPair
from ..deps import ClientIp, CurrentClient, Services

router = APIRouter(prefix="/v2/auth", tags=["Authentication"])
well_known = APIRouter(tags=["Authentication"])


class SecretGrant(BaseModel):
    grant_type: Literal["client_secret"]
    app: str = Field(max_length=64, examples=["lab-mango"])
    client: str = Field(max_length=128, examples=["PC-LAB-001"])
    client_secret: SecretStr = Field(min_length=1, max_length=256)


class RefreshGrant(BaseModel):
    grant_type: Literal["refresh_token"]
    app: str = Field(max_length=64)
    refresh_token: SecretStr = Field(min_length=1, max_length=4096)


class Tokens(BaseModel):
    client: str
    access_token: str
    refresh_token: str = Field(description="Works once. Store the new one after every refresh.")
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    scope: str

    @classmethod
    def of(cls, pair: TokenPair) -> Tokens:
        return cls(
            client=pair.client,
            access_token=pair.access,
            refresh_token=pair.refresh,
            expires_in=pair.expires_in,
            scope=" ".join(pair.scopes),
        )


@router.post("/token")
async def create_token(
    grant: Annotated[SecretGrant | RefreshGrant, Field(discriminator="grant_type")], services: Services, ip: ClientIp
) -> Tokens:
    """Exchange a client secret or a refresh token for an access token."""
    if isinstance(grant, RefreshGrant):
        return Tokens.of(await services.identity.refresh(grant.app, grant.refresh_token.get_secret_value(), ip))
    return Tokens.of(
        await services.identity.sign_in(grant.app, grant.client, grant.client_secret.get_secret_value(), ip)
    )


class Enrollment(BaseModel):
    app: str = Field(max_length=64)
    client: str = Field(max_length=128, description="Name of the device, unique in the application.")
    enrollment_token: SecretStr = Field(min_length=1, max_length=256)


class Enrolled(BaseModel):
    client: str
    client_secret: str = Field(description="Shown once. Keep it in the operating system's credential store.")
    scope: str
    channel: str


@router.post("/enroll", status_code=201)
async def enroll(body: Enrollment, services: Services, ip: ClientIp) -> Enrolled:
    """Exchange an enrollment token for the device's own secret."""
    client, secret = await services.identity.enroll(body.app, body.enrollment_token.get_secret_value(), body.client, ip)
    return Enrolled(client=client.name, client_secret=secret, scope=" ".join(client.scopes), channel=client.channel)


@router.get("/verify", responses={200: {"description": "Allowed; see the X-Gateway-* headers."}})
async def verify(
    principal: CurrentClient,
    scope: Annotated[str | None, Query(description="Scope the caller must hold.")] = None,
    app: Annotated[str | None, Query(description="Application the caller must belong to.")] = None,
) -> Response:
    """For the edge proxy (Traefik ForwardAuth): may this caller reach an internal service?"""
    if app is not None and principal.app != app:
        raise Forbidden("This client belongs to another application.")
    if scope is not None:
        principal.require(scope)
    return Response(
        headers={
            "X-Gateway-App": principal.app,
            "X-Gateway-Client": principal.name,
            "X-Gateway-Client-Id": str(principal.client_id),
            "X-Gateway-Scopes": " ".join(sorted(principal.scopes)),
        }
    )


@router.get("/me")
async def me(principal: CurrentClient) -> dict[str, Any]:
    """The identity behind the access token."""
    return {
        "app": principal.app,
        "client": principal.name,
        "kind": principal.kind,
        "scopes": sorted(principal.scopes),
        "channel": principal.channel,
    }


@well_known.get("/.well-known/jwks.json")
async def jwks(services: Services, request: Request, response: Response) -> dict[str, Any]:
    """Public keys for services that verify access tokens themselves."""
    response.headers["Cache-Control"] = "public, max-age=300"
    return services.signer.jwks
