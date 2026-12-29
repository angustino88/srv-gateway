"""Sign-in, enrollment, refresh tokens and token verification."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI
from sqlalchemy import update

from srv_gateway.container import Container
from srv_gateway.db.models import EnrollmentToken, RefreshToken, utcnow
from srv_gateway.services.management import AppPatch, AuthSpec, ClientPatch, ClientSpec, EnrollmentSpec

from .conftest import APP, Device

Enroll = Callable[..., Awaitable[Device]]


async def token(http: httpx.AsyncClient, **grant: str) -> httpx.Response:
    return await http.post("/v2/auth/token", json={"app": APP, **grant})


async def refresh(http: httpx.AsyncClient, value: str) -> httpx.Response:
    return await token(http, grant_type="refresh_token", refresh_token=value)


async def test_client_signs_in_with_its_secret(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled(scopes=["config:read", "service:reports"])
    me = (await http.get("/v2/auth/me", headers=device.auth)).json()
    assert me == {
        "app": APP, "client": "PC-1", "kind": "device", "channel": "stable",
        "scopes": ["config:read", "service:reports"],
    }  # fmt: skip
    wrong = await token(http, grant_type="client_secret", client="PC-1", client_secret="gws_wrong")
    unknown = await token(http, grant_type="client_secret", client="PC-2", client_secret="gws_wrong")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]
    assert wrong.headers["content-type"] == "application/problem+json"


async def test_other_services_can_verify_access_tokens(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled(scopes=["service:reports"])
    keys = jwt.PyJWKSet.from_dict((await http.get("/.well-known/jwks.json")).json())
    kid = jwt.get_unverified_header(device.access)["kid"]
    claims = jwt.decode(device.access, keys[kid], algorithms=["EdDSA"], audience="srv-gateway", issuer="srv-gateway")
    assert (claims["app"], claims["name"], claims["scope"]) == (APP, "PC-1", "service:reports")


async def test_refresh_token_works_once(http: httpx.AsyncClient, enrolled: Enroll, services: Container) -> None:
    device = await enrolled()
    services.settings.refresh_reuse_grace = 0
    renewed = (await refresh(http, device.refresh)).json()
    assert renewed["refresh_token"] != device.refresh
    await asyncio.sleep(0.01)

    assert (await refresh(http, device.refresh)).status_code == 401
    # Reuse means the token leaked, so everything issued to this client stops working.
    assert (await refresh(http, renewed["refresh_token"])).status_code == 401
    bearer = {"Authorization": f"Bearer {renewed['access_token']}"}
    assert (await http.get("/v2/auth/me", headers=bearer)).json()["code"] == "token_revoked"
    again = await token(http, grant_type="client_secret", client=device.name, client_secret=device.secret)
    assert again.status_code == 200


async def test_parallel_refresh_is_not_mistaken_for_theft(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled()
    responses = await asyncio.gather(*(refresh(http, device.refresh) for _ in range(4)))
    assert [response.status_code for response in responses] == [200] * 4
    assert (await refresh(http, responses[0].json()["refresh_token"])).status_code == 200


async def test_expired_refresh_tokens_are_refused_and_removed(
    http: httpx.AsyncClient, enrolled: Enroll, services: Container
) -> None:
    device = await enrolled()
    async with services.db.transaction() as session:
        await session.execute(update(RefreshToken).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert (await refresh(http, device.refresh)).status_code == 401
    assert await services.identity.delete_expired() == 1


async def test_access_and_refresh_tokens_are_not_interchangeable(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled()
    assert (await http.get("/v2/auth/me", headers={"Authorization": f"Bearer {device.refresh}"})).status_code == 401
    assert (await refresh(http, device.access)).status_code == 401
    assert (await http.get("/v2/admin/apps", headers=device.auth)).status_code == 401


async def test_operator_changes_apply_to_the_next_request(
    http: httpx.AsyncClient, enrolled: Enroll, manage: Any
) -> None:
    device = await enrolled()

    async def patch(**changes: Any) -> None:
        async def change(m: Any, app: Any) -> None:
            rows, _ = await m.clients(app, search=device.name, limit=1, after="")
            await m.update_client(app, rows[0], ClientPatch(**changes))

        await manage(change)

    await patch(scopes=["config:read"])
    denied = await http.get(f"/v2/apps/{APP}/releases", headers=device.auth)
    assert (denied.status_code, denied.json()["code"]) == (403, "insufficient_scope")
    await patch(enabled=False)
    assert (await http.get("/v2/auth/me", headers=device.auth)).status_code == 401
    assert (await refresh(http, device.refresh)).status_code == 401


# ---------------------------------------------------------------- passwordless


async def login(http: httpx.AsyncClient, **body: str) -> httpx.Response:
    return await http.post(f"/api/{APP}/login", json=body)


async def test_passwordless_only_from_allowed_networks(app: FastAPI, http: httpx.AsyncClient, lab_mango: str) -> None:
    assert (await login(http, username="PC-9")).status_code == 200
    outside = httpx.ASGITransport(app=app, client=("203.0.113.5", 1))
    async with httpx.AsyncClient(transport=outside, base_url="http://gateway.test") as other:
        assert (await login(other, username="PC-9")).status_code == 401
        # The header is ignored because this peer is not a trusted proxy.
        spoofed = await other.post(
            f"/api/{APP}/login", json={"username": "PC-9"}, headers={"X-Forwarded-For": "10.0.0.1"}
        )
        assert spoofed.status_code == 401
    proxy = httpx.ASGITransport(app=app, client=("127.0.0.1", 1))
    async with httpx.AsyncClient(transport=proxy, base_url="http://gateway.test") as edge:
        for address, status in (("10.0.0.1", 200), ("203.0.113.5", 401)):
            response = await edge.post(
                f"/api/{APP}/login", json={"username": "PC-9"}, headers={"X-Forwarded-For": address}
            )
            assert response.status_code == status


async def test_a_client_with_a_secret_cannot_fall_back_to_passwordless(
    http: httpx.AsyncClient, enrolled: Enroll
) -> None:
    device = await enrolled("PC-1")
    assert (await login(http, username="PC-1")).status_code == 401
    assert (await login(http, username="PC-1", password="wrong")).status_code == 401
    assert (await login(http, username="PC-1", password=device.secret)).status_code == 200


async def test_turning_passwordless_off_ends_those_sessions(
    http: httpx.AsyncClient, manage: Any, lab_mango: str
) -> None:
    tokens = (await login(http, username="PC-9")).json()
    await manage(lambda m, app: m.update_app(app, AppPatch(auth=AuthSpec())))
    headers = {"Authorization": f"Bearer {tokens['access']}"}
    assert (await http.get("/v2/auth/me", headers=headers)).status_code == 401
    assert (await http.post(f"/api/{APP}/token/refresh", json={"refresh": tokens["refresh"]})).status_code == 401


async def test_parallel_first_sign_ins_create_one_client(http: httpx.AsyncClient, manage: Any, lab_mango: str) -> None:
    responses = await asyncio.gather(*(login(http, username="PC-NEW") for _ in range(6)))
    assert {response.status_code for response in responses} == {200}
    _, total = await manage(lambda m, app: m.clients(app, search="PC-NEW", limit=10, after=""))
    assert total == 1


@pytest.mark.parametrize("name", ["", " ", "a b", "a\nb", "../x", "x" * 129, "<script>"])
async def test_unusable_client_names(http: httpx.AsyncClient, lab_mango: str, name: str) -> None:
    assert (await login(http, username=name)).status_code == 400


# ---------------------------------------------------------------- enrollment


async def enroll(http: httpx.AsyncClient, name: str, value: str) -> httpx.Response:
    return await http.post("/v2/auth/enroll", json={"app": APP, "client": name, "enrollment_token": value})


async def test_enrollment_gives_each_device_its_own_secret(
    http: httpx.AsyncClient, manage: Any, lab_mango: str
) -> None:
    await login(http, username="PC-1")  # known already, without a secret
    spec = EnrollmentSpec(max_uses=2, scopes=["package:read"], channel="beta")
    _, value = await manage(lambda m, app: m.create_enrollment_token(app, spec))

    first = await enroll(http, "PC-1", value)
    assert first.status_code == 201
    assert (await login(http, username="PC-1")).status_code == 401
    signed_in = await token(
        http, grant_type="client_secret", client="PC-1", client_secret=first.json()["client_secret"]
    )
    assert signed_in.json()["scope"] == "package:read"

    assert (await enroll(http, "PC-1", value)).json()["code"] == "client_already_enrolled"
    second = await enroll(http, "PC-2", value)
    assert (second.status_code, second.json()["channel"]) == (201, "beta")
    assert (await enroll(http, "PC-3", value)).status_code == 401  # used up; the refusal above did not count


async def test_parallel_enrollment_cannot_exceed_the_limit(
    http: httpx.AsyncClient, manage: Any, lab_mango: str
) -> None:
    _, value = await manage(lambda m, app: m.create_enrollment_token(app, EnrollmentSpec(max_uses=3)))
    responses = await asyncio.gather(*(enroll(http, f"PC-{number}", value) for number in range(8)))
    assert sorted(response.status_code for response in responses) == [201] * 3 + [401] * 5


async def test_expired_and_revoked_enrollment_tokens(
    http: httpx.AsyncClient, manage: Any, services: Container, lab_mango: str
) -> None:
    row, revoked = await manage(lambda m, app: m.create_enrollment_token(app, EnrollmentSpec()))
    await manage(lambda m, app: m.revoke_enrollment_token(app, row.id))
    assert (await enroll(http, "PC-1", revoked)).status_code == 401
    _, expired = await manage(lambda m, app: m.create_enrollment_token(app, EnrollmentSpec()))
    async with services.db.transaction() as session:
        await session.execute(update(EnrollmentToken).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert (await enroll(http, "PC-1", expired)).status_code == 401


# ---------------------------------------------------------------- edge proxy


async def test_forward_auth(http: httpx.AsyncClient, enrolled: Enroll, manage: Any) -> None:
    device = await enrolled(scopes=["service:reports"])
    allowed = await http.get("/v2/auth/verify?scope=service:reports", headers=device.auth)
    assert allowed.status_code == 200
    assert allowed.headers["x-gateway-client"] == "PC-1"
    assert allowed.headers["x-gateway-app"] == APP
    assert (await http.get("/v2/auth/verify?scope=service:other", headers=device.auth)).status_code == 403
    assert (await http.get("/v2/auth/verify?app=other", headers=device.auth)).status_code == 403
    assert (await http.get("/v2/auth/verify")).status_code == 401


async def test_sign_in_is_rate_limited(http: httpx.AsyncClient, manage: Any, lab_mango: str) -> None:
    await manage(lambda m, app: m.create_client(app, ClientSpec(name="PC-1")))
    codes = [(await login(http, username="PC-1", password="guess")).status_code for _ in range(21)]
    assert codes == [401] * 20 + [429]
    limited = await login(http, username="PC-1", password="guess")
    assert int(limited.headers["retry-after"]) >= 1
    assert (await login(http, username="PC-2")).status_code == 200
