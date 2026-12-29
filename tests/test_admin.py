"""Administration, manifests and system endpoints."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from srv_gateway.container import Container
from srv_gateway.core.crypto import SecretBox
from srv_gateway.core.keys import generate_encryption_key
from srv_gateway.services.management import AppSpec, ChannelSpec, Management, OperatorPatch, PackageSpec
from srv_gateway.services.manifest import apply_manifest, load_manifest

from .conftest import APP, PASSWORD
from .support import FakeArtifactory

ROOT = f"/v2/admin/apps/{APP}"
EXAMPLE = Path(__file__).parent.parent / "apps" / "lab-mango.example.yaml"


async def test_sign_in(http: httpx.AsyncClient, operator: Any, services: Container) -> None:
    headers = await operator("viewer")
    assert (await http.get("/v2/admin/session", headers=headers)).json() == {"username": "viewer", "role": "viewer"}
    for body in ({"username": "viewer", "password": "wrong"}, {"username": "nobody", "password": PASSWORD}):
        response = await http.post("/v2/admin/session", json=body)
        assert (response.status_code, response.json()["code"]) == (401, "invalid_credentials")
    await operator("admin")
    async with services.db.transaction() as session:
        await Management(session, services.box, "test").update_operator("viewer", OperatorPatch(role="operator"))
    assert (await http.get("/v2/admin/session", headers=headers)).status_code == 401  # signs in again


async def test_roles(http: httpx.AsyncClient, operator: Any, lab_mango: str) -> None:
    viewer, runner, admin = await operator("viewer"), await operator("operator"), await operator("admin")
    calls: list[tuple[str, str, Any, tuple[int, int, int]]] = [
        ("GET", f"{ROOT}/settings", None, (200, 200, 200)),
        ("PUT", f"{ROOT}/channels/stable", {"rollout_percent": 50}, (403, 200, 200)),
        ("PUT", f"{ROOT}/settings/safe_mode.enabled", {"value": True}, (403, 204, 204)),
        ("PUT", f"{ROOT}/settings/new.secret", {"value": "x", "secret": True}, (403, 403, 204)),
        ("PUT", f"{ROOT}/settings/server.api_key", {"value": "x"}, (403, 403, 204)),
        ("PATCH", ROOT, {"name": "Lab Mango"}, (403, 403, 200)),
        ("POST", f"{ROOT}/enrollment-tokens", {}, (403, 403, 201)),
        ("GET", "/v2/admin/operators", None, (403, 403, 200)),
    ]
    for method, path, body, expected in calls:
        for headers, status in zip((viewer, runner, admin), expected, strict=True):
            response = await http.request(method, path, json=body, headers=headers)
            assert response.status_code == status, (method, path, response.text)
        assert (await http.request(method, path, json=body)).status_code == 401


async def test_secrets_are_never_returned(http: httpx.AsyncClient, operator: Any, lab_mango: str) -> None:
    headers = await operator()
    await http.put(f"{ROOT}/settings/extra.token", json={"value": "hidden-value", "secret": True}, headers=headers)
    for path in (ROOT, f"{ROOT}/settings", "/v2/admin/audit?limit=200"):
        text = (await http.get(path, headers=headers)).text
        for secret in ("hidden-value", "sk-backend", "918273", "artifactory-token"):
            assert secret not in text
    package = (await http.get(ROOT, headers=headers)).json()["package"]
    assert (package["credential_set"], package["direct_credential_set"]) == (True, False)


async def test_package_source_keeps_its_credential_when_omitted(
    http: httpx.AsyncClient, operator: Any, lab_mango: str, artifactory: FakeArtifactory
) -> None:
    headers = await operator()
    package = (await http.get(ROOT, headers=headers)).json()["package"]
    body = {key: value for key, value in package.items() if not key.endswith("_set")}
    kept = await http.put(f"{ROOT}/package", json=body, headers=headers)
    assert kept.json()["package"]["credential_set"] is True
    assert (await http.get(f"{ROOT}/catalog", headers=headers)).json()["error"] is None
    moved = await http.put(f"{ROOT}/package", json={**body, "base_url": "https://evil.test/a"}, headers=headers)
    assert (moved.status_code, moved.json()["code"]) == (400, "credential_required")
    removed = await http.put(f"{ROOT}/package", json={**body, "credential": ""}, headers=headers)
    assert removed.json()["package"]["credential_set"] is False


async def test_catalog_shows_where_channels_point_and_what_devices_run(
    http: httpx.AsyncClient, operator: Any, lab_mango: str, artifactory: FakeArtifactory
) -> None:
    headers = await operator()
    tokens = (await http.post(f"/api/{APP}/login", json={"username": "PC-1"})).json()
    bearer = {"Authorization": f"Bearer {tokens['access']}"}
    await http.post(f"/api/{APP}/package/update", json={"current_version": "2.9.0"}, headers=bearer)
    catalog = (await http.get(f"{ROOT}/catalog", headers=headers)).json()
    assert {item["channel"]["name"]: item["head"] for item in catalog["channels"]} == {
        "beta": "3.0.0", "stable": "3.0.0",
    }  # fmt: skip
    assert {item["version"]: item["devices"] for item in catalog["releases"]} == {"3.0.0": 0, "2.10.0": 0, "2.9.0": 1}
    artifactory.write_index(latest="3.0.0", sign=False)
    broken = (await http.get(f"{ROOT}/catalog?refresh=true", headers=headers)).json()
    assert (broken["releases"], bool(broken["error"])) == ([], True)


async def test_clients(http: httpx.AsyncClient, operator: Any, lab_mango: str) -> None:
    headers = await operator()
    created = await http.post(
        f"{ROOT}/clients",
        json={"name": "report-job", "kind": "service", "scopes": ["service:reports"]},
        headers=headers,
    )
    assert created.status_code == 201
    client, secret = created.json()["client"], created.json()["client_secret"]
    assert secret.startswith("gws_")
    assert (await http.post(f"{ROOT}/clients", json={"name": "report-job"}, headers=headers)).status_code == 409
    for bad in ({"scopes": ["everything"]}, {"channel": "nope"}):
        path = f"{ROOT}/clients/{client['id']}"
        assert (await http.patch(path, json=bad, headers=headers)).status_code in (400, 422)

    reset = await http.post(f"{ROOT}/clients/{client['id']}/secret", headers=headers)
    grant = {"grant_type": "client_secret", "app": APP, "client": "report-job"}
    assert (await http.post("/v2/auth/token", json={**grant, "client_secret": secret})).status_code == 401
    fresh = {**grant, "client_secret": reset.json()["client_secret"]}
    assert (await http.post("/v2/auth/token", json=fresh)).status_code == 200

    for name in ("a-1", "a-2", "a_3"):
        await http.post(f"{ROOT}/clients", json={"name": name}, headers=headers)
    page = (await http.get(f"{ROOT}/clients?search=a-&limit=1", headers=headers)).json()
    assert (page["items"][0]["name"], page["total"], page["next_after"]) == ("a-1", 2, "a-1")
    rest = (await http.get(f"{ROOT}/clients?search=a-&limit=1&after=a-1", headers=headers)).json()
    assert (rest["items"][0]["name"], rest["next_after"]) == ("a-2", None)


async def test_removing_a_channel_moves_its_clients_to_stable(
    http: httpx.AsyncClient, operator: Any, lab_mango: str
) -> None:
    headers = await operator()
    await http.post(f"{ROOT}/clients", json={"name": "PC-1", "channel": "beta"}, headers=headers)
    assert (await http.delete(f"{ROOT}/channels/beta", headers=headers)).status_code == 204
    clients = (await http.get(f"{ROOT}/clients", headers=headers)).json()["items"]
    assert clients[0]["channel"] == "stable"
    assert (await http.delete(f"{ROOT}/channels/stable", headers=headers)).status_code == 409


async def test_last_admin_cannot_be_removed(http: httpx.AsyncClient, operator: Any) -> None:
    headers = await operator()
    response = await http.patch("/v2/admin/operators/admin", json={"role": "viewer"}, headers=headers)
    assert (response.status_code, response.json()["code"]) == (409, "last_admin")
    assert (await http.get("/v2/admin/session", headers=headers)).status_code == 200  # nothing was saved


async def test_audit_pages_from_newest_to_oldest(http: httpx.AsyncClient, operator: Any, lab_mango: str) -> None:
    headers = await operator()
    first = (await http.get("/v2/admin/audit?limit=3", headers=headers)).json()
    second = (await http.get(f"/v2/admin/audit?limit=3&before={first[-1]['id']}", headers=headers)).json()
    assert first[0]["action"] == "operator.signed_in"
    assert first[0]["ip"] == "10.1.2.3"
    assert not {item["id"] for item in first} & {item["id"] for item in second}


@pytest.mark.parametrize(
    "change",
    [
        {"base_url": "ftp://x"},
        {"base_url": "https://user:pw@artifactory.test/a"},
        {"repository": "../secret"},
        {"public_keys": ["nonsense"]},
        {"public_keys": []},
        {"package_name": "a/b"},
        {"unknown": 1},
    ],
)
def test_invalid_package_sources(change: dict[str, Any]) -> None:
    valid = {
        "base_url": "https://artifactory.test/artifactory",
        "repository": "tools",
        "package_name": "Tool",
        "public_keys": [FakeArtifactory().public_key],
    }
    PackageSpec.model_validate(valid)
    with pytest.raises(ValidationError):
        PackageSpec.model_validate({**valid, **change})


def test_a_channel_cannot_pin_a_blocked_version() -> None:
    with pytest.raises(ValidationError):
        ChannelSpec(pinned_version="1.0.0", blocked_versions=["1.0.0"])


# ---------------------------------------------------------------- manifests and keys


async def test_example_manifest_can_be_applied_twice(services: Container, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="LABMANGO_ARTIFACTORY_TOKEN is not set"):
        load_manifest(EXAMPLE)
    for name in ("LABMANGO_ARTIFACTORY_TOKEN", "LABMANGO_SERVER_API_KEY", "LABMANGO_OTP_MASTER_CODE"):
        monkeypatch.setenv(name, "from-environment")
    manifest = load_manifest(EXAMPLE)
    for exists in (False, True):
        async with services.db.transaction() as session:
            manage = Management(session, services.box, "test")
            await apply_manifest(manage, manifest, exists=exists)
            if exists:
                await manage.put_channel(await manage.app(APP), "extra", ChannelSpec())
    source, policy = await services.releases.load(APP, "beta")
    assert (source.credential, policy.include_prerelease) == ("from-environment", True)


async def test_reencrypt_moves_secrets_to_the_new_key(services: Container, lab_mango: str) -> None:
    new_key = generate_encryption_key("k2")
    ring = SecretBox.parse(f"{new_key},{(services.settings.data_dir / 'keys' / 'encryption.key').read_text()}")
    async with services.db.transaction() as session:
        assert await Management(session, ring, "test").reencrypt() == 3
    async with services.db.transaction() as session:
        manage = Management(session, SecretBox.parse(new_key), "test")
        package = (await manage.app(APP)).package
        assert package is not None
        assert package.credential_encrypted.startswith("v1:k2:")
        assert await manage.reencrypt() == 0


# ---------------------------------------------------------------- system


async def test_health_and_metrics(http: httpx.AsyncClient, services: Container, lab_mango: str) -> None:
    assert (await http.get("/")).json()["service"] == "srv-gateway"
    assert (await http.get("/livez")).status_code == 200
    assert (await http.get("/readyz")).json() == {"status": "ok", "checks": {"database": "ok", "cache": "ok"}}
    await http.get(f"/v2/apps/{APP}/config")
    text = (await http.get("/metrics")).text
    assert 'route="/v2/apps/{app}/config"' in text
    services.settings.metrics_token = type(services.settings.metrics_token)("scrape")
    assert (await http.get("/metrics")).status_code == 401
    assert (await http.get("/metrics", headers={"Authorization": "Bearer scrape"})).status_code == 200


async def test_not_ready_without_a_database(
    http: httpx.AsyncClient, services: Container, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail() -> None:
        raise ConnectionError

    monkeypatch.setattr(services.db, "ping", fail)
    assert (await http.get("/readyz")).status_code == 503


async def test_errors_carry_a_request_id_and_no_input(http: httpx.AsyncClient) -> None:
    sent = {"X-Request-ID": "abcdef-123456"}
    response = await http.post("/v2/auth/token", json={"grant_type": "client_secret", "client_secret": 5}, headers=sent)
    assert response.status_code == 422
    assert response.json()["request_id"] == response.headers["x-request-id"] == "abcdef-123456"
    replaced = await http.get("/nowhere", headers={"X-Request-ID": "bad id"})
    assert (replaced.status_code, " " in replaced.headers["x-request-id"]) == (404, False)
    assert (await http.post("/v2/auth/token", content=b"x" * 300_000)).status_code == 413


async def test_unexpected_errors_are_not_exposed(
    http: httpx.AsyncClient, services: Container, monkeypatch: pytest.MonkeyPatch, lab_mango: str
) -> None:
    async def fail(*_: Any) -> None:
        raise RuntimeError("internal detail")

    monkeypatch.setattr(services.identity, "sign_in", fail)
    response = await http.post(f"/api/{APP}/login", json={"username": "PC-1"})
    assert response.status_code == 500
    assert "internal detail" not in response.text


async def test_console_has_a_strict_content_policy(http: httpx.AsyncClient) -> None:
    page = await http.get("/console/")
    assert page.status_code == 200
    assert "script-src 'self'" in page.headers["content-security-policy"]


async def test_app_names_are_unique(services: Container, lab_mango: str) -> None:
    from srv_gateway.core.errors import Conflict

    async with services.db.transaction() as session:
        with pytest.raises(Conflict):
            await Management(session, services.box, "test").create_app(AppSpec(slug=APP, name="Again"))
