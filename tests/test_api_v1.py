"""The contract of deployed clients: ``/api/<app>/...``.

The requests are the ones the Lab Mango agent sends. Its login call accepts only status 200, and it
updates whenever ``latest_version`` is newer than its own, whatever ``update_available`` says.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from srv_gateway.services.management import ChannelSpec, ClientPatch

from .conftest import APP, Device, package_spec
from .support import BASE, REPOSITORY, FakeArtifactory

ROOT = f"/api/{APP}"


@pytest.fixture
async def agent(http: httpx.AsyncClient, lab_mango: str) -> dict[str, str]:
    response = await http.post(f"{ROOT}/login", json={"username": "PC-CORP-001", "source": "AGENT_PC-CORP-001"})
    assert response.status_code == 200, response.text  # also on the first sign-in
    body = response.json()
    assert set(body) == {"username", "access", "refresh"}
    return {"Authorization": f"Bearer {body['access']}"}


async def update(http: httpx.AsyncClient, agent: dict[str, str], **body: Any) -> dict[str, Any]:
    response = await http.post(f"{ROOT}/package/update", json=body, headers=agent)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def test_login_errors(http: httpx.AsyncClient, lab_mango: str) -> None:
    missing = await http.post(f"{ROOT}/login", json={})
    assert (missing.status_code, missing.json()["error"]) == (400, "Missing username")
    assert (await http.post(f"{ROOT}/login", content=b"{")).status_code == 400
    assert (await http.post(f"{ROOT}/login", json=["x"])).status_code == 400
    unknown = await http.post("/api/nope/login", json={"username": "PC-1"})
    assert (unknown.status_code, unknown.json()["code"]) == (404, "app_not_found")


async def test_refresh(http: httpx.AsyncClient, lab_mango: str) -> None:
    tokens = (await http.post(f"{ROOT}/login", json={"username": "PC-1"})).json()
    renewed = await http.post(f"{ROOT}/token/refresh", json={"refresh": tokens["refresh"]})
    assert set(renewed.json()) == {"access", "refresh"}
    # A token of the service this gateway replaces: the agent signs in again after a 401.
    assert (await http.post(f"{ROOT}/token/refresh", json={"refresh": "eyJhbGciOi.old.jwt"})).status_code == 401


async def test_configuration(http: httpx.AsyncClient, agent: dict[str, str], manage: Any) -> None:
    async def get(path: str) -> Any:
        return (await http.get(f"{ROOT}/{path}", headers=agent)).json()

    assert await get("prod-server-config") == {
        "frontend_url": "https://labmango.test",
        "backend_url": "https://api.labmango.test",
        "api_key": "sk-backend",
    }
    assert await get("otp-master-code") == {"otp_code": "918273"}
    assert await get("safe-mode-status") == {"safe_mode_enabled": False}
    await manage(lambda m, app: m.put_setting(app, "safe_mode.enabled", True, secret=False))
    assert await get("safe-mode-status") == {"safe_mode_enabled": True}


async def test_secrets_need_the_scope(http: httpx.AsyncClient, enrolled: Callable[..., Awaitable[Device]]) -> None:
    device = await enrolled(scopes=["config:read"])
    config = (await http.get(f"{ROOT}/prod-server-config", headers=device.auth)).json()
    assert (config["frontend_url"], config["api_key"]) == ("https://labmango.test", "")
    assert (await http.get(f"{ROOT}/otp-master-code", headers=device.auth)).status_code == 403
    assert (await http.post(f"{ROOT}/send-otp", json={}, headers=device.auth)).status_code == 403


async def test_everything_needs_a_token(http: httpx.AsyncClient, lab_mango: str) -> None:
    for path in ("prod-server-config", "safe-mode-status", "otp-master-code", "package/latest", "package/list"):
        response = await http.get(f"{ROOT}/{path}")
        assert response.status_code == 401
        assert response.json()["detail"]


async def test_update_and_download(
    http: httpx.AsyncClient, agent: dict[str, str], artifactory: FakeArtifactory
) -> None:
    answer = await update(http, agent, current_version="2.9.0")
    assert answer == {
        "app_name": "LabMango",
        "current_version": "2.9.0",
        "latest_version": "3.0.0",
        "update_available": True,
        "update_type": "major",
        "download_url": f"http://gateway.test/v2/apps/{APP}/releases/3.0.0/files/LabMango-3.0.0.zip",
        "download_token": answer["download_token"],
        "checksum": answer["checksum"],
        "checksum_algorithm": "sha256",
        "size_bytes": len(b"zip of 3.0.0"),
        "released_at": "2026-04-15T08:00:00+00:00",
        "changelog": ["Changes in 3.0.0", "Bug fixes"],
        "requires": {"os": ["windows"], "arch": ["x86_64", "AMD64"]},
        "signature_valid": True,
        "versions": ["3.0.0", "2.10.0", "2.9.0"],
    }
    assert "artifactory-token" not in str(answer)

    bearer = {"Authorization": f"Bearer {answer['download_token']}"}
    for _ in range(2):  # streamed from Artifactory, then from the cache
        file = await http.get(answer["download_url"], headers=bearer)
        assert file.status_code == 200
        assert file.content == b"zip of 3.0.0"
        assert file.headers["content-length"] == "12"
    assert artifactory.hits(".zip") == 1


async def test_update_options(http: httpx.AsyncClient, agent: dict[str, str]) -> None:
    same = await update(http, agent, current_version="3.0.0")
    assert (same["update_available"], same["update_type"]) == (False, "same")

    older = await update(http, agent, current_version="3.0.0", requested_version="2.10.0")
    assert (older["latest_version"], older["update_available"], older["update_type"]) == ("2.10.0", False, "downgrade")
    older = await update(http, agent, current_version="3.0.0", requested_version="2.10.0", allow_downgrade=True)
    assert older["update_available"] is True

    floor = await update(http, agent, current_version="2.9.0", min_version="4.0.0")
    assert floor["update_available"] is False

    bare = await update(http, agent, current_version="2.9.0", include_versions_list="false")
    assert "versions" not in bare
    full = await update(http, agent, current_version="2.9.0", compact=False)
    assert (full["mode"], full["all_versions"][0], full["allow_downgrade"]) == ("metadata", "3.0.0", False)

    query = await http.get(f"{ROOT}/package/update?current_version=2.9.0&compact=true", headers=agent)
    assert query.json()["latest_version"] == "3.0.0"
    missing = await http.post(f"{ROOT}/package/update", json={"requested_version": "9.9.9"}, headers=agent)
    assert missing.status_code == 404


async def test_packages(http: httpx.AsyncClient, agent: dict[str, str]) -> None:
    latest = (await http.get(f"{ROOT}/package/latest", headers=agent)).json()
    assert latest["version"] == "3.0.0"
    assert latest["download_url"] == f"{BASE}/{REPOSITORY}/tool-packages/LabMango/LabMango-3.0.0.zip"
    listed = (await http.get(f"{ROOT}/package/list", headers=agent)).json()
    assert [item["version"] for item in listed] == ["3.0.0", "2.10.0", "2.9.0"]
    assert listed[0] == latest
    names = (await http.get(f"{ROOT}/package/list?include_details=false&force_refresh=true", headers=agent)).json()
    assert names[1] == {"name": "LabMango", "version": "2.10.0"}


async def test_held_back_release_is_not_reported(http: httpx.AsyncClient, agent: dict[str, str], manage: Any) -> None:
    """Otherwise the agent would install it: it compares ``latest_version`` itself."""
    await manage(lambda m, app: m.put_channel(app, "stable", ChannelSpec(rollout_percent=0)))
    answer = await update(http, agent, current_version="2.10.0")
    assert (answer["latest_version"], answer["update_available"]) == ("2.10.0", False)


async def test_recalled_release_is_rolled_back(http: httpx.AsyncClient, agent: dict[str, str], manage: Any) -> None:
    await manage(lambda m, app: m.put_channel(app, "stable", ChannelSpec(blocked_versions=["3.0.0"])))
    answer = await update(http, agent, current_version="3.0.0")
    assert (answer["latest_version"], answer["update_available"]) == ("2.10.0", True)
    assert "3.0.0" not in answer["versions"]


async def test_operator_moves_a_computer_to_another_channel(
    http: httpx.AsyncClient, agent: dict[str, str], manage: Any, artifactory: FakeArtifactory
) -> None:
    artifactory.publish("3.1.0-rc1")
    artifactory.write_index(latest="3.0.0")

    async def move(m: Any, app: Any) -> None:
        rows, _ = await m.clients(app, search="PC-CORP-001", limit=1, after="")
        await m.update_client(app, rows[0], ClientPatch(channel="beta"))

    assert (await update(http, agent, current_version="2.9.0"))["latest_version"] == "3.0.0"
    await manage(move)
    assert (await update(http, agent, current_version="2.9.0"))["latest_version"] == "3.1.0-rc1"


async def test_direct_delivery(
    http: httpx.AsyncClient, agent: dict[str, str], manage: Any, artifactory: FakeArtifactory
) -> None:
    spec = package_spec(artifactory, delivery="direct", direct_credential="read-only-token")
    await manage(lambda m, app: m.set_package(app, spec))
    answer = await update(http, agent, current_version="2.9.0")
    assert answer["download_url"] == f"{BASE}/{REPOSITORY}/tool-packages/LabMango/LabMango-3.0.0.zip"
    assert answer["download_token"] == "read-only-token"


async def test_upstream_problems(http: httpx.AsyncClient, agent: dict[str, str], artifactory: FakeArtifactory) -> None:
    artifactory.write_index(latest="3.0.0", sign=False)
    refused = await http.post(f"{ROOT}/package/update", json={"current_version": "2.9.0"}, headers=agent)
    assert refused.status_code == 400
    assert refused.json()["signature_valid"] is False
    artifactory.down = True
    offline = await http.post(f"{ROOT}/package/update", json={"current_version": "2.9.0"}, headers=agent)
    assert (offline.status_code, offline.json()["error"]) == (503, "Artifactory is not reachable.")


async def test_send_otp(
    http: httpx.AsyncClient, agent: dict[str, str], services: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[tuple[Any, ...]] = []

    async def send(*args: Any, **values: Any) -> None:
        sent.append((args[1], values["code"]))

    monkeypatch.setattr(services.mailer, "send", send)
    response = await http.post(f"{ROOT}/send-otp", json={"username": "abc1kor", "otp": "847291"}, headers=agent)
    assert response.json() == {"message": "OTP sent to abc1kor@company.test"}
    assert sent == [("abc1kor@company.test", "847291")]

    for body in (
        {"username": "abc1kor"},
        {"username": "victim@other.test,abc", "otp": "123456"},
        {"username": "abc\nBcc: x", "otp": "123456"},
        {"username": "abc1kor", "otp": "Visit http://evil.test"},
    ):
        assert (await http.post(f"{ROOT}/send-otp", json=body, headers=agent)).status_code == 400
    codes = [
        (await http.post(f"{ROOT}/send-otp", json={"username": "abc1kor", "otp": "847291"}, headers=agent)).status_code
        for _ in range(5)
    ]
    assert codes[-1] == 429
    assert len(sent) == 5
