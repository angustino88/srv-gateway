"""The current API: configuration, releases, downloads and passcodes."""

from __future__ import annotations

import re
import uuid
from collections.abc import Awaitable, Callable
from email.message import EmailMessage
from typing import Any

import aiosmtplib
import httpx
import pytest

from srv_gateway.container import Container
from srv_gateway.services.management import AppSpec, ChannelSpec

from .conftest import APP, Device, package_spec
from .support import FakeArtifactory

Enroll = Callable[..., Awaitable[Device]]
ROOT = f"/v2/apps/{APP}"


async def check(http: httpx.AsyncClient, device: Device, **body: Any) -> dict[str, Any]:
    response = await http.post(f"{ROOT}/updates/check", json=body, headers=device.auth)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


async def test_configuration_leaves_secrets_out_and_supports_etags(
    http: httpx.AsyncClient, enrolled: Enroll, manage: Any
) -> None:
    device = await enrolled()
    response = await http.get(f"{ROOT}/config", headers=device.auth)
    assert response.json()["settings"] == {
        "otp.email_domain": "company.test",
        "safe_mode.enabled": False,
        "server.backend_url": "https://api.labmango.test",
        "server.frontend_url": "https://labmango.test",
    }
    known = {**device.auth, "If-None-Match": response.headers["etag"]}
    unchanged = await http.get(f"{ROOT}/config", headers=known)
    assert (unchanged.status_code, unchanged.content) == (304, b"")
    await manage(lambda m, app: m.put_setting(app, "safe_mode.enabled", True, secret=False))
    assert (await http.get(f"{ROOT}/config", headers=known)).json()["settings"]["safe_mode.enabled"] is True


async def test_secrets(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    allowed, denied = await enrolled("PC-1"), await enrolled("PC-2", scopes=["config:read"])
    answer = await http.get(f"{ROOT}/secrets/server.api_key", headers=allowed.auth)
    assert answer.json() == {"key": "server.api_key", "value": "sk-backend"}
    assert answer.headers["cache-control"] == "no-store"
    assert (await http.get(f"{ROOT}/secrets/server.api_key", headers=denied.auth)).status_code == 403
    assert (await http.get(f"{ROOT}/secrets/none", headers=allowed.auth)).status_code == 404


async def test_applications_are_isolated(
    http: httpx.AsyncClient, enrolled: Enroll, services: Container, artifactory: FakeArtifactory
) -> None:
    from srv_gateway.services.management import Management

    async with services.db.transaction() as session:
        manage = Management(session, services.box, "test")
        other = await manage.create_app(AppSpec(slug="other-tool", name="Other tool"))
        await manage.set_package(other, package_spec(artifactory))
        await manage.put_setting(other, "private", "value", secret=False)
    device = await enrolled()
    known = await http.get("/v2/apps/other-tool/config", headers=device.auth)
    unknown = await http.get("/v2/apps/no-such-tool/config", headers=device.auth)
    assert known.status_code == unknown.status_code == 404
    assert known.json()["code"] == unknown.json()["code"]

    download = (await check(http, device, current_version="2.9.0"))["download"]
    moved = download["url"].replace(APP, "other-tool")
    assert (await http.get(moved, headers={"Authorization": f"Bearer {download['token']}"})).status_code == 401


async def test_releases(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled()
    page = (await http.get(f"{ROOT}/releases?limit=2", headers=device.auth)).json()
    assert [item["version"] for item in page["items"]] == ["3.0.0", "2.10.0"]
    assert (page["next_offset"], page["items"][0]["metadata_pinned"]) == (2, True)
    assert "download_url" not in page["items"][0]
    rest = (await http.get(f"{ROOT}/releases?limit=2&offset=2", headers=device.auth)).json()
    assert ([item["version"] for item in rest["items"]], rest["next_offset"]) == (["2.9.0"], None)

    latest = (await http.get(f"{ROOT}/releases/latest", headers=device.auth)).json()
    assert latest["release"]["version"] == "3.0.0"
    assert (await http.get(f"{ROOT}/releases/2.9.0", headers=device.auth)).status_code == 200
    assert (await http.get(f"{ROOT}/releases/8.0.0", headers=device.auth)).status_code == 404
    assert (await http.get(f"{ROOT}/releases/nonsense", headers=device.auth)).status_code == 422
    assert (await http.get(f"{ROOT}/releases?channel=nope", headers=device.auth)).status_code == 400


async def test_update_check(http: httpx.AsyncClient, enrolled: Enroll, manage: Any) -> None:
    device = await enrolled()
    offer = await check(http, device, current_version="2.9.0", os="windows", arch="AMD64")
    assert (offer["target_version"], offer["update_available"], offer["reason"]) == ("3.0.0", True, "update")
    assert offer["release"]["checksum"] and offer["download"]["token"]

    current = await check(http, device, current_version="3.0.0")
    assert (current["reason"], current["release"], current["download"]) == ("up_to_date", None, None)
    linux = await check(http, device, current_version="2.9.0", os="linux")
    assert (linux["reason"], linux["update_available"]) == ("incompatible", False)

    await manage(lambda m, app: m.put_channel(app, "stable", ChannelSpec(minimum_version="2.10.0", rollout_percent=0)))
    urgent = await check(http, device, current_version="2.9.0")
    assert (urgent["mandatory"], urgent["reason"]) == (True, "mandatory")
    waiting = await check(http, device, current_version="2.10.0")
    assert (waiting["reason"], waiting["target_version"]) == ("rollout_pending", "2.10.0")
    invalid = await http.post(f"{ROOT}/updates/check", json={"current_version": "latest"}, headers=device.auth)
    assert (invalid.status_code, invalid.json()["errors"][0]["field"]) == (422, "current_version")


async def test_download_token_opens_one_file_only(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    device = await enrolled()
    download = (await check(http, device, current_version="2.9.0"))["download"]
    bearer = {"Authorization": f"Bearer {download['token']}"}
    assert (await http.get(download["url"], headers=bearer)).content == b"zip of 3.0.0"
    assert (await http.get(download["url"])).status_code == 401
    assert (await http.get(download["url"], headers=device.auth)).status_code == 401
    assert (await http.get(download["url"].replace("3.0.0", "2.10.0"), headers=bearer)).status_code == 401
    assert (await http.get(download["url"].replace(".zip", ".exe"), headers=bearer)).status_code == 404
    assert (await http.get(f"{ROOT}/config", headers=bearer)).status_code == 401


async def test_ranges_and_head_of_a_cached_file(http: httpx.AsyncClient, enrolled: Enroll) -> None:
    download = (await check(http, await enrolled(), current_version="2.9.0"))["download"]
    bearer = {"Authorization": f"Bearer {download['token']}"}
    head = await http.head(download["url"], headers=bearer)
    assert (head.status_code, head.content, head.headers["content-length"]) == (200, b"", "12")
    whole = await http.get(download["url"], headers=bearer)
    part = await http.get(download["url"], headers={**bearer, "Range": "bytes=4-5", "If-Range": whole.headers["etag"]})
    assert (part.status_code, part.content, part.headers["content-range"]) == (206, b"of", "bytes 4-5/12")


async def test_a_recalled_release_can_no_longer_be_downloaded(
    http: httpx.AsyncClient, enrolled: Enroll, manage: Any
) -> None:
    download = (await check(http, await enrolled(), current_version="2.9.0"))["download"]
    await manage(lambda m, app: m.put_channel(app, "stable", ChannelSpec(blocked_versions=["3.0.0"])))
    response = await http.get(download["url"], headers={"Authorization": f"Bearer {download['token']}"})
    assert response.status_code == 404


async def test_signing_a_client_out_ends_its_downloads(http: httpx.AsyncClient, enrolled: Enroll, manage: Any) -> None:
    device = await enrolled()
    download = (await check(http, device, current_version="2.9.0"))["download"]

    async def revoke(m: Any, app: Any) -> None:
        rows, _ = await m.clients(app, search=device.name, limit=1, after="")
        await m.revoke_client_sessions(app, rows[0])

    await manage(revoke)
    response = await http.get(download["url"], headers={"Authorization": f"Bearer {download['token']}"})
    assert response.status_code == 401


# ---------------------------------------------------------------- passcodes


@pytest.fixture
def mailbox(services: Container, monkeypatch: pytest.MonkeyPatch) -> list[EmailMessage]:
    messages: list[EmailMessage] = []

    async def send(message: EmailMessage, **_: Any) -> None:
        messages.append(message)

    services.settings.smtp_host = "mail.test"
    monkeypatch.setattr(aiosmtplib, "send", send)
    return messages


async def start(http: httpx.AsyncClient, device: Device, mailbox: list[EmailMessage]) -> tuple[str, str]:
    response = await http.post(f"{ROOT}/otp/challenges", json={"username": "abc1kor"}, headers=device.auth)
    assert response.status_code == 201, response.text
    text = mailbox[-1].get_body(("plain",))
    assert text is not None
    code = re.search(r"\b\d{6}\b", text.get_content())
    assert code is not None
    assert code[0] not in response.text
    return response.json()["challenge_id"], code[0]


async def verify(http: httpx.AsyncClient, device: Device, challenge: str, code: str) -> httpx.Response:
    return await http.post(f"{ROOT}/otp/challenges/{challenge}/verify", json={"code": code}, headers=device.auth)


async def test_passcode(http: httpx.AsyncClient, enrolled: Enroll, mailbox: list[EmailMessage]) -> None:
    device, other = await enrolled("PC-1"), await enrolled("PC-2")
    challenge, code = await start(http, device, mailbox)
    assert mailbox[0]["To"] == "abc1kor@company.test"
    html = mailbox[0].get_body(("html",))
    assert html is not None and code in html.get_content()

    assert (await verify(http, other, challenge, code)).status_code == 404
    assert (await verify(http, device, challenge, "0000")).json() == {"verified": False}
    assert (await verify(http, device, challenge, code)).json() == {"verified": True}
    assert (await verify(http, device, challenge, code)).status_code == 404


async def test_passcode_allows_five_attempts(
    http: httpx.AsyncClient, enrolled: Enroll, mailbox: list[EmailMessage]
) -> None:
    device = await enrolled()
    challenge, code = await start(http, device, mailbox)
    for _ in range(5):
        assert (await verify(http, device, challenge, "wrong")).json() == {"verified": False}
    assert (await verify(http, device, challenge, code)).status_code == 404
    assert (await verify(http, device, str(uuid.uuid4()), code)).status_code == 404


async def test_master_code_is_checked_on_the_server_and_audited(
    http: httpx.AsyncClient, enrolled: Enroll, mailbox: list[EmailMessage], operator: Any
) -> None:
    device = await enrolled(scopes=["otp:send"])
    challenge, _ = await start(http, device, mailbox)
    assert (await verify(http, device, challenge, "918273")).json() == {"verified": True}
    events = (await http.get(f"/v2/admin/audit?app={APP}", headers=await operator())).json()
    event = next(item for item in events if item["action"] == "otp.verified")
    assert (event["target"], event["detail"]) == ("abc1kor", {"method": "master_code"})


async def test_mail_failure_does_not_reveal_details(
    http: httpx.AsyncClient, enrolled: Enroll, services: Container, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fail(*_: Any, **__: Any) -> None:
        raise aiosmtplib.SMTPAuthenticationError(535, "internal mail host details")

    services.settings.smtp_host = "mail.test"
    monkeypatch.setattr(aiosmtplib, "send", fail)
    device = await enrolled()
    response = await http.post(f"{ROOT}/otp/challenges", json={"username": "abc1kor"}, headers=device.auth)
    assert (response.status_code, response.json()["code"]) == (503, "mail_failed")
    assert "internal" not in response.text
