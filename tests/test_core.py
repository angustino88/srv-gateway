"""Versions, encryption, tokens, settings and the rate limiter."""

from __future__ import annotations

import time

import pytest
from pydantic import ValidationError

from srv_gateway.core.cache import MemoryBackend, RedisBackend
from srv_gateway.core.crypto import SecretBox, hash_password, verify_password
from srv_gateway.core.errors import Unauthenticated
from srv_gateway.core.keys import generate_encryption_key
from srv_gateway.core.tokens import AUDIENCE_ACCESS, AUDIENCE_DOWNLOAD, TokenSigner, generate_signing_key
from srv_gateway.core.versioning import Version, update_type
from srv_gateway.settings import Settings


def test_versions_sort_by_number_and_put_prereleases_first() -> None:
    texts = ["2.10.0", "2.9.0", "3.0.0", "3.0.0-rc1", "2.9.1-beta"]
    assert [str(v) for v in sorted(map(Version, texts))] == ["2.9.0", "2.9.1-beta", "2.10.0", "3.0.0-rc1", "3.0.0"]


@pytest.mark.parametrize("text", ["", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.3/../x", "1.2.3-", "1.2.3-a..b", "1.2.x"])
def test_unusable_versions_are_rejected(text: str) -> None:
    assert Version.parse(text) is None


@pytest.mark.parametrize(
    ("current", "target", "expected"),
    [
        ("1.0.0", "2.0.0", "major"),
        ("1.0.0", "1.1.0", "minor"),
        ("1.0.0", "1.0.1", "patch"),
        ("1.0.0", "1.0.0", "same"),
        ("1.1.0", "1.0.9", "downgrade"),
        ("1.1.0-rc1", "1.1.0", "advance"),
        (None, "1.0.0", "new"),
        ("1.0.0", None, None),
    ],
)
def test_update_type(current: str | None, target: str | None, expected: str | None) -> None:
    assert update_type(Version.parse(current), Version.parse(target)) == expected


def test_secret_box_rotates_keys_and_binds_values_to_their_place() -> None:
    old, new = generate_encryption_key("old"), generate_encryption_key("new")
    sealed = SecretBox.parse(old).encrypt("token", "app:1")
    ring = SecretBox.parse(f"{new},{old}")
    assert "token" not in sealed
    assert ring.decrypt(sealed, "app:1") == "token"
    assert ring.needs_rotation(sealed)
    assert not ring.needs_rotation(ring.encrypt("token", "app:1"))
    with pytest.raises(ValueError, match="cannot be decrypted"):
        ring.decrypt(sealed, "app:2")
    with pytest.raises(ValueError, match="no encryption key"):
        SecretBox.parse(new).decrypt(sealed, "app:1")


def test_passwords() -> None:
    stored = hash_password("s3cret passphrase")
    assert verify_password(stored, "s3cret passphrase")
    assert not verify_password(stored, "wrong")
    assert not verify_password(None, "timing equaliser")


def test_tokens_are_bound_to_their_audience_and_survive_key_rotation() -> None:
    old_key, new_key = generate_signing_key(), generate_signing_key()
    token = TokenSigner.from_pem(old_key).issue(AUDIENCE_ACCESS, "client", 60, {"app": "x"})
    rotated = TokenSigner.from_pem(new_key + old_key)
    assert rotated.verify(token, AUDIENCE_ACCESS)["app"] == "x"
    assert len(rotated.jwks["keys"]) == 2
    with pytest.raises(Unauthenticated):
        rotated.verify(token, AUDIENCE_DOWNLOAD)
    with pytest.raises(Unauthenticated):
        TokenSigner.from_pem(new_key).verify(token, AUDIENCE_ACCESS)
    with pytest.raises(Unauthenticated) as expired:
        rotated.verify(rotated.issue(AUDIENCE_ACCESS, "client", -60, {}), AUDIENCE_ACCESS)
    assert expired.value.code == "token_expired"


@pytest.mark.parametrize("token", ["", "x", "a.b.c", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."])
def test_malformed_tokens_are_refused(token: str) -> None:
    with pytest.raises(Unauthenticated):
        TokenSigner.from_pem(generate_signing_key()).verify(token, AUDIENCE_ACCESS)


async def test_memory_throttle_allows_a_burst_then_refills(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    backend = MemoryBackend()
    assert [await backend.throttle("k", 3, 60) == 0 for _ in range(4)] == [True, True, True, False]
    assert await backend.throttle("other", 3, 60) == 0
    clock[0] += 20.1
    assert [await backend.throttle("k", 3, 60) == 0 for _ in range(2)] == [True, False]


def test_production_refuses_to_start_without_its_services() -> None:
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None, environment="production")
    for name in ("DATABASE_URL", "REDIS_URL", "ENCRYPTION_KEYS", "SIGNING_KEYS", "PUBLIC_URL"):
        assert f"GATEWAY_{name}" in str(error.value)
    with pytest.raises(ValidationError, match="not SQLite"):
        Settings(
            _env_file=None, environment="production", database_url="sqlite+aiosqlite:///x.db", redis_url="redis://r",
            encryption_keys="k", signing_keys="k", public_url="https://gateway.test",
        )  # fmt: skip


async def test_process_continues_alone_while_redis_is_unreachable() -> None:
    backend = RedisBackend("redis://127.0.0.1:1/0")
    await backend.set("key", {"a": 1}, 60)
    assert await backend.get("key") == {"a": 1}
    waits = [await backend.throttle("name", 2, 60) for _ in range(3)]
    assert waits[:2] == [0, 0]
    assert waits[2] > 0
    assert await backend.ping() is False
    await backend.close()
