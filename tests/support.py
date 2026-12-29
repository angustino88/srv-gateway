"""Test doubles: an in-memory Artifactory and a publisher that writes what the build tools write."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE = "https://artifactory.test/artifactory"
REPOSITORY = "tools-release"
PACKAGE = "LabMango"
CREDENTIAL = "artifactory-token"


class _Body(httpx.AsyncByteStream):
    def __init__(self, content: bytes, chunk: int, gate: asyncio.Event | None) -> None:
        self._content, self._chunk, self._gate = content, chunk, gate

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for start in range(0, len(self._content), self._chunk):
            if start and self._gate is not None:
                await self._gate.wait()
            yield self._content[start : start + self._chunk]


class FakeArtifactory(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []
        self.status: int | None = None  # answer everything with this status
        self.down = False
        self.gate: asyncio.Event | None = None  # holds bodies back after their first chunk
        self.key = Ed25519PrivateKey.generate()
        self.versions: list[dict[str, Any]] = []

    # ---- transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        if self.status is not None:
            return httpx.Response(self.status, request=request)
        if request.headers.get("authorization") != f"Bearer {CREDENTIAL}":
            return httpx.Response(401, request=request)
        content = self.files.get(str(request.url).removeprefix(f"{BASE}/{REPOSITORY}/"))
        if content is None:
            return httpx.Response(404, request=request)
        return httpx.Response(
            200,
            headers={"Content-Length": str(len(content))},
            stream=_Body(content, 1024 * 1024, self.gate),
            request=request,
        )

    def hits(self, suffix: str) -> int:
        return sum(str(request.url).endswith(suffix) for request in self.requests)

    # ---- publisher

    @property
    def public_key(self) -> str:
        return (
            self.key.public_key()
            .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            .decode()
        )

    def publish(self, version: str, content: bytes | None = None, /, *, pin: bool = True, **meta: Any) -> bytes:
        content = f"zip of {version}".encode() if content is None else content
        filename = f"{PACKAGE}-{version}.zip"
        document = {
            "name": PACKAGE,
            "version": version,
            "released_at": "2026-04-15T08:00:00+00:00",
            "download_url": f"{BASE}/{REPOSITORY}/tool-packages/{PACKAGE}/{filename}",
            "size_bytes": len(content),
            "checksum": {"algorithm": "sha256", "value": hashlib.sha256(content).hexdigest()},
            "requires": {"os": ["windows"], "arch": ["x86_64", "AMD64"]},
            "changelog": [f"Changes in {version}", "Bug fixes"],
            **meta,
        }
        raw = json.dumps(document, indent=2).encode()
        self.files[f"tool-metadata/{PACKAGE}/{version}/meta.json"] = raw
        self.files[f"tool-packages/{PACKAGE}/{filename}"] = content
        entry = {"version": version, "metadata_url": f"{version}/meta.json"}
        if pin:
            entry["metadata_sha256"] = hashlib.sha256(raw).hexdigest()
        self.versions = [item for item in self.versions if item["version"] != version] + [entry]
        self.write_index(latest=version)
        return content

    def write_index(self, *, latest: str, sign: bool = True, **extra: Any) -> None:
        index: dict[str, Any] = {"latest": latest, "versions": self.versions, **extra}
        if sign:
            payload = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
            index["signature"] = base64.b64encode(self.key.sign(payload)).decode()
        self.files[f"tool-metadata/{PACKAGE}/index.json"] = json.dumps(index, sort_keys=True, indent=2).encode()
