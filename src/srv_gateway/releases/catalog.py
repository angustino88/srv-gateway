"""Release metadata: fetched from Artifactory, verified, cached and served stale during an outage.

Layout, as written by the publishing tools::

    <repository>/<metadata_dir>/<package>/index.json              signed list of versions
    <repository>/<metadata_dir>/<package>/<version>/meta.json     one release

The signature covers ``index.json`` only. An index entry may also carry ``metadata_sha256``, the digest
of its ``meta.json``. The signature then extends to the release's checksum and download URL.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any
from weakref import WeakValueDictionary

import structlog
from pydantic import BaseModel

from ..core import metrics
from ..core.cache import Backend
from ..core.errors import GatewayError, NotFound, SignatureInvalid, Unavailable, UpstreamError
from ..core.versioning import Version
from .artifactory import Artifactory
from .signature import SignatureStatus, check_index
from .source import FILENAME, Source

log = structlog.get_logger(__name__)

_DIGEST_LENGTH = {"sha256": 64, "sha512": 128}
_HEX = re.compile(r"[0-9a-f]+")
# A refresh asked for by a client still accepts metadata this young, so clients cannot hammer Artifactory.
CLIENT_REFRESH_MAX_AGE = 5


class IndexEntry(BaseModel):
    version: str
    metadata_url: str
    metadata_sha256: str | None = None


class ReleaseIndex(BaseModel):
    latest: str | None
    versions: list[IndexEntry]  # newest first
    signature: SignatureStatus

    def find(self, version: Version) -> IndexEntry | None:
        return next((entry for entry in self.versions if Version(entry.version) == version), None)


class Release(BaseModel):
    name: str
    version: str
    download_url: str  # in Artifactory
    filename: str
    checksum: str
    checksum_algorithm: str
    size_bytes: int | None = None
    released_at: str | None = None
    requires: dict[str, Any] | None = None
    changelog: list[str] = []
    signature: SignatureStatus
    metadata_pinned: bool  # meta.json matched the digest in the index


def _parse_object(raw: bytes, what: str) -> dict[str, Any]:
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise UpstreamError(f"{what} is not valid JSON.", code="metadata_invalid") from exc
    if not isinstance(data, dict):
        raise UpstreamError(f"{what} is not a JSON object.", code="metadata_invalid")
    return data


class Catalog:
    def __init__(self, artifactory: Artifactory, cache: Backend, *, ttl: int, stale_ttl: int, cooldown: int) -> None:
        self._artifactory = artifactory
        self._cache = cache
        self._ttl = ttl
        self._stale_ttl = stale_ttl
        self._cooldown = cooldown
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    async def index(self, source: Source, *, max_age: float | None = None) -> ReleaseIndex:
        async def produce() -> dict[str, Any]:
            raw = await self._artifactory.fetch_metadata(source, source.index_url)
            return self._read_index(source, raw).model_dump()

        return ReleaseIndex.model_validate(await self._cached(source, "index", produce, max_age=max_age))

    async def release(self, source: Source, version: Version) -> Release:
        index = await self.index(source)
        entry = index.find(version)
        if entry is None:
            raise NotFound(f"Version {version} is not published.", code="version_not_found")

        async def produce() -> dict[str, Any]:
            raw = await self._artifactory.fetch_metadata(source, entry.metadata_url)
            return self._read_release(source, index, entry, raw).model_dump()

        # The digest is part of the key, so republished metadata is not mixed with a cached copy.
        key = f"release:{entry.version}:{entry.metadata_sha256 or '-'}:{index.signature}"
        return Release.model_validate(await self._cached(source, key, produce))

    async def releases(self, source: Source, versions: list[Version]) -> list[Release]:
        """Details of several releases. A release with broken metadata is left out and logged."""
        slots = asyncio.Semaphore(8)

        async def load(version: Version) -> Release | None:
            async with slots:
                try:
                    return await self.release(source, version)
                except Unavailable:
                    raise
                except GatewayError as exc:
                    log.warning("release_skipped", app=source.app, version=str(version), reason=exc.code)
                    return None

        loaded = await asyncio.gather(*(load(version) for version in versions))
        return [release for release in loaded if release is not None]

    # ---------------------------------------------------------------- parsing

    @staticmethod
    def _read_index(source: Source, raw: bytes) -> ReleaseIndex:
        data = _parse_object(raw, "index.json")
        status: SignatureStatus = "unchecked"
        if source.signature_mode != "off":
            status = check_index(data, source.public_keys)
            if status != "valid" and (source.signature_mode == "require" or status != "unchecked"):
                metrics.SIGNATURE_FAILURES.labels(source.app).inc()
                log.error("index_signature_failed", app=source.app, status=status, mode=source.signature_mode)
                if source.signature_mode == "require":
                    raise SignatureInvalid(f"The signature of index.json is {status}.")

        entries: dict[Version, IndexEntry] = {}
        versions = data.get("versions")
        for item in versions if isinstance(versions, list) else []:
            fields = item if isinstance(item, dict) else {"version": item}
            version = Version.parse(fields.get("version"))
            if version is None:
                log.warning("index_entry_skipped", app=source.app, version=str(fields.get("version"))[:80])
                continue
            digest = fields.get("metadata_sha256")
            entries[version] = IndexEntry(
                version=str(version),
                metadata_url=source.resolve(
                    str(fields.get("metadata_url") or f"{version}/meta.json"), source.metadata_url
                ),
                metadata_sha256=digest.lower() if isinstance(digest, str) else None,
            )
        latest = Version.parse(data.get("latest"))
        return ReleaseIndex(
            latest=str(latest) if latest in entries else None,
            versions=[entries[version] for version in sorted(entries, reverse=True)],
            signature=status,
        )

    @staticmethod
    def _read_release(source: Source, index: ReleaseIndex, entry: IndexEntry, raw: bytes) -> Release:
        pinned = False
        if entry.metadata_sha256 and source.signature_mode != "off":
            if hashlib.sha256(raw).hexdigest() != entry.metadata_sha256:
                metrics.SIGNATURE_FAILURES.labels(source.app).inc()
                log.error("release_digest_mismatch", app=source.app, version=entry.version)
                raise SignatureInvalid(f"meta.json of {entry.version} does not match the signed index.")
            pinned = index.signature == "valid"

        data = _parse_object(raw, f"meta.json of {entry.version}")
        checksum = data.get("checksum")
        checksum = checksum if isinstance(checksum, dict) else {}
        algorithm, digest = str(checksum.get("algorithm", "")).lower(), str(checksum.get("value", "")).lower()
        if data.get("version") != entry.version:
            raise UpstreamError(f"meta.json of {entry.version} names another version.", code="metadata_invalid")
        if len(digest) != _DIGEST_LENGTH.get(algorithm, -1) or not _HEX.fullmatch(digest):
            raise UpstreamError(f"meta.json of {entry.version} has no usable checksum.", code="metadata_invalid")

        reference = data.get("download_url") or (
            f"{source.package_dir}/{source.package_name}/{source.package_name}-{entry.version}.zip"
        )
        url = source.resolve(str(reference), source.repository_url)
        filename = url.rsplit("/", 1)[-1]
        if not FILENAME.fullmatch(filename):
            raise UpstreamError(f"meta.json of {entry.version} has an unusable file name.", code="metadata_invalid")

        size, changelog, requires = data.get("size_bytes"), data.get("changelog"), data.get("requires")
        if isinstance(changelog, str):
            changelog = [changelog]
        return Release(
            name=str(data.get("name") or source.package_name),
            version=entry.version,
            download_url=url,
            filename=filename,
            checksum=digest,
            checksum_algorithm=algorithm,
            size_bytes=size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
            released_at=str(data["released_at"]) if data.get("released_at") else None,
            requires=requires if isinstance(requires, dict) else None,
            changelog=[str(line) for line in changelog] if isinstance(changelog, list) else [],
            signature=index.signature,
            metadata_pinned=pinned,
        )

    # ---------------------------------------------------------------- caching

    async def _cached(
        self,
        source: Source,
        kind: str,
        produce: Callable[[], Awaitable[dict[str, Any]]],
        *,
        max_age: float | None = None,
    ) -> dict[str, Any]:
        key = f"meta:{source.fingerprint}:{kind}"
        max_age = self._ttl if max_age is None else max_age

        entry = await self._cache.get(key)
        if entry and time.time() - entry["at"] < max_age:
            return dict(entry["value"])

        # One request per process fetches; the others wait and reuse its result.
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            entry = await self._cache.get(key)
            if entry and time.time() - entry["at"] < max_age:
                return dict(entry["value"])

            cooldown_key = f"meta:{source.fingerprint}:cooldown"
            try:
                if self._cooldown and await self._cache.get(cooldown_key):
                    raise Unavailable("Artifactory is not reachable.", code="upstream_unavailable")
                value = await produce()
            except Unavailable:
                if self._cooldown:
                    await self._cache.set(cooldown_key, True, self._cooldown)
                if entry:
                    metrics.STALE_METADATA.labels(source.app).inc()
                    log.warning("serving_stale_metadata", app=source.app, age_seconds=int(time.time() - entry["at"]))
                    return dict(entry["value"])
                raise
            await self._cache.set(key, {"at": time.time(), "value": value}, self._ttl + self._stale_ttl)
            return value
