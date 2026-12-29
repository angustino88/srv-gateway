"""Read-through cache of release files on local disk.

Files are stored under their digest, so a cached file is always the exact release that was published.
The first request for a file starts one transfer from Artifactory. That request, and any others arriving
meanwhile, stream the same partial file as it grows. A lab updating fifty computers costs one upstream
download, and the first computer does not wait for the whole file.

The last part of a file is held back until its digest is verified. If verification fails the response ends
early, so no client ever receives a complete corrupted file.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import structlog

from ..core import metrics
from ..core.errors import GatewayError, Unavailable, UpstreamError
from .artifactory import Artifactory
from .catalog import Release
from .source import Source

log = structlog.get_logger(__name__)

_CHUNK = 1024 * 1024
_HOLD_BACK = 64 * 1024
_PARTIAL_SUFFIX = ".partial"
_ABANDONED_AFTER = 3600  # seconds without a write


@dataclass(frozen=True)
class CachedFile:
    path: Path


@dataclass(frozen=True)
class LiveStream:
    size: int | None
    chunks: AsyncIterator[bytes]


class _Transfer:
    """One running download from Artifactory, followed by any number of readers."""

    def __init__(self, partial: Path, final: Path) -> None:
        self.partial = partial
        self.final = final
        self.size: int | None = None
        self.written = 0
        self.started = False
        self.finished = False
        self.error: GatewayError | None = None
        self.changed = asyncio.Condition()

    async def update(self, **values: object) -> None:
        async with self.changed:
            for name, value in values.items():
                setattr(self, name, value)
            self.changed.notify_all()

    @property
    def readable(self) -> int:
        return self.written if self.finished and self.error is None else max(self.written - _HOLD_BACK, 0)

    async def wait_started(self) -> None:
        async with self.changed:
            await self.changed.wait_for(lambda: self.started or self.finished)
        if self.error is not None:
            raise self.error

    async def _wait_past(self, offset: int) -> None:
        async with self.changed:
            await self.changed.wait_for(lambda: self.finished or self.readable > offset)

    def _open(self) -> BinaryIO:
        # A short transfer can end, and its file get its final name, before the reader starts.
        for path in (self.partial, self.final):
            try:
                return path.open("rb")
            except FileNotFoundError:
                continue
        raise self.error or Unavailable("The file is no longer cached.", code="artifact_cache_failed")

    async def follow(self) -> AsyncIterator[bytes]:
        handle = await asyncio.to_thread(self._open)
        try:
            offset = 0
            while True:
                await self._wait_past(offset)
                if self.error is not None:
                    raise self.error
                if offset >= self.readable:
                    return
                chunk = await asyncio.to_thread(handle.read, min(_CHUNK, self.readable - offset))
                offset += len(chunk)
                yield chunk
        finally:
            handle.close()


class ArtifactStore:
    def __init__(self, artifactory: Artifactory, directory: Path, *, max_bytes: int, max_file_bytes: int) -> None:
        self._artifactory = artifactory
        self._directory = directory
        self._max_bytes = max_bytes
        self._max_file_bytes = max_file_bytes
        self._transfers: dict[Path, _Transfer] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def prepare(self) -> None:
        """Create the directory and remove partial files of processes that were killed.

        Replicas may share the directory, so a partial file that is still being written stays.
        """
        self._directory.mkdir(parents=True, exist_ok=True)
        files = self._files()
        for modified, _, path in files:
            if path.suffix == _PARTIAL_SUFFIX and time.time() - modified > _ABANDONED_AFTER:
                path.unlink(missing_ok=True)
        metrics.ARTIFACT_CACHE_BYTES.set(sum(size for _, size, _ in files))

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def _path(self, release: Release) -> Path:
        return self._directory / release.checksum[:2] / f"{release.checksum_algorithm}-{release.checksum}"

    async def open(self, source: Source, release: Release) -> CachedFile | LiveStream:
        path = self._path(release)
        transfer = self._transfers.get(path)
        if transfer is None:
            if await asyncio.to_thread(self._touch, path):
                metrics.ARTIFACT_REQUESTS.labels(source.app, "cache").inc()
                return CachedFile(path)
            # No await between this check and registration, so two requests cannot both start a transfer.
            transfer = self._transfers.get(path)
        if transfer is None:
            transfer = _Transfer(path.with_name(f"{path.name}.{uuid.uuid4().hex}{_PARTIAL_SUFFIX}"), path)
            self._transfers[path] = transfer
            # The task belongs to the store: a client that disconnects does not cancel it for the others.
            task = asyncio.create_task(self._fill(source, release, path, transfer))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            metrics.ARTIFACT_REQUESTS.labels(source.app, "upstream").inc()
        else:
            metrics.ARTIFACT_REQUESTS.labels(source.app, "shared").inc()
        await transfer.wait_started()
        return LiveStream(transfer.size, transfer.follow())

    @staticmethod
    def _touch(path: Path) -> bool:
        """True when the file is cached. Marks it as recently used."""
        try:
            os.utime(path)
        except FileNotFoundError:
            return False
        return True

    async def _fill(self, source: Source, release: Release, path: Path, transfer: _Transfer) -> None:
        error: GatewayError | None = None
        try:
            await self._transfer(source, release, transfer)
            await asyncio.to_thread(os.replace, transfer.partial, path)
        except GatewayError as exc:
            error = exc
        except OSError as exc:
            log.exception("artifact_cache_failed", app=source.app, version=release.version)
            error = Unavailable("The gateway could not store the file.", code="artifact_cache_failed")
            error.__cause__ = exc
        except asyncio.CancelledError:
            error = Unavailable("The gateway is shutting down.")
            raise
        finally:
            self._transfers.pop(path, None)
            await asyncio.shield(transfer.update(error=error, finished=True))
            if error is not None:
                metrics.ARTIFACT_FILL_ERRORS.labels(error.code).inc()
                log.error("artifact_transfer_failed", app=source.app, version=release.version, reason=error.code)
                # Readers keep the file open; on POSIX removing the name is safe.
                transfer.partial.unlink(missing_ok=True)
        log.info("artifact_cached", app=source.app, version=release.version, size_bytes=transfer.written)
        await asyncio.to_thread(self._evict, path)

    async def _transfer(self, source: Source, release: Release, transfer: _Transfer) -> None:
        await asyncio.to_thread(transfer.partial.parent.mkdir, parents=True, exist_ok=True)
        digest = hashlib.new(release.checksum_algorithm)
        async with self._artifactory.open_artifact(source, release.download_url) as response:
            announced = response.headers.get("content-length", "")
            size = int(announced) if announced.isdigit() else release.size_bytes
            if release.size_bytes is not None and size != release.size_bytes:
                raise UpstreamError("The file does not have the published size.", code="artifact_size_mismatch")
            limit = size if size is not None else self._max_file_bytes
            if limit > self._max_file_bytes:
                raise UpstreamError("The file is larger than the gateway allows.", code="artifact_too_large")

            with await asyncio.to_thread(transfer.partial.open, "wb") as handle:

                def write(chunk: bytes) -> None:
                    digest.update(chunk)
                    handle.write(chunk)
                    handle.flush()  # readers open the file separately

                await transfer.update(size=size, started=True)
                async for chunk in response.aiter_bytes(_CHUNK):
                    if transfer.written + len(chunk) > limit:
                        raise UpstreamError("The file is larger than announced.", code="artifact_size_mismatch")
                    await asyncio.to_thread(write, chunk)
                    await transfer.update(written=transfer.written + len(chunk))
        if size is not None and transfer.written != size:
            raise UpstreamError("The file is shorter than announced.", code="artifact_size_mismatch")
        if digest.hexdigest() != release.checksum:
            raise UpstreamError("The file does not match its published checksum.", code="artifact_checksum_mismatch")

    def _files(self) -> list[tuple[float, int, Path]]:
        files = []
        for path in self._directory.glob("*/*"):
            try:
                stat = path.stat()
            except FileNotFoundError:
                continue
            files.append((stat.st_mtime, stat.st_size, path))
        return sorted(files)

    def _evict(self, keep: Path) -> None:
        """Remove the least recently used files until the cache fits. Never the file just stored."""
        files = self._files()
        total = sum(size for _, size, _ in files)
        for _, size, path in files:
            if total <= self._max_bytes:
                break
            if path == keep or path.suffix == _PARTIAL_SUFFIX:
                continue
            path.unlink(missing_ok=True)
            total -= size
        metrics.ARTIFACT_CACHE_BYTES.set(total)
