"""Release metadata and the artifact cache."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from srv_gateway.core.cache import MemoryBackend
from srv_gateway.core.errors import GatewayError, NotFound, SignatureInvalid, Unavailable, UpstreamError
from srv_gateway.core.versioning import Version
from srv_gateway.releases.artifactory import Artifactory
from srv_gateway.releases.catalog import Catalog, Release
from srv_gateway.releases.source import Source
from srv_gateway.releases.store import ArtifactStore, CachedFile, LiveStream

from .support import BASE, CREDENTIAL, PACKAGE, REPOSITORY, FakeArtifactory

MIB = 1024 * 1024


@pytest.fixture
async def client(artifactory: FakeArtifactory) -> AsyncIterator[Artifactory]:
    client = Artifactory(timeout=2, transport=artifactory)
    yield client
    await client.close()


def catalog(client: Artifactory, **options: int) -> Catalog:
    return Catalog(client, MemoryBackend(), **{"ttl": 60, "stale_ttl": 600, "cooldown": 0, **options})


def source(artifactory: FakeArtifactory, **changes: Any) -> Source:
    return Source(
        **{
            "app": "lab-mango",
            "base_url": BASE,
            "repository": REPOSITORY,
            "package_name": PACKAGE,
            "public_keys": (artifactory.public_key,),
            "credential": CREDENTIAL,
            **changes,
        }
    )


# ---------------------------------------------------------------- metadata


async def test_reads_a_signed_release(artifactory: FakeArtifactory, client: Artifactory) -> None:
    artifactory.publish("1.9.0")
    artifactory.publish("1.10.0")
    index = await catalog(client).index(source(artifactory))
    assert [entry.version for entry in index.versions] == ["1.10.0", "1.9.0"]
    assert (index.latest, index.signature) == ("1.10.0", "valid")
    release = await catalog(client).release(source(artifactory), Version("1.10.0"))
    assert release.filename == "LabMango-1.10.0.zip"
    assert release.metadata_pinned


async def test_metadata_without_a_digest_is_accepted_but_not_reported_as_pinned(
    artifactory: FakeArtifactory, client: Artifactory
) -> None:
    artifactory.publish("1.0.0", pin=False)  # what the current build tools write
    release = await catalog(client).release(source(artifactory), Version("1.0.0"))
    assert (release.signature, release.metadata_pinned) == ("valid", False)


@pytest.mark.parametrize("tamper", ["unsigned", "changed", "other key"])
async def test_required_signature(artifactory: FakeArtifactory, client: Artifactory, tamper: str) -> None:
    artifactory.publish("1.0.0")
    keys = (artifactory.public_key,)
    if tamper == "unsigned":
        artifactory.write_index(latest="1.0.0", sign=False)
    elif tamper == "changed":
        path = f"tool-metadata/{PACKAGE}/index.json"
        artifactory.files[path] = artifactory.files[path].replace(b'"latest": "1.0.0"', b'"latest": "9.0.0"')
    else:
        keys = (FakeArtifactory().public_key,)
    with pytest.raises(SignatureInvalid):
        await catalog(client).index(source(artifactory, public_keys=keys))
    index = await catalog(client).index(source(artifactory, public_keys=keys, signature_mode="warn"))
    assert index.signature == ("missing" if tamper == "unsigned" else "invalid")


async def test_either_key_works_while_a_key_is_rotated(artifactory: FakeArtifactory, client: Artifactory) -> None:
    artifactory.publish("1.0.0")
    keys = (FakeArtifactory().public_key, artifactory.public_key)
    assert (await catalog(client).index(source(artifactory, public_keys=keys))).signature == "valid"


async def test_metadata_that_differs_from_the_signed_digest_is_refused(
    artifactory: FakeArtifactory, client: Artifactory
) -> None:
    artifactory.publish("1.0.0")
    path = f"tool-metadata/{PACKAGE}/1.0.0/meta.json"
    meta = json.loads(artifactory.files[path])
    meta["checksum"]["value"] = "0" * 64
    artifactory.files[path] = json.dumps(meta).encode()
    with pytest.raises(SignatureInvalid):
        await catalog(client).release(source(artifactory), Version("1.0.0"))


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/artifactory/tools-release/x.zip",
        "http://artifactory.test/artifactory/x.zip",
        "https://artifactory.test:8443/artifactory/x.zip",
        "https://artifactory.test/other/x.zip",
        "https://artifactory.test/artifactory/../admin/x.zip",
        "https://artifactory.test/artifactory/%2e%2e/admin/x.zip",
        "https://user@artifactory.test/artifactory/x.zip",
        "https://artifactory.test/artifactory/x.zip?redirect=1",
        "../../../x.zip",
    ],
)
async def test_credential_is_never_sent_outside_artifactory(
    artifactory: FakeArtifactory, client: Artifactory, url: str
) -> None:
    artifactory.publish("1.0.0", download_url=url)
    with pytest.raises(UpstreamError) as error:
        await catalog(client).release(source(artifactory), Version("1.0.0"))
    assert error.value.code == "metadata_url_not_allowed"


@pytest.mark.parametrize(
    "url",
    [None, f"/tool-packages/{PACKAGE}/{PACKAGE}-1.0.0.zip", "https://artifactory.test:443/artifactory/x.zip"],
)
async def test_relative_and_equivalent_download_urls(
    artifactory: FakeArtifactory, client: Artifactory, url: str | None
) -> None:
    artifactory.publish("1.0.0", download_url=url)
    release = await catalog(client).release(source(artifactory), Version("1.0.0"))
    assert release.download_url.startswith("https://artifactory.test")


@pytest.mark.parametrize(
    "meta",
    [
        {"version": "1.0.1"},
        {"checksum": None},
        {"checksum": {"algorithm": "md5", "value": "0" * 32}},
        {"checksum": {"algorithm": "sha256", "value": "zz"}},
    ],
)
async def test_unusable_metadata_is_refused_and_left_out_of_lists(
    artifactory: FakeArtifactory, client: Artifactory, meta: dict[str, Any]
) -> None:
    artifactory.publish("1.0.0", **meta)
    artifactory.publish("2.0.0")
    releases = catalog(client)
    with pytest.raises(UpstreamError):
        await releases.release(source(artifactory), Version("1.0.0"))
    listed = await releases.releases(source(artifactory), [Version("2.0.0"), Version("1.0.0")])
    assert [release.version for release in listed] == ["2.0.0"]


async def test_unknown_version(artifactory: FakeArtifactory, client: Artifactory) -> None:
    artifactory.publish("1.0.0")
    with pytest.raises(NotFound):
        await catalog(client).release(source(artifactory), Version("5.0.0"))


async def test_parallel_requests_fetch_metadata_once(artifactory: FakeArtifactory, client: Artifactory) -> None:
    artifactory.publish("1.0.0")
    releases = catalog(client)
    await asyncio.gather(*(releases.index(source(artifactory)) for _ in range(20)))
    await asyncio.gather(*(releases.index(source(artifactory), max_age=5) for _ in range(20)))
    assert artifactory.hits("index.json") == 1


async def test_serves_stale_metadata_during_an_outage(artifactory: FakeArtifactory, client: Artifactory) -> None:
    artifactory.publish("1.0.0")
    releases = catalog(client, ttl=0, cooldown=30)
    await releases.index(source(artifactory))
    artifactory.down = True
    assert (await releases.index(source(artifactory))).latest == "1.0.0"
    attempts = len(artifactory.requests)
    await releases.index(source(artifactory))
    assert len(artifactory.requests) == attempts  # cooling down, no further attempts
    with pytest.raises(Unavailable):
        await releases.index(source(artifactory, repository="never-loaded"))


async def test_short_outages_are_retried_and_a_refused_credential_is_not(
    artifactory: FakeArtifactory, client: Artifactory
) -> None:
    artifactory.publish("1.0.0")
    artifactory.status = 503
    with pytest.raises(Unavailable):
        await catalog(client).index(source(artifactory))
    assert len(artifactory.requests) == 3
    artifactory.status, artifactory.requests = None, []
    with pytest.raises(UpstreamError) as error:
        await catalog(client).index(source(artifactory, credential="expired"))
    assert error.value.code == "upstream_unauthorized"
    assert len(artifactory.requests) == 1


# ---------------------------------------------------------------- artifact cache


@pytest.fixture
async def store(client: Artifactory, tmp_path: Path) -> AsyncIterator[ArtifactStore]:
    store = ArtifactStore(client, tmp_path / "artifacts", max_bytes=8 * MIB, max_file_bytes=6 * MIB)
    store.prepare()
    yield store
    await store.close()


async def released(artifactory: FakeArtifactory, client: Artifactory, version: str, content: bytes) -> Release:
    artifactory.publish(version, content)
    return await catalog(client).release(source(artifactory), Version(version))


async def read(content: CachedFile | LiveStream) -> bytes:
    if isinstance(content, CachedFile):
        return content.path.read_bytes()
    return b"".join([chunk async for chunk in content.chunks])


async def settle(store: ArtifactStore) -> None:
    await asyncio.gather(*store._tasks)


async def test_parallel_downloads_share_one_transfer(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    content = bytes(range(256)) * 4096 * 3 + b"tail"
    release = await released(artifactory, client, "1.0.0", content)
    streams = await asyncio.gather(*(store.open(source(artifactory), release) for _ in range(10)))
    assert all(isinstance(stream, LiveStream) and stream.size == len(content) for stream in streams)
    assert await asyncio.gather(*map(read, streams)) == [content] * 10
    await settle(store)
    assert isinstance(cached := await store.open(source(artifactory), release), CachedFile)
    assert await read(cached) == content
    assert artifactory.hits(".zip") == 1


async def test_first_bytes_arrive_before_the_transfer_ends(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    content = b"x" * (3 * MIB)
    release = await released(artifactory, client, "1.0.0", content)
    artifactory.gate = asyncio.Event()
    stream = await store.open(source(artifactory), release)
    assert isinstance(stream, LiveStream)
    first = await asyncio.wait_for(anext(stream.chunks), 5)
    assert 0 < len(first) < len(content)
    artifactory.gate.set()
    assert len(first) + len(await read(stream)) == len(content)


async def test_a_disconnected_client_does_not_stop_the_others(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    content = b"y" * (3 * MIB)
    release = await released(artifactory, client, "1.0.0", content)
    artifactory.gate = asyncio.Event()
    leaving, staying = [await store.open(source(artifactory), release) for _ in range(2)]
    assert isinstance(leaving, LiveStream)
    await anext(leaving.chunks)
    await leaving.chunks.aclose()  # type: ignore[attr-defined]
    artifactory.gate.set()
    assert await read(staying) == content


@pytest.mark.parametrize("damage", ["changed", "short", "long"])
async def test_a_damaged_file_is_never_delivered_completely(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore, damage: str, tmp_path: Path
) -> None:
    content = b"z" * (2 * MIB)
    release = await released(artifactory, client, "1.0.0", content)
    stored = {"changed": content[:-1] + b"!", "short": content[:-1], "long": content + b"!"}[damage]
    artifactory.files[f"tool-packages/{PACKAGE}/{PACKAGE}-1.0.0.zip"] = stored
    received = b""
    with pytest.raises(GatewayError):
        stream = await store.open(source(artifactory), release)
        assert isinstance(stream, LiveStream)
        async for chunk in stream.chunks:
            received += chunk
    assert len(received) < len(content)
    await settle(store)
    assert [path for path in (tmp_path / "artifacts").rglob("*") if path.is_file()] == []


async def test_failed_transfer_can_be_retried(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    release = await released(artifactory, client, "1.0.0", b"content")
    artifactory.down = True
    with pytest.raises(Unavailable):
        await store.open(source(artifactory), release)
    artifactory.down = False
    assert await read(await store.open(source(artifactory), release)) == b"content"


async def test_transfer_that_ends_before_the_reader_starts(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    release = await released(artifactory, client, "1.0.0", b"content")
    stream = await store.open(source(artifactory), release)
    assert isinstance(stream, LiveStream)
    await settle(store)
    assert await read(stream) == b"content"


def test_only_abandoned_partial_files_are_removed_at_startup(store: ArtifactStore, tmp_path: Path) -> None:
    folder = next(tmp_path.rglob("artifacts"), tmp_path / "artifacts") / "ab"
    folder.mkdir(parents=True)
    abandoned, running = folder / "sha256-ab.1.partial", folder / "sha256-ab.2.partial"
    for path in (abandoned, running):
        path.write_bytes(b"part")
    os.utime(abandoned, (0, 0))
    store.prepare()
    assert (abandoned.exists(), running.exists()) == (False, True)


async def test_least_recently_used_files_are_removed(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    releases = []
    for number in range(3):
        release = await released(artifactory, client, f"1.0.{number}", bytes([number]) * (3 * MIB))
        releases.append(release)
        await read(await store.open(source(artifactory), release))
        await settle(store)
        if number == 1:
            await store.open(source(artifactory), releases[0])  # used again, so 1.0.1 is the oldest
        await asyncio.sleep(0.02)
    kept = [isinstance(await store.open(source(artifactory), release), CachedFile) for release in releases]
    assert kept == [True, False, True]


async def test_oversized_file_is_refused(
    artifactory: FakeArtifactory, client: Artifactory, store: ArtifactStore
) -> None:
    release = await released(artifactory, client, "1.0.0", b"0" * (7 * MIB))
    with pytest.raises(UpstreamError) as error:
        await store.open(source(artifactory), release)
    assert error.value.code == "artifact_too_large"
