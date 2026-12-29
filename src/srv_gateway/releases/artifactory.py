"""HTTP access to Artifactory."""

from __future__ import annotations

import asyncio
import base64
import random
import ssl
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import structlog

from ..core import metrics
from ..core.errors import GatewayError, NotFound, Unavailable, UpstreamError
from .source import Source

log = structlog.get_logger(__name__)

_MAX_METADATA_BYTES = 2 * 1024 * 1024
_ATTEMPTS = 3
_RETRY_STATUS = frozenset({429, 502, 503, 504})


def _error_for(status: int) -> GatewayError | None:
    if status == 200:
        return None
    if status in (401, 403):
        return UpstreamError("Artifactory refused the gateway's credential.", code="upstream_unauthorized")
    if status == 404:
        return NotFound("Not found in Artifactory.", code="upstream_not_found")
    if status >= 500 or status == 429:
        return Unavailable("Artifactory is not available.", code="upstream_unavailable")
    return UpstreamError(f"Artifactory answered with status {status}.")


class Artifactory:
    def __init__(
        self, *, timeout: float, ca_file: Path | None = None, transport: httpx.AsyncBaseTransport | None = None
    ):
        self._deadline = timeout
        self._client = httpx.AsyncClient(
            transport=transport,
            verify=ssl.create_default_context(cafile=str(ca_file)) if ca_file else True,
            timeout=httpx.Timeout(timeout, read=60),
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
            headers={"User-Agent": "srv-gateway", "Accept-Encoding": "identity"},
            # Artifactory Cloud redirects downloads to object storage. httpx drops the credential when a
            # redirect leaves the original host.
            follow_redirects=True,
            max_redirects=3,
        )

    async def close(self) -> None:
        await self._client.aclose()

    @staticmethod
    def _auth(source: Source) -> dict[str, str]:
        if not source.credential:
            return {}
        if source.username:
            basic = base64.b64encode(f"{source.username}:{source.credential}".encode()).decode()
            return {"Authorization": f"Basic {basic}"}
        # Artifactory removed creation of API keys in 7.98; access, identity and reference tokens use Bearer.
        return {"Authorization": f"Bearer {source.credential}"}

    async def fetch_metadata(self, source: Source, url: str) -> bytes:
        """GET a small document, retrying short outages within one overall deadline."""
        started = time.perf_counter()
        result = "error"
        try:
            async with asyncio.timeout(self._deadline):
                for attempt in range(1, _ATTEMPTS + 1):
                    try:
                        body = await self._get(source, url)
                        result = "ok"
                        return body
                    except Unavailable, httpx.TransportError:
                        if attempt == _ATTEMPTS:
                            raise
                    await asyncio.sleep(0.2 * 2**attempt * random.uniform(0.5, 1))  # noqa: S311 - jitter
        except (TimeoutError, httpx.HTTPError) as exc:
            log.warning("upstream_failed", app=source.app, url=url, error=type(exc).__name__)
            raise Unavailable("Artifactory is not reachable.", code="upstream_unavailable") from exc
        except GatewayError as exc:
            result = exc.code
            log.warning("upstream_failed", app=source.app, url=url, error=exc.code)
            raise
        finally:
            metrics.UPSTREAM.labels("metadata", result).observe(time.perf_counter() - started)
        raise AssertionError("unreachable")

    async def _get(self, source: Source, url: str) -> bytes:
        async with self._client.stream("GET", url, headers=self._auth(source)) as response:
            if error := _error_for(response.status_code):
                raise error
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > _MAX_METADATA_BYTES:
                    raise UpstreamError("Release metadata is too large.")
            return bytes(body)

    @asynccontextmanager
    async def open_artifact(self, source: Source, url: str) -> AsyncIterator[httpx.Response]:
        try:
            async with self._client.stream("GET", url, headers=self._auth(source)) as response:
                if error := _error_for(response.status_code):
                    raise error
                yield response
        except httpx.HTTPError as exc:
            log.warning("upstream_failed", app=source.app, url=url, error=type(exc).__name__)
            raise Unavailable("The transfer from Artifactory failed.", code="upstream_unavailable") from exc
