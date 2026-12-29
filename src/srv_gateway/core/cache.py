"""Shared cache and rate limiter, on Redis or in process.

When Redis is unreachable, each process continues with a cache and limits of its own, so an outage does
not stop clients or flood Artifactory. Failures are logged and counted.
"""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

from . import metrics

log = structlog.get_logger(__name__)

# Generic cell rate algorithm: one timestamp per key, smooth refill, no counter reset spikes.
# Redis' own clock is used so replicas with clock skew still agree.
_GCRA = """
local now = redis.call('TIME'); now = now[1] * 1000 + math.floor(now[2] / 1000)
local interval, burst = tonumber(ARGV[1]), tonumber(ARGV[2])
local tat = math.max(tonumber(redis.call('GET', KEYS[1]) or now), now)
local allow_at = tat + interval - interval * burst
if allow_at > now then return math.ceil(allow_at - now) end
redis.call('SET', KEYS[1], tat + interval, 'PX', math.ceil(tat + interval - now) + 1000)
return 0
"""


class Backend(Protocol):
    async def get(self, key: str) -> Any | None: ...
    async def set(self, key: str, value: Any, ttl: int) -> None: ...
    async def delete(self, key: str) -> None: ...
    async def throttle(self, key: str, limit: int, period: int) -> int:
        """Count one use. Returns 0 when allowed, else the milliseconds to wait."""
        ...

    async def ping(self) -> bool: ...
    async def close(self) -> None: ...


class MemoryBackend:
    """For development, tests and a single replica."""

    _MAX_ENTRIES = 50_000

    def __init__(self) -> None:
        self._values: dict[str, tuple[float, str]] = {}
        self._arrivals: dict[str, float] = {}

    async def get(self, key: str) -> Any | None:
        entry = self._values.get(key)
        if entry is None or entry[0] < time.monotonic():
            self._values.pop(key, None)
            return None
        return json.loads(entry[1])

    async def set(self, key: str, value: Any, ttl: int) -> None:
        now = time.monotonic()
        if len(self._values) >= self._MAX_ENTRIES:
            self._values = {k: v for k, v in self._values.items() if v[0] >= now}
        self._values[key] = (now + ttl, json.dumps(value))

    async def delete(self, key: str) -> None:
        self._values.pop(key, None)

    async def throttle(self, key: str, limit: int, period: int) -> int:
        now = time.monotonic() * 1000
        interval = period * 1000 / limit
        if len(self._arrivals) >= self._MAX_ENTRIES:
            self._arrivals = {k: v for k, v in self._arrivals.items() if v > now}
        arrival = max(self._arrivals.get(key, now), now)
        wait = arrival + interval - period * 1000 - now
        if wait > 0:
            return int(wait) + 1
        self._arrivals[key] = arrival + interval
        return 0

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        return None


class RedisBackend:
    _PREFIX = "srv-gateway:"
    _RETRY_AFTER = 5  # seconds without Redis after a failure, so a hanging server does not slow every request

    def __init__(self, url: str) -> None:
        self._redis: Redis = Redis.from_url(
            url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2, health_check_interval=30
        )
        self._throttle = self._redis.register_script(_GCRA)
        self._local = MemoryBackend()
        self._retry_at = 0.0

    async def _run[T](self, operation: str, shared: Callable[[], Awaitable[T]], local: Callable[[], Awaitable[T]]) -> T:
        if time.monotonic() >= self._retry_at:
            try:
                return await shared()
            except (RedisError, OSError) as exc:
                self._retry_at = time.monotonic() + self._RETRY_AFTER
                metrics.CACHE_ERRORS.labels(operation).inc()
                log.warning("cache_unavailable", operation=operation, error=type(exc).__name__)
        return await local()

    async def get(self, key: str) -> Any | None:
        async def shared() -> Any | None:
            raw = await self._redis.get(self._PREFIX + key)
            return json.loads(raw) if raw is not None else None

        return await self._run("get", shared, lambda: self._local.get(key))

    async def set(self, key: str, value: Any, ttl: int) -> None:
        async def shared() -> None:
            await self._redis.set(self._PREFIX + key, json.dumps(value), ex=ttl)

        await self._run("set", shared, lambda: self._local.set(key, value, ttl))

    async def delete(self, key: str) -> None:
        async def shared() -> None:
            await self._redis.delete(self._PREFIX + key)

        await self._run("delete", shared, lambda: self._local.delete(key))

    async def throttle(self, key: str, limit: int, period: int) -> int:
        async def shared() -> int:
            return int(await self._throttle(keys=[f"{self._PREFIX}rate:{key}"], args=[period * 1000 / limit, limit]))

        return await self._run("throttle", shared, lambda: self._local.throttle(key, limit, period))

    async def ping(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except RedisError, OSError:
            return False

    async def close(self) -> None:
        await self._redis.aclose()


def create_backend(redis_url: str) -> Backend:
    return RedisBackend(redis_url) if redis_url else MemoryBackend()
