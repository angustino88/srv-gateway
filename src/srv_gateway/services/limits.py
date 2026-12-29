"""Named rate limits."""

from __future__ import annotations

from dataclasses import dataclass

from ..core import metrics
from ..core.cache import Backend
from ..core.errors import RateLimited


@dataclass(frozen=True)
class Limit:
    name: str
    count: int
    period: int  # seconds


# Whole labs can share one address behind NAT, so the per-address limit is generous. Limits on a name also
# include the address; otherwise anyone could lock a device or operator out by guessing.
SIGN_IN_BY_ADDRESS = Limit("sign_in_address", 300, 60)
SIGN_IN_BY_CLIENT = Limit("sign_in_client", 20, 60)
OPERATOR_BY_ADDRESS = Limit("operator_address", 20, 60)
OPERATOR_BY_NAME = Limit("operator_name", 10, 300)
OTP_BY_RECIPIENT = Limit("otp_recipient", 5, 600)
OTP_BY_CLIENT = Limit("otp_client", 30, 600)
OTP_VERIFY = Limit("otp_verify", 20, 300)


class Limiter:
    def __init__(self, backend: Backend, enabled: bool) -> None:
        self._backend = backend
        self._enabled = enabled

    async def hit(self, limit: Limit, *subject: str) -> None:
        if not self._enabled:
            return
        key = ":".join((limit.name, *(part.lower() for part in subject)))
        wait_ms = await self._backend.throttle(key, limit.count, limit.period)
        if wait_ms:
            metrics.RATE_LIMITED.labels(limit.name).inc()
            raise RateLimited(retry_after=wait_ms // 1000 + 1)
