"""One-time passcodes by mail.

``start`` and ``verify`` keep the code on the server, including the master code. ``relay`` serves clients
of the first API version, which create and check the code themselves.
"""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import timedelta

from sqlalchemy import update

from ..core.crypto import SecretBox, same_digest
from ..core.errors import InvalidRequest, NotFound, Unavailable
from ..db.models import OtpChallenge, utcnow
from ..db.session import Database
from ..identity.service import Principal
from . import limits
from .audit import record
from .config import OTP_EMAIL_DOMAIN, OTP_MASTER_CODE, ConfigService
from .limits import Limiter
from .mail import Mailer

_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DOMAIN = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
_CODE = re.compile(r"[A-Za-z0-9]{4,12}")
_MINUTES = 5


class OtpService:
    def __init__(self, db: Database, box: SecretBox, config: ConfigService, mailer: Mailer, limiter: Limiter) -> None:
        self._db = db
        self._box = box
        self._config = config
        self._mailer = mailer
        self._limiter = limiter

    async def relay(self, principal: Principal, app_name: str, username: str, code: str) -> str:
        """Mail a code the client made. Returns the address."""
        if not _CODE.fullmatch(code):
            raise InvalidRequest("The code must be 4 to 12 letters or digits.", code="invalid_code")
        return await self._mail(principal, app_name, username, code)

    async def start(self, principal: Principal, app_name: str, username: str) -> OtpChallenge:
        code = "".join(secrets.choice("0123456789") for _ in range(6))
        challenge = OtpChallenge(
            id=uuid.uuid4(),
            app_id=principal.app_id,
            client_id=principal.client_id,
            username=username,
            expires_at=utcnow() + timedelta(minutes=_MINUTES),
        )
        challenge.code_hash = self._box.otp_digest(str(challenge.id), code)
        await self._mail(principal, app_name, username, code)
        async with self._db.transaction() as session:
            session.add(challenge)
        return challenge

    async def verify(self, principal: Principal, challenge_id: uuid.UUID, code: str) -> bool:
        """Check a code. A challenge allows five attempts and succeeds once."""
        await self._limiter.hit(limits.OTP_VERIFY, str(principal.client_id))
        async with self._db.transaction() as session:
            # Taking the attempt first means parallel guesses cannot exceed the limit.
            challenge = await session.scalar(
                update(OtpChallenge)
                .where(
                    OtpChallenge.id == challenge_id,
                    OtpChallenge.client_id == principal.client_id,
                    OtpChallenge.verified_at.is_(None),
                    OtpChallenge.expires_at > utcnow(),
                    OtpChallenge.attempts_left > 0,
                )
                .values(attempts_left=OtpChallenge.attempts_left - 1)
                .returning(OtpChallenge)
            )
            if challenge is not None:
                method = "code"
                valid = same_digest(challenge.code_hash, self._box.otp_digest(str(challenge.id), code))
                if not valid:
                    master = await self._config.get(principal.app_id, OTP_MASTER_CODE)
                    valid, method = bool(master) and same_digest(str(master), code), "master_code"
                if valid:
                    challenge.verified_at = utcnow()
                    record(
                        session, principal.actor, "otp.verified", app=principal.app, target=challenge.username,
                        detail={"method": method},
                    )  # fmt: skip
                return valid
        raise NotFound("The challenge has expired or was already used.", code="challenge_not_found")

    async def _mail(self, principal: Principal, app_name: str, username: str, code: str) -> str:
        # The strict pattern also keeps line breaks and extra recipients out of the mail headers.
        if not _USERNAME.fullmatch(username):
            raise InvalidRequest("The username has unsupported characters.", code="invalid_username")
        domain = await self._config.get(principal.app_id, OTP_EMAIL_DOMAIN)
        if not isinstance(domain, str) or not _DOMAIN.fullmatch(domain):
            raise Unavailable(f"The setting {OTP_EMAIL_DOMAIN} is missing.", code="mail_not_configured")
        await self._limiter.hit(limits.OTP_BY_CLIENT, str(principal.client_id))
        await self._limiter.hit(limits.OTP_BY_RECIPIENT, principal.app, username)
        address = f"{username}@{domain}"
        await self._mailer.send(
            "otp.html",
            address,
            f"[{app_name}] One-time sign-in code",
            f"Your {app_name} sign-in code is {code}. It works for {_MINUTES} minutes.",
            app_name=app_name,
            username=username,
            code=code,
            minutes=_MINUTES,
        )
        return address
