"""Configuration values of an application."""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..core.crypto import SecretBox
from ..db.models import App, Setting
from ..db.session import Database

SETTING_KEY = re.compile(r"[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*")

# Keys with a meaning to the gateway itself. Every other key is passed through to the clients.
FRONTEND_URL = "server.frontend_url"
BACKEND_URL = "server.backend_url"
SERVER_API_KEY = "server.api_key"  # secret
SAFE_MODE = "safe_mode.enabled"
OTP_MASTER_CODE = "otp.master_code"  # secret
OTP_EMAIL_DOMAIN = "otp.email_domain"

# Never stored in plain text or sent with the ordinary configuration, whatever an operator chooses.
ALWAYS_SECRET = frozenset({SERVER_API_KEY, OTP_MASTER_CODE})


def setting_context(app_id: uuid.UUID, key: str) -> str:
    return f"app:{app_id}:setting:{key}"


class ConfigService:
    def __init__(self, db: Database, box: SecretBox) -> None:
        self._db = db
        self._box = box

    async def public(self, app_id: uuid.UUID) -> dict[str, Any]:
        """All non-secret values."""
        async with self._db.sessions() as session:
            rows = await session.scalars(
                select(Setting).where(Setting.app_id == app_id, Setting.is_secret.is_(False)).order_by(Setting.key)
            )
            return {row.key: row.value for row in rows}

    async def get(self, app_id: uuid.UUID, key: str) -> Any | None:
        """One value, decrypted when it is a secret."""
        async with self._db.sessions() as session:
            row = await find_setting(session, app_id, key)
        if row is None:
            return None
        return self._box.decrypt(row.value_encrypted, setting_context(app_id, key)) if row.is_secret else row.value


async def find_setting(session: AsyncSession, app_id: uuid.UUID, key: str) -> Setting | None:
    return await session.scalar(select(Setting).where(Setting.app_id == app_id, Setting.key == key))


async def put_setting(
    session: AsyncSession, box: SecretBox, app: App, key: str, value: Any, *, secret: bool, actor: str
) -> Setting:
    if len(key) > 128 or not SETTING_KEY.fullmatch(key):
        raise ValueError("a key has lower-case letters, digits, '_', '-' and '.' between parts")
    secret = secret or key in ALWAYS_SECRET
    if secret and not isinstance(value, str):
        raise ValueError("a secret must be text")
    row = await find_setting(session, app.id, key)
    if row is None:
        row = Setting(app_id=app.id, key=key)
        session.add(row)
    row.is_secret = secret
    row.value = None if secret else value
    row.value_encrypted = box.encrypt(value, setting_context(app.id, key)) if secret else ""
    row.updated_by = actor
    return row
