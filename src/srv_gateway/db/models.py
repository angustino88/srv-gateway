"""Database schema.

Everything a tenant application owns hangs off :class:`App`. Secret values are stored encrypted
(``*_encrypted``) or, when only a comparison is needed, as a digest (``*_hash``).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    DateTime,
    Dialect,
    ForeignKey,
    Index,
    MetaData,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.ext.mutable import MutableList
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class UtcDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC on every database (SQLite drops the offset)."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC) if value is not None else None

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _string_list() -> Any:
    return mapped_column(MutableList.as_mutable(JSON()), default=list)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {datetime: UtcDateTime()}  # noqa: RUF012


class App(Base):
    """One application (tool) served by the gateway."""

    __tablename__ = "apps"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(default=True)
    # Sign-in by name only, for clients that predate device credentials. Limited to these networks,
    # and such a client never gets more than these scopes.
    allow_passwordless: Mapped[bool] = mapped_column(default=False)
    passwordless_networks: Mapped[list[str]] = _string_list()
    passwordless_scopes: Mapped[list[str]] = _string_list()
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)

    package: Mapped[PackageSource | None] = relationship(back_populates="app", lazy="raise", uselist=False)


class PackageSource(Base):
    """Where an application's releases live in Artifactory and how they are trusted and delivered."""

    __tablename__ = "package_sources"

    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), primary_key=True)
    base_url: Mapped[str] = mapped_column(String(512))
    repository: Mapped[str] = mapped_column(String(256))
    package_name: Mapped[str] = mapped_column(String(128))
    metadata_dir: Mapped[str] = mapped_column(String(128), default="tool-metadata")
    package_dir: Mapped[str] = mapped_column(String(128), default="tool-packages")
    username: Mapped[str] = mapped_column(String(128), default="")  # set: Basic auth instead of Bearer
    credential_encrypted: Mapped[str] = mapped_column(Text, default="")
    # off: do not check. warn: check, log and report failures. require: refuse unsigned or invalid metadata.
    signature_mode: Mapped[str] = mapped_column(String(16), default="require")
    public_keys: Mapped[list[str]] = _string_list()  # PEM; more than one while a key is being rotated
    # proxy: clients download through the gateway. direct: clients get the Artifactory URL.
    delivery: Mapped[str] = mapped_column(String(16), default="proxy")
    # Read-only token given to clients with direct delivery. Never the gateway's own credential.
    direct_credential_encrypted: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)

    app: Mapped[App] = relationship(back_populates="package", lazy="raise")


class Channel(Base):
    """Release policy for one audience of an application, such as ``stable`` or ``beta``."""

    __tablename__ = "channels"
    __table_args__ = (UniqueConstraint("app_id", "name"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(32))
    include_prerelease: Mapped[bool] = mapped_column(default=False)
    pinned_version: Mapped[str | None] = mapped_column(String(80))
    minimum_version: Mapped[str | None] = mapped_column(String(80))
    blocked_versions: Mapped[list[str]] = _string_list()
    rollout_percent: Mapped[int] = mapped_column(default=100)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class Setting(Base):
    """One configuration value of an application."""

    __tablename__ = "settings"
    __table_args__ = (UniqueConstraint("app_id", "key"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(128))
    is_secret: Mapped[bool] = mapped_column(default=False)
    value: Mapped[Any] = mapped_column(JSON(none_as_null=False), default=None)
    value_encrypted: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    updated_by: Mapped[str] = mapped_column(String(128), default="")


class Client(Base):
    """A device or service that signs in to one application."""

    __tablename__ = "clients"
    __table_args__ = (UniqueConstraint("app_id", "name"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(16), default="device")
    enabled: Mapped[bool] = mapped_column(default=True)
    # Empty: passwordless. Once set, this client can no longer sign in without it.
    secret_hash: Mapped[str] = mapped_column(String(64), default="")
    scopes: Mapped[list[str]] = _string_list()
    channel: Mapped[str] = mapped_column(String(32), default="stable")
    # Part of every access token; raising it invalidates all tokens issued before.
    token_epoch: Mapped[int] = mapped_column(default=0)
    last_version: Mapped[str | None] = mapped_column(String(80))
    last_ip: Mapped[str | None] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    app: Mapped[App] = relationship(lazy="raise")


class EnrollmentToken(Base):
    """Lets new devices obtain their own credential without an operator creating each one."""

    __tablename__ = "enrollment_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    scopes: Mapped[list[str]] = _string_list()
    channel: Mapped[str] = mapped_column(String(32), default="stable")
    max_uses: Mapped[int] = mapped_column(default=1)
    uses: Mapped[int] = mapped_column(default=0)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[str] = mapped_column(String(128), default="")


class RefreshToken(Base):
    """Single-use refresh token. All tokens descending from one sign-in share ``family_id``."""

    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    client_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"), index=True)
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    issued_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    used_at: Mapped[datetime | None]


class OtpChallenge(Base):
    __tablename__ = "otp_challenges"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    app_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"))
    client_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("clients.id", ondelete="CASCADE"))
    username: Mapped[str] = mapped_column(String(64))
    code_hash: Mapped[str] = mapped_column(String(64))
    attempts_left: Mapped[int] = mapped_column(default=5)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    verified_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Operator(Base):
    """A person who manages the gateway through the console, admin API or command line."""

    __tablename__ = "operators"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    enabled: Mapped[bool] = mapped_column(default=True)
    token_epoch: Mapped[int] = mapped_column(default=0)
    last_login_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class AuditEvent(Base):
    """Append-only record of security-relevant actions. ``detail`` never contains secret values."""

    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_app_slug_id", "app_slug", "id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid7)
    at: Mapped[datetime] = mapped_column(default=utcnow)
    actor: Mapped[str] = mapped_column(String(300))
    action: Mapped[str] = mapped_column(String(64))
    app_slug: Mapped[str | None] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(300), default="")
    ip: Mapped[str | None] = mapped_column(String(64))
    request_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
