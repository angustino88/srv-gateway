"""Runtime settings, read from ``GATEWAY_*`` environment variables or files in ``GATEWAY_SECRETS_DIR``.

Per-application behaviour (package source, channels, sign-in policy, configuration values) is data in
the database, not a setting here. These settings describe one deployment of the gateway.
"""

from __future__ import annotations

import os
from functools import cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GATEWAY_", env_file=".env", extra="ignore")

    environment: Literal["development", "production"] = "development"
    data_dir: Path = Path("var")

    # ---- Infrastructure
    database_url: SecretStr = SecretStr("")  # empty: SQLite in data_dir (development only)
    redis_url: SecretStr = SecretStr("")  # empty: in-process cache and rate limits (one replica only)
    # Address clients use to reach the gateway. Empty: taken from each request.
    public_url: str = ""
    # Peers allowed to set X-Forwarded-For / X-Forwarded-Proto (addresses or CIDR networks).
    trusted_proxies: Annotated[list[str], NoDecode] = ["127.0.0.1"]

    # ---- Keys
    # "kid:base64(32 bytes)", comma separated. The first key encrypts; all keys decrypt.
    encryption_keys: SecretStr = SecretStr("")
    # Ed25519 private keys (PEM, concatenated). The first key signs; all keys verify.
    signing_keys: SecretStr = SecretStr("")

    # ---- Token lifetimes (seconds)
    access_token_ttl: int = Field(3600, ge=60, le=86400)
    refresh_token_ttl: int = Field(7 * 86400, ge=3600)
    # Lets concurrent refreshes from one client succeed instead of looking like token theft.
    refresh_reuse_grace: int = Field(30, ge=0, le=300)
    # A download token only opens one file, and an update prompt may stay open for hours.
    download_token_ttl: int = Field(12 * 3600, ge=60, le=7 * 86400)
    operator_token_ttl: int = Field(8 * 3600, ge=300, le=86400)

    # ---- Releases
    metadata_ttl: int = Field(60, ge=1)
    # How long the last good metadata may be served while Artifactory is unreachable.
    metadata_stale_ttl: int = Field(7 * 86400, ge=0)
    # After an upstream failure, wait this long before trying again.
    upstream_cooldown: int = Field(15, ge=0)
    upstream_timeout: float = Field(10.0, gt=0)
    upstream_ca_file: Path | None = None
    artifact_cache_max_bytes: int = Field(20 * 1024**3, ge=0)
    artifact_max_bytes: int = Field(2 * 1024**3, gt=0)

    # ---- Mail (empty host: development prints to the log, production refuses OTP requests)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: Literal["starttls", "tls", "none"] = "starttls"
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    mail_from: str = "service-gateway@example.com"

    # ---- Operations
    rate_limits_enabled: bool = True
    max_body_bytes: int = 256 * 1024
    docs_enabled: bool = True
    metrics_token: SecretStr = SecretStr("")  # when set, /metrics requires it as a bearer token
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "console"] = "json"

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _split_list(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("public_url")
    @classmethod
    def _clean_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value and not value.startswith(("http://", "https://")):
            raise ValueError("must start with http:// or https://")
        return value

    @model_validator(mode="after")
    def _require_production_services(self) -> Settings:
        if self.environment != "production":
            return self
        missing = [
            f"GATEWAY_{name.upper()}"
            for name in ("database_url", "redis_url", "encryption_keys", "signing_keys", "public_url")
            if not _plain(getattr(self, name))
        ]
        if missing:
            raise ValueError(f"production needs {', '.join(missing)}")
        if self.database_url.get_secret_value().startswith("sqlite"):
            raise ValueError("production needs PostgreSQL, not SQLite")
        return self

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def artifact_cache_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def sqlalchemy_url(self) -> str:
        url = self.database_url.get_secret_value()
        if not url:
            return f"sqlite+aiosqlite:///{self.data_dir / 'gateway.db'}"
        scheme, _, rest = url.partition("://")
        return f"postgresql+asyncpg://{rest}" if scheme in ("postgres", "postgresql") else url


def _plain(value: object) -> str:
    return value.get_secret_value() if isinstance(value, SecretStr) else str(value or "")


@cache
def get_settings() -> Settings:
    secrets_dir = os.environ.get("GATEWAY_SECRETS_DIR")
    return Settings(_secrets_dir=secrets_dir) if secrets_dir else Settings()
