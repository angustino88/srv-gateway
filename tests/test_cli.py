"""The command line and the database migrations, run the way an operator runs them."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine
from typer.testing import CliRunner, Result

from srv_gateway.cli import app
from srv_gateway.db.models import Base
from srv_gateway.settings import Settings, get_settings

EXAMPLE = Path(__file__).parent.parent / "apps" / "lab-mango.example.yaml"
PASSWORD = "correct horse battery\n"

type Run = Callable[..., Result]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Run]:
    monkeypatch.chdir(tmp_path)  # no .env file
    for name in ("GATEWAY_DATABASE_URL", "GATEWAY_REDIS_URL", "GATEWAY_SECRETS_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GATEWAY_DATA_DIR", str(tmp_path / "data"))
    for name in ("LABMANGO_ARTIFACTORY_TOKEN", "LABMANGO_SERVER_API_KEY", "LABMANGO_OTP_MASTER_CODE"):
        monkeypatch.setenv(name, "from-environment")
    get_settings.cache_clear()
    runner = CliRunner()
    yield lambda *args, stdin=None: runner.invoke(app, args, input=stdin)
    get_settings.cache_clear()


def test_first_setup(run: Run, tmp_path: Path) -> None:
    assert run("db", "upgrade").exit_code == 0
    assert run("db", "upgrade").exit_code == 0
    assert run("app", "apply", str(EXAMPLE)).output == "Application lab-mango created.\n"
    assert run("app", "apply", str(EXAMPLE)).output == "Application lab-mango updated.\n"

    assert run("operator", "create", "alex", "--password-stdin", stdin=PASSWORD).exit_code == 0
    again = run("operator", "create", "alex", "--password-stdin", stdin=PASSWORD)
    assert (again.exit_code, "already exists" in again.output) == (1, True)
    assert run("operator", "create", "kim", "--password-stdin", stdin="short\n").exit_code == 1
    assert run("operator", "create", "kim", "--role", "root", "--password-stdin", stdin=PASSWORD).exit_code == 1

    token = run("app", "enrollment-token", "lab-mango", "--uses", "5", "--scope", "package:read")
    assert token.stdout.startswith("gwe_")
    assert run("app", "enrollment-token", "unknown").exit_code == 1
    assert run("keys", "reencrypt").output == "0 values re-encrypted.\n"
    assert b"from-environment" not in (tmp_path / "data" / "gateway.db").read_bytes()


def test_migrations_create_the_schema_of_the_models(run: Run, tmp_path: Path) -> None:
    assert run("db", "upgrade").exit_code == 0
    with create_engine(f"sqlite:///{tmp_path / 'data' / 'gateway.db'}").connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_production_settings_are_complete(run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="GATEWAY_DATABASE_URL, GATEWAY_REDIS_URL, GATEWAY_ENCRYPTION_KEYS"):
        Settings(_env_file=None, environment="production")
    files = {
        "gateway_database_url": "postgres://gateway:p@db/gateway",
        "gateway_redis_url": "redis://cache",
        "gateway_encryption_keys": run("keys", "encryption", "k9").output,
        "gateway_signing_keys": run("keys", "signing").output,
        "gateway_public_url": "https://gateway.test/",
    }
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for name, value in files.items():
        (secrets / name).write_text(value)
    monkeypatch.setenv("GATEWAY_SECRETS_DIR", str(secrets))
    monkeypatch.setenv("GATEWAY_ENVIRONMENT", "production")
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.sqlalchemy_url == "postgresql+asyncpg://gateway:p@db/gateway"
    assert settings.public_url == "https://gateway.test"
    assert settings.encryption_keys.get_secret_value().startswith("k9:")
    monkeypatch.setenv("GATEWAY_DATABASE_URL", "sqlite+aiosqlite:///x.db")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="needs PostgreSQL"):
        get_settings()
