"""Fixtures.

Tests use SQLite and the in-process cache. Set ``TEST_DATABASE_URL`` and ``TEST_REDIS_URL`` to run the
same tests on PostgreSQL and Redis. That database is emptied for every test.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr
from redis.asyncio import Redis
from sqlalchemy import text

from srv_gateway.container import Container
from srv_gateway.db.models import App, Base
from srv_gateway.db.session import Database
from srv_gateway.main import create_app
from srv_gateway.services.management import (
    AppSpec,
    AuthSpec,
    ChannelSpec,
    ClientSpec,
    Management,
    OperatorSpec,
    PackageSpec,
)
from srv_gateway.settings import Settings

from .support import BASE, CREDENTIAL, PACKAGE, REPOSITORY, FakeArtifactory

APP = "lab-mango"
ALL_SCOPES = ["config:read", "secret:read", "package:read", "otp:send"]
PASSWORD = "correct horse battery"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        data_dir=tmp_path,
        database_url=SecretStr(os.environ.get("TEST_DATABASE_URL", "")),
        redis_url=SecretStr(os.environ.get("TEST_REDIS_URL", "")),
        upstream_cooldown=0,
        log_format="console",
    )


@pytest.fixture
def artifactory() -> FakeArtifactory:
    return FakeArtifactory()


@pytest.fixture
async def app(settings: Settings, artifactory: FakeArtifactory) -> AsyncIterator[FastAPI]:
    await reset(settings)
    app = create_app(settings, upstream=artifactory)
    async with app.router.lifespan_context(app):
        yield app


async def reset(settings: Settings) -> None:
    database = Database(settings.sqlalchemy_url)
    async with database.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        if connection.dialect.name == "postgresql":
            await connection.execute(text(f"TRUNCATE {', '.join(Base.metadata.tables)} CASCADE"))
    await database.close()
    if url := settings.redis_url.get_secret_value():
        async with Redis.from_url(url) as redis:
            await redis.flushdb()


@pytest.fixture
def services(app: FastAPI) -> Container:
    container: Container = app.state.container
    return container


@pytest.fixture
async def http(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app, client=("10.1.2.3", 5000), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://gateway.test") as client:
        yield client


type Manage[T] = Callable[[Callable[[Management, App], Awaitable[T]]], Awaitable[T]]


@pytest.fixture
def manage(services: Container) -> Any:
    """Run a change on the test application: ``await manage(lambda m, app: m.put_channel(app, ...))``."""

    async def run(change: Callable[[Management, App], Awaitable[Any]]) -> Any:
        async with services.db.transaction() as session:
            management = Management(session, services.box, "test")
            return await change(management, await management.app(APP))

    return run


@pytest.fixture
async def lab_mango(services: Container, artifactory: FakeArtifactory) -> str:
    """An application set up like the example manifest, with three published releases."""
    for version in ("2.9.0", "2.10.0", "3.0.0"):
        artifactory.publish(version)
    async with services.db.transaction() as session:
        management = Management(session, services.box, "test")
        app = await management.create_app(
            AppSpec(
                slug=APP,
                name="Lab Mango",
                auth=AuthSpec(
                    allow_passwordless=True, passwordless_networks=["10.0.0.0/8"], passwordless_scopes=ALL_SCOPES
                ),
            )
        )
        await management.set_package(app, package_spec(artifactory))
        await management.put_channel(app, "beta", ChannelSpec(include_prerelease=True))
        for key, value, secret in (
            ("server.frontend_url", "https://labmango.test", False),
            ("server.backend_url", "https://api.labmango.test", False),
            ("server.api_key", "sk-backend", True),
            ("safe_mode.enabled", False, False),
            ("otp.master_code", "918273", True),
            ("otp.email_domain", "company.test", False),
        ):
            await management.put_setting(app, key, value, secret=secret)
    return APP


def package_spec(artifactory: FakeArtifactory, **changes: Any) -> PackageSpec:
    return PackageSpec(
        **{
            "base_url": BASE,
            "repository": REPOSITORY,
            "package_name": PACKAGE,
            "credential": CREDENTIAL,
            "public_keys": [artifactory.public_key],
            **changes,
        }
    )


@dataclass
class Device:
    name: str
    secret: str
    access: str
    refresh: str

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access}"}


@pytest.fixture
def enrolled(http: httpx.AsyncClient, manage: Any, lab_mango: str) -> Callable[..., Awaitable[Device]]:
    """Create a client with its own secret and sign it in."""

    async def create(name: str = "PC-1", scopes: list[str] | None = None, **fields: Any) -> Device:
        spec = ClientSpec(name=name, scopes=ALL_SCOPES if scopes is None else scopes, **fields)
        _, secret = await manage(lambda m, app: m.create_client(app, spec))
        response = await http.post(
            "/v2/auth/token", json={"grant_type": "client_secret", "app": APP, "client": name, "client_secret": secret}
        )
        assert response.status_code == 200, response.text
        body = response.json()
        return Device(name, secret, body["access_token"], body["refresh_token"])

    return create


@pytest.fixture
def operator(http: httpx.AsyncClient, services: Container) -> Callable[..., Awaitable[dict[str, str]]]:
    """Create an operator and return their request headers."""

    async def create(role: str = "admin") -> dict[str, str]:
        async with services.db.transaction() as session:
            await Management(session, services.box, "test").create_operator(
                OperatorSpec(username=role, password=PASSWORD, role=role)
            )
        response = await http.post("/v2/admin/session", json={"username": role, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['token']}"}

    return create
