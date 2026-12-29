"""Alembic environment. Run through ``gatewayctl db upgrade``, or ``alembic`` for new revisions."""

from __future__ import annotations

import asyncio
from typing import Literal

from alembic import context
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from srv_gateway.db.models import Base, UtcDateTime
from srv_gateway.settings import get_settings


def _render_item(kind: str, item: object, _: object) -> str | Literal[False]:
    """Keep migrations independent of application code."""
    return "sa.DateTime(timezone=True)" if kind == "type" and isinstance(item, UtcDateTime) else False


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        compare_type=True,
        render_item=_render_item,
        render_as_batch=connection.dialect.name == "sqlite",
    )
    with context.begin_transaction():
        if connection.dialect.name == "postgresql":
            # Replicas may start at the same time; only one applies migrations.
            connection.exec_driver_sql("SELECT pg_advisory_xact_lock(727401)")
        context.run_migrations()


async def _main(url: str) -> None:
    engine = create_async_engine(url)
    async with engine.connect() as connection:
        await connection.run_sync(_run)
        await connection.commit()
    await engine.dispose()


settings = get_settings()
settings.data_dir.mkdir(parents=True, exist_ok=True)
asyncio.run(_main(context.config.get_main_option("sqlalchemy.url") or settings.sqlalchemy_url))
