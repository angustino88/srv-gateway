"""Audit trail."""

from __future__ import annotations

from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from ..db.models import AuditEvent

log = structlog.get_logger(__name__)


def record(
    session: AsyncSession,
    actor: str,
    action: str,
    *,
    app: str | None = None,
    target: str = "",
    detail: dict[str, Any] | None = None,
) -> None:
    """Add an event to the caller's transaction, so an action and its record commit together."""
    context = structlog.contextvars.get_contextvars()
    session.add(
        AuditEvent(
            actor=actor[:300],
            action=action,
            app_slug=app,
            target=target[:300],
            ip=context.get("client_ip"),
            request_id=context.get("request_id"),
            detail=detail or {},
        )
    )
    log.info("audit", actor=actor, action=action, app=app, target=target)
