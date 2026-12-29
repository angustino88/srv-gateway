"""Outgoing mail."""

from __future__ import annotations

from email.message import EmailMessage

import aiosmtplib
import structlog
from jinja2 import Environment, PackageLoader, StrictUndefined

from ..core import metrics
from ..core.errors import Unavailable
from ..settings import Settings

log = structlog.get_logger(__name__)


class Mailer:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._templates = Environment(
            loader=PackageLoader("srv_gateway", "templates"), autoescape=True, undefined=StrictUndefined
        )

    async def send(self, template: str, to: str, subject: str, text: str, **values: object) -> None:
        """Send one message. Problems with the mail server are logged; callers only learn that it failed."""
        settings = self._settings
        if not settings.smtp_host:
            if settings.is_production:
                raise Unavailable("Mail is not configured on the gateway.", code="mail_not_configured")
            log.warning("mail_not_sent_in_development", to=to, subject=subject, text=text)
            return
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = settings.mail_from, to, subject
        message.set_content(text)
        message.add_alternative(self._templates.get_template(template).render(**values), subtype="html")
        try:
            await aiosmtplib.send(
                message,
                hostname=settings.smtp_host,
                port=settings.smtp_port,
                use_tls=settings.smtp_security == "tls",
                start_tls=settings.smtp_security == "starttls",
                username=settings.smtp_username or None,
                password=settings.smtp_password.get_secret_value() or None,
                timeout=15,
            )
        except (aiosmtplib.SMTPException, OSError) as exc:
            metrics.MAIL.labels(template, "error").inc()
            log.error("mail_failed", template=template, error=type(exc).__name__, reason=str(exc))
            raise Unavailable("The message could not be sent.", code="mail_failed") from exc
        metrics.MAIL.labels(template, "ok").inc()
