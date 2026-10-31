"""
Outbound e-mail for account codes (standard-library ``smtplib``).

:func:`build_mailer` returns an :class:`SmtpMailer` when SMTP is configured,
otherwise a :class:`DisabledMailer` whose ``configured`` is ``False`` — the
API then reports ``email_delivery: "not_configured"`` and never claims that a
message was sent.

Security notes:

* The SMTP password is never logged; failures log only the exception type.
* Message bodies (which contain one-time codes) are never logged.
* Headers are built with :class:`email.message.EmailMessage`, which refuses
  CR/LF in header values; recipients are validated before they get here.
* Plain-text SMTP (``none``) is refused outside debug mode when SMTP
  credentials are configured, so a password never crosses the wire unencrypted.
"""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

from ...settings import WebSettings

log = logging.getLogger("ioc_enricher.web.auth")

SMTP_SECURITY_MODES = ("starttls", "ssl", "none")


class Mailer(Protocol):
    configured: bool

    def send(self, to: str, subject: str, body: str) -> None: ...


class DisabledMailer:
    """No delivery configured: sends nothing and says so."""

    configured = False

    def send(self, to: str, subject: str, body: str) -> None:  # noqa: ARG002
        raise RuntimeError("e-mail delivery is not configured")


class SmtpMailer:
    """Send plain-text mail through one SMTP server, one connection per message."""

    configured = True

    def __init__(self, settings: WebSettings) -> None:
        self._host = settings.smtp_host
        self._port = settings.smtp_port
        self._username = settings.smtp_username
        self._password = settings.smtp_password
        self._sender = settings.smtp_from
        self._security = settings.smtp_security
        self._timeout = settings.smtp_timeout_seconds

    def __repr__(self) -> str:  # never expose the password
        return f"SmtpMailer(host={self._host!r}, port={self._port}, security={self._security!r})"

    def send(self, to: str, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"] = self._sender
        message["To"] = to
        message["Subject"] = subject
        message.set_content(body)

        context = ssl.create_default_context()
        if self._security == "ssl":
            client = smtplib.SMTP_SSL(
                self._host, self._port, timeout=self._timeout, context=context
            )
        else:
            client = smtplib.SMTP(self._host, self._port, timeout=self._timeout)
        with client:
            if self._security == "starttls":
                client.starttls(context=context)
            if self._username and self._password:
                client.login(self._username, self._password)
            client.send_message(message)


def build_mailer(settings: WebSettings) -> Mailer:
    """Return the configured mailer, or a :class:`DisabledMailer`."""
    if not settings.smtp_host or not settings.smtp_from:
        return DisabledMailer()
    if settings.smtp_security not in SMTP_SECURITY_MODES:
        log.error("email-not-configured: IOC_WEB_SMTP_SECURITY must be one of %s.",
                  ", ".join(SMTP_SECURITY_MODES))
        return DisabledMailer()
    if (
        settings.smtp_security == "none"
        and settings.smtp_username
        and not settings.debug
    ):
        log.error(
            "email-not-configured: refusing to send SMTP credentials without "
            "TLS outside debug mode (IOC_WEB_SMTP_SECURITY=none)."
        )
        return DisabledMailer()
    return SmtpMailer(settings)
