"""SMTP sender: stdlib ``smtplib`` with STARTTLS or implicit TLS and a default SSL context."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

from stackhull.notify.transport import Message, SendResult

TIMEOUT = 15


def _recipients(value: Any) -> list[str]:
    items = value if isinstance(value, (list, tuple)) else str(value or "").split(",")
    return [r.strip() for r in items if r.strip()]


def send(channel: Any, secrets: dict[str, str], message: Message) -> SendResult:
    """Send ``message``; ``secrets["password"]`` is used only with a username."""
    cfg = channel.config
    security, user = cfg.get("security", "starttls"), cfg.get("username") or None
    to = _recipients(cfg.get("to"))
    if security not in ("starttls", "tls", "none") or not cfg.get("host") or not cfg.get("from") or not to:
        return SendResult(False, "config")
    if security == "none" and user:  # a password is never sent in clear
        return SendResult(False, "config")
    mail = EmailMessage()
    mail["Subject"], mail["From"], mail["To"] = message.title.replace("\n", " "), cfg["from"], ", ".join(to)
    mail.set_content(message.body + (f"\n\n{message.url}" if message.url else ""))
    host, port = cfg["host"], int(cfg.get("port") or (465 if security == "tls" else 587))
    try:
        if security == "tls":
            client = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=ssl.create_default_context())
        else:
            client = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with client:
            if security == "starttls":
                client.starttls(context=ssl.create_default_context())
            if user:
                client.login(user, secrets.get("password") or "")
            client.send_message(mail)
        return SendResult(True)
    except smtplib.SMTPAuthenticationError:
        return SendResult(False, "auth")
    except smtplib.SMTPException as exc:  # before OSError: SMTPException subclasses it
        return SendResult(False, "smtp_error", getattr(exc, "smtp_code", None))
    except (TimeoutError, OSError) as exc:
        return SendResult(False, "timeout" if isinstance(exc, TimeoutError) else "connection")
    except Exception:  # never format the exception
        return SendResult(False, "send_error")
