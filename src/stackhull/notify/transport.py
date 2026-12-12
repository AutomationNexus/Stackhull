"""What every sender shares: the message, the result, and a token-safe HTTP POST (S1, S18).

Exceptions are classified, never formatted: an HTTP library puts the request URL (a Discord
webhook, a Telegram bot token) into its messages, so no ``str(exc)`` leaves this module.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class Message:
    """A notification as the senders see it: plain text, already redacted."""

    title: str
    body: str
    severity: str = "info"  # info | warning | error
    url: str | None = None  # panel deep link


@dataclass(frozen=True)
class SendResult:
    """The outcome of one send; never carries free text."""

    ok: bool
    error_class: str | None = None
    status: int | None = None


def classify(exc: BaseException) -> SendResult:
    """Map an exception to a ``SendResult`` without using its message."""
    if isinstance(exc, urllib.error.HTTPError):
        return SendResult(False, "http_error", exc.code)
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return SendResult(False, "timeout")
    if isinstance(reason, ssl.SSLError):
        return SendResult(False, "tls")
    if isinstance(reason, (OSError, http.client.HTTPException)):
        return SendResult(False, "connection")
    return SendResult(False, "send_error")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a 3xx is a failure, never a hop
        return None


def post(url: str, data: bytes, headers: dict[str, str], timeout: float) -> SendResult:
    """POST once: no proxy, no redirect, http(s) only; 2xx is success."""
    try:
        if not url.lower().startswith(("http://", "https://")):
            return SendResult(False, "config")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")  # noqa: S310
        with opener.open(req, timeout=timeout) as resp:  # nosec B310 - scheme checked above
            status = resp.status
            resp.read(64 * 1024)
        ok = 200 <= status < 300
        return SendResult(ok, None if ok else "http_error", status)
    except Exception as exc:  # classified, never formatted
        return classify(exc)
