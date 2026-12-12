"""The ``Host`` allowlist against DNS rebinding."""

from __future__ import annotations

import logging
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

from stackhull.api.errors import ErrorCode, error_response
from stackhull.core.logsetup import warn_limited
from stackhull.core.redaction import redact

log = logging.getLogger(__name__)

LOOPBACK_ADDR = "127.0.0.1"
LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "[::1]"})
ACME_PREFIX = "/.well-known/acme-challenge/"


def split_host(value: str) -> tuple[str, str]:
    """Split a ``Host`` header into a lower-case name and a port ('' when absent)."""
    value = value.strip().lower()
    if value.startswith("["):  # an IPv6 literal keeps its brackets
        name, _, rest = value.partition("]")
        return name + "]", rest.lstrip(":")
    name, _, port = value.partition(":")
    return name, port


def is_loopback(scope: Scope) -> bool:
    """Return True when the request arrived on the loopback listener (any non-loopback is the bridge)."""
    server = scope.get("server")
    return bool(server) and server[0] == LOOPBACK_ADDR


class HostPolicy:
    """What the bridge listener accepts; refreshed from the ``edge`` settings."""

    def __init__(self) -> None:
        self.domain: str | None = None
        self.panel_host = "cs"

    def refresh(self, settings: Any) -> None:
        """Re-read the edge domain and panel host."""
        edge = settings.edge
        self.domain = edge.domain
        self.panel_host = getattr(edge, "panel_host", None) or "cs"

    def allows(self, header: str | None, scope: Scope) -> bool:
        """Decide for one request from its ``Host`` header, listener and path."""
        if not header:
            return False
        name, port = split_host(header)
        if is_loopback(scope):
            return name in LOOPBACK_NAMES
        server = scope.get("server") or ("", 0)
        domain = self.domain
        if header.strip().lower() == f"{server[0]}:{server[1]}":
            return True
        if domain and name == f"{self.panel_host}.{domain}":
            return True
        return bool(
            domain and scope.get("path", "").startswith(ACME_PREFIX)
            and (name == domain or name.endswith("." + domain))
        )


class HostAllowlist:
    """Pure ASGI middleware: answer 400 ``bad_host`` before routing."""

    def __init__(self, app: ASGIApp, policy: HostPolicy) -> None:
        self.app, self.policy = app, policy

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass allowed requests on; reject the rest."""
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        header = next((v.decode("latin-1") for k, v in scope["headers"] if k == b"host"), None)
        if self.policy.allows(header, scope):
            await self.app(scope, receive, send)
            return
        shown = redact((header or "")[:100])
        warn_limited(log, f"host:{shown}", "rejected Host %r", shown)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        response = error_response(ErrorCode.BAD_HOST, "unexpected Host header")
        await response(scope, receive, send)
