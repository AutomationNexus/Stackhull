"""The bridge listener's path allowlist.

Notes
-----
The loopback and bridge listeners serve one ASGI app. A container on the bridge needs three
things from it: forwardAuth (``/api/auth/verify``), the doctor probe (``/api/health``) and Prometheus's scrape
of ``/api/metrics`` (the auth layer still demands the scrape bearer or a session). Traefik
itself (the edge proxy, a trusted peer) proxies the whole panel and the ACME webroot over the bridge,
so it is unrestricted. Everyone else gets those paths and a 403 for the rest.
"""

from __future__ import annotations

import logging
import posixpath

import anyio
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Receive, Scope, Send

from stackhull.api.auth import refresh_peers_forced, trusted_peer
from stackhull.api.errors import ErrorCode, error_response
from stackhull.api.hosts import is_loopback
from stackhull.core.logsetup import warn_limited
from stackhull.core.redaction import redact

log = logging.getLogger(__name__)

BRIDGE_PATHS = ("/api/auth/verify", "/api/health", "/api/metrics")  # metrics: the scrape bearer
BRIDGE_PREFIXES = ("/api/health/",)
BRIDGE_METHODS = ("GET", "HEAD")
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1"})  # never a container; the auth layer still decides


def bridge_path_allowed(method: str, path: str) -> bool:
    """Return True for a method and exact path (or prefix) a non-edge bridge peer may call.

    A ``.`` or ``..`` segment is refused outright and the normalised path must still be allowed: the
    static files mount normalises and falls back to ``index.html``, so ``/api/health/..`` must never
    reach it (a raw ASGI scope can carry such a path; a client-side normalising client cannot).
    """
    if any(seg in (".", "..") for seg in path.split("/")):
        return False
    normalised = posixpath.normpath(path)
    return method in BRIDGE_METHODS and (normalised in BRIDGE_PATHS or normalised.startswith(BRIDGE_PREFIXES))


class BridgeAllowlist:
    """Pure ASGI middleware: a bridge peer other than the edge proxy gets three paths, 403 elsewhere."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass loopback, the edge proxy and allowlisted requests on; refuse the rest."""
        if scope["type"] not in ("http", "websocket") or is_loopback(scope):
            await self.app(scope, receive, send)
            return
        method = scope.get("method", "GET") if scope["type"] == "http" else "WS"
        path = scope.get("path", "")
        if bridge_path_allowed(method, path):
            await self.app(scope, receive, send)
            return
        conn = HTTPConnection(scope)
        if conn.client and conn.client.host in LOOPBACK_PEERS:
            await self.app(scope, receive, send)  # a host-local process, not a container
            return
        # A just-recreated Traefik is an unknown peer until the next refresh: force one, bounded to once per 2 s.
        if not trusted_peer(conn):
            await anyio.to_thread.run_sync(refresh_peers_forced)  # never a Docker inspect on the loop
        if trusted_peer(conn):
            await self.app(scope, receive, send)
            return
        peer = (scope.get("client") or ("?", 0))[0]
        shown = redact(path)
        cut = next((i for i, ch in enumerate(shown) if not ch.isprintable()), len(shown))
        shown = shown[:cut][:100]  # a control character ends the path: no %0a/%1b line forging
        warn_limited(log, f"bridge:{method}:{shown}", "bridge request refused: %s %s from %s", method, shown, peer)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        response = error_response(ErrorCode.FORBIDDEN, "not available on the bridge listener")
        await response(scope, receive, send)
