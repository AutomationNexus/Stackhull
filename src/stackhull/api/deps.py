"""Dependencies applied to every route: the runtime, admin auth and CSRF."""

from __future__ import annotations

import hmac
import logging
import threading
from typing import Any

from fastapi import FastAPI, Request

from stackhull.api.auth import ADMIN_COOKIE, admin_session, csrf_ok, set_peer_source, trusted_peer
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.hosts import LOOPBACK_ADDR
from stackhull.core.localtoken import TOKEN_FILE
from stackhull.core.logsetup import warn_limited
from stackhull.core.redaction import redact, register_secret_value

log = logging.getLogger(__name__)

# (method, path template) pairs that skip auth. The ACME webroot is public too. The SPA mount is
# not a router route, so it never reaches these dependencies. ``verify`` reads only ``cs_sso``.
PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/api/health"), ("GET", "/api/health/ready"), ("GET", "/api/auth/setup"), ("POST", "/api/auth/setup"),
    ("POST", "/api/auth/login"), ("POST", "/api/auth/login/totp"),  # needs the challenge cookie
    ("GET", "/api/auth/verify"),
    ("GET", "/.well-known/acme-challenge/{token}"),
})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class TokenCache:
    """The local token, read once and re-read when the file's mtime changes."""

    def __init__(self, paths: Any) -> None:
        self._path = paths.root / TOKEN_FILE
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self._value = b""

    def value(self) -> bytes:
        """Return the token bytes; empty when the file is missing."""
        with self._lock:
            try:
                mtime = self._path.stat().st_mtime_ns
                if mtime != self._mtime:
                    self._value = self._path.read_bytes().strip()
                    self._mtime = mtime
            except OSError:
                self._value, self._mtime = b"", None
            return self._value


SCRAPE_SECRET = "metrics_scrape_token"  # the SecretStore name (links/daemon_scrape.py); valid for one route only
SCRAPE_ROUTE = ("GET", "/api/metrics")


class ScrapeTokenCache(TokenCache):
    """The scrape-only secret, read from ``secrets/`` and re-read when the file's mtime changes."""

    def __init__(self, paths: Any) -> None:
        super().__init__(paths)
        self._path = paths.secrets / SCRAPE_SECRET

    def value(self) -> bytes:
        """Return the secret bytes (registered with the redactor when read); empty when it does not exist."""
        before = self._value
        value = super().value()
        if value and value != before:
            register_secret_value(value.decode("utf-8", "replace"))
        return value


def _scrape_ok(request: Request) -> bool:
    """Return True for the scrape bearer on exactly ``GET /api/metrics`` (never via the edge proxy); constant-time compare."""
    route = request.scope.get("route")
    if (request.method, getattr(route, "path", None)) != SCRAPE_ROUTE or request.scope.get("path") != SCRAPE_ROUTE[1]:
        return False  # the route match comes first: only the metrics route ever pays for the peer check below
    if request.headers.get("x-forwarded-for") is not None or request.headers.get("forwarded") is not None:
        return False  # the edge proxy always sets one and Prometheus never does; independent of the peer cache
    if trusted_peer(request):  # the panel's public domain must not accept the scrape token
        return False
    scheme, _, secret = request.headers.get("authorization", "").partition(" ")
    expected = request.app.state.scrape_cache.value()
    return bool(expected) and scheme.lower() == "bearer" and hmac.compare_digest(secret.strip().encode(), expected)


def _edge_peers(runtime: Any) -> frozenset[str]:
    """Return the ``cs-traefik`` addresses (imported late: lifecycle imports the API-free core)."""
    from stackhull.lifecycle.edge import traefik_addresses

    return traefik_addresses(runtime)


def bind_runtime(app: FastAPI, runtime: Any) -> None:
    """Attach a runtime (from the lifespan, or a test) and keep the Host policy current."""
    app.state.runtime = runtime
    app.state.token_cache = TokenCache(runtime.paths)
    app.state.scrape_cache = ScrapeTokenCache(runtime.paths)
    app.state.limiter.bind(runtime.db)  # the lockout survives a restart (login_limit, migration 2063)
    set_peer_source(lambda: _edge_peers(runtime))
    policy = app.state.host_policy
    policy.refresh(runtime.settings)
    runtime.store.add_listener(
        lambda group, changed, actor: policy.refresh(runtime.settings) if group == "edge" else None
    )


def get_runtime(request: Request) -> Any:
    """Return the runtime, or answer 503 before the lifespan has finished."""
    runtime = request.app.state.runtime
    if runtime is None:
        raise ApiError(ErrorCode.UNAVAILABLE, "the service is starting")
    return runtime


def _unauthorized(why: str, request: Request | None = None) -> ApiError:
    client = (request.scope.get("client") or ("-",))[0] if request is not None else "-"
    key = redact(f"auth:{why}:{client}")[:100]
    warn_limited(log, key, "rejected API request: %s", why)  # the answer never says why
    return ApiError(ErrorCode.UNAUTHORIZED, "authentication required")


def _token_problem(request: Request) -> str | None:
    """Return why the request is not a valid local-token call, or ``None`` when it is."""
    server, client = request.scope.get("server"), request.scope.get("client")
    if not server or server[0] != LOOPBACK_ADDR:
        return "not the loopback listener"
    if not client or client[0] != LOOPBACK_ADDR:
        return "peer is not 127.0.0.1"
    scheme, _, secret = request.headers.get("authorization", "").partition(" ")
    cache = getattr(request.app.state, "token_cache", None)
    expected = cache.value() if cache is not None else b""
    if scheme.lower() != "bearer" or not expected:
        return "no bearer token"
    if not hmac.compare_digest(secret.strip().encode(), expected):
        return "wrong token"
    return None


def health_detail_allowed(request: Request) -> bool:
    """Return whether the caller may read the version and the readiness flags of the health routes.

    Yes for a direct call on the loopback listener (the installer, the self-update probe and the CLI;
    the edge only ever reaches the bridge listener and always adds a forwarded header), the local token
    and a live admin session. No for everyone else, who gets liveness only.
    """
    server, client = request.scope.get("server"), request.scope.get("client")
    headers = request.headers
    if (server and client and server[0] == LOOPBACK_ADDR and client[0] == LOOPBACK_ADDR
            and "x-forwarded-for" not in headers and "forwarded" not in headers):  # fmt: skip
        return True
    if _token_problem(request) is None:
        return True
    if not request.cookies.get(ADMIN_COOKIE):
        return False  # no session cookie, so no store lookup and no database read
    rt = request.app.state.runtime
    return rt is not None and admin_session(request, rt) is not None


def require_admin(request: Request) -> None:
    """Accept the local token (loopback only) or a live ``cs_admin`` session; never ``cs_sso``."""
    route = request.scope.get("route")  # its path is the full path: see app.ROUTERS
    if (request.method, getattr(route, "path", None)) in PUBLIC_ROUTES:
        return
    rt = get_runtime(request)
    if _scrape_ok(request):  # a wrong token falls through to the usual 401
        request.state.principal = "scraper"
        return
    problem = _token_problem(request)
    if problem is None:
        request.state.principal = "operator"
        return
    session = admin_session(request, rt)
    if session is None:
        raise _unauthorized(problem, request)
    request.state.principal, request.state.session = "admin", session


def require_csrf(request: Request) -> None:
    """Check ``X-CSRF-Token`` on a mutation made with a session; the local token is exempt."""
    if request.method in SAFE_METHODS or getattr(request.state, "principal", None) != "admin":
        return
    if not csrf_ok(request, request.app.state.runtime):
        raise ApiError(ErrorCode.CSRF_FAILED, "CSRF check failed")
