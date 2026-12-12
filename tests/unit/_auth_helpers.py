"""Builders for the auth tests: a browser-like cookie jar over the test client."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie

from _api_helpers import LOOPBACK, PEER

from stackhull.api import auth as web
from stackhull.core import auth as core

PASSWORD = "fake-password-for-tests-1"
USER = "admin"
PROXY = ("172.30.0.5", 40000)
PANEL = {"host": "cs.example.com", "x-forwarded-proto": "https"}


class Clock:
    """A settable replacement for ``core.auth.utcnow``."""

    def __init__(self):
        self.now = datetime(2030, 1, 1, tzinfo=UTC)

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def freeze(monkeypatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(core, "utcnow", clock)
    return clock


def trust_proxy(monkeypatch, *peers):
    monkeypatch.setattr(web, "trusted_proxy_peers", lambda: frozenset(peers or {PROXY[0]}))


def cookies_of(response) -> dict:
    """Parse every ``Set-Cookie`` of a response into ``{name: morsel}``."""
    jar = SimpleCookie()
    for raw in response.headers.get_list("set-cookie"):
        jar.load(raw)
    return dict(jar)


class Browser:
    """Keeps cookies by hand: Secure cookies are never replayed over http by a cookie jar."""

    def __init__(self, api, base=LOOPBACK, peer=PEER, headers=None):
        self.api = api
        self.client = api.client(base=base, peer=peer, token=False)
        self.headers = dict(headers or {})
        self.cookies: dict[str, str] = {}

    def request(self, method, path, *, csrf=True, **kw):
        headers = {**self.headers, **kw.pop("headers", {})}
        if self.cookies:
            headers["cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if csrf and "cs_csrf" in self.cookies:
            headers.setdefault("x-csrf-token", self.cookies["cs_csrf"])
        r = self.client.request(method, path, headers=headers, **kw)
        for name, morsel in cookies_of(r).items():
            if morsel.value:
                self.cookies[name] = morsel.value
            else:
                self.cookies.pop(name, None)
        return r

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, json=None, **kw):
        return self.request("POST", path, json=json, **kw)

    def login(self, password=PASSWORD, username=USER):
        return self.post("/api/auth/login", {"username": username, "password": password})


def setup_admin(api, password=PASSWORD):
    """Create the admin straight in the database (the HTTP path has its own tests)."""
    core.consume_setup_token(api.rt.db, core.issue_setup_token(api.rt.db), USER,
                             core.hash_password(password))  # fmt: skip
