"""Builders for the web-shell tests (a logged-in browser, a fake clock, a WebSocket opener)."""

from __future__ import annotations

import json
import time

from _api_helpers import LOOPBACK, make_api
from _auth_helpers import Browser, freeze, setup_admin
from starlette.websockets import WebSocketDisconnect

from stackhull.api.shell_sessions import ShellSessions
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.net.ports import APP_LABEL

ORIGIN = LOOPBACK


class Ticks:
    """A settable monotonic clock for ``ShellSessions``."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Shell:
    """A logged-in browser over an app with a ``web`` app, its ``db`` sidecar and unrelated containers."""

    def __init__(self, cli, monkeypatch) -> None:
        from test_updates_check import OLD, deploy

        self.api = make_api(cli, apps={"web": {}, "idle": {}})
        self.rt, self.ticks, self.clock = self.api.rt, Ticks(), freeze(monkeypatch)
        deploy(self.rt, "web", {"main": ("example.test/web", "1", OLD)})
        for name, app in (("cs-web", "web"), ("cs-web-db", "web"), ("cs-idle", "idle")):
            self.rt.docker.add_container(name, labels={MANAGED_LABEL: "true", APP_LABEL: app})
        self.rt.docker.add_container("stray", labels={APP_LABEL: "web"})  # not managed
        self.mgr = ShellSessions(clock=self.ticks, sleep=self.ticks.advance, tick=0.01)
        self.api.app.state.shell_sessions = self.mgr
        setup_admin(self.api)
        self.browser = Browser(self.api)
        assert self.browser.login().status_code == 200

    def turn_on(self) -> None:
        r = self.browser.request("PUT", "/api/settings/auth", json={"shell_enabled": True})
        assert r.status_code == 200, r.text

    def ticket(self, container: str = "main", app: str = "web"):
        return self.browser.post(f"/api/apps/{app}/exec/ticket", {"container": container})

    def connect(self, container: str = "main", *, query: str = "", headers: dict | None = None, app: str = "web",
                cookies: bool = True):
        """Return the ``websocket_connect`` context for the shell route."""
        h = {"origin": ORIGIN, **(headers or {})}
        if cookies and self.browser.cookies:
            h["cookie"] = "; ".join(f"{k}={v}" for k, v in self.browser.cookies.items())
        url = f"ws://127.0.0.1:8800/api/apps/{app}/exec?container={container}{query}"
        return self.browser.client.websocket_connect(url, headers=h)

    def open(self, container: str = "main", app: str = "web"):
        """Return a ``(context, ticket)`` pair with a fresh valid ticket."""
        r = self.ticket(container, app)
        assert r.status_code == 200, r.text
        return self.connect(container, app=app), r.json()["ticket"]

    def audit(self, action: str | None = None) -> list[dict]:
        rows = self.rt.db.connection().execute("SELECT * FROM activity ORDER BY id").fetchall()
        return [{**dict(r), "detail": json.loads(r["detail_json"] or "{}")} for r in rows if action in (None, r["action"])]


def send_ticket(ws, ticket: str) -> None:
    ws.send_text(json.dumps({"ticket": ticket}))


def closed_with(ws, timeout: float = 5.0) -> tuple[int, str]:
    """Read until the server closes; return ``(code, reason)``."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            msg = ws.receive()
        except WebSocketDisconnect as exc:
            return exc.code, exc.reason
        if msg["type"] == "websocket.close":
            return msg.get("code", 1000), msg.get("reason") or ""
    raise AssertionError("the socket was never closed")


def until(cond, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def refused(shell: Shell, **kw) -> int:
    """Return the close code of a handshake that is refused before the accept."""
    try:
        with shell.connect(**kw):
            raise AssertionError("the handshake was accepted")
    except WebSocketDisconnect as exc:
        return exc.code
