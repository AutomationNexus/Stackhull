"""An in-process AdGuard Home for the contract tests: the first-run wizard and the login.

Modelled on AdGuardHome's openapi (``/install/get_addresses``, ``/install/configure``, ``/login``) as read for
the wizard; NOT captured from the pinned image. Before ``configure`` the wizard answers 200 and
the login 404s; afterwards ``get_addresses`` is gone (like the real UI, which stops serving /install).
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit


class FakeAdGuard:
    """One AdGuard Home: ``user`` is None while the wizard is open."""

    def __init__(self):
        self.user: tuple[str, str] | None = None
        self.requests: list[tuple[str, str]] = []
        self.configures: list[dict] = []

    def claim(self, name, password):
        """An operator account created by hand (a kept config)."""
        self.user = (name, password)

    def handle(self, method, path, headers, body):
        p = urlsplit(path).path
        self.requests.append((method, p))
        data = json.loads(body) if body else {}
        if p == "/control/install/get_addresses":
            return (404, [], b"") if self.user else (200, [], b'{"web_port": 80}')
        if p == "/control/install/configure" and method == "POST":
            if self.user:
                return 403, [], b""
            self.configures.append(data)
            ok = {"web", "dns", "username", "password"} <= set(data)
            if not ok:
                return 400, [], b""
            self.user = (data["username"], data["password"])
            return 200, [], b"{}"
        if p == "/control/login" and method == "POST":
            if self.user != (data.get("name"), data.get("password")):
                return 403, [], b""
            return 200, [("Set-Cookie", "agh_session=abc; Path=/")], b""
        return 404, [], b""
