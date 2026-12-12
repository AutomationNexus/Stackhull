"""An in-process Immich API, over the shapes the pinned image answers.

A fresh server says ``isInitialized: false`` at ``GET /api/server/config`` and takes the first admin at
``POST /api/auth/admin-sign-up`` (201; 400 once one exists). ``POST /api/auth/login`` answers 201 with an
``accessToken`` (401 on a wrong password; v3.4.2 really answers 201, not 200 — the smoke caught that), ``POST /api/api-keys`` needs the token and answers the key once (``secret``), and every
``/api`` route under a session wants the token (``Authorization: Bearer``) or the key (``x-api-key``) and is a 401
without either. The manifest's ``login_check`` is a hook: it reads ``isInitialized`` and proves StackHull's admin by
signing in, because ``/api/users/me`` is a 401 whether or not an admin exists.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit


class FakeImmich:
    """``handle(method, path, headers, body)`` -> ``(status, headers, body)``."""

    def __init__(self):
        self.requests: list[tuple[str, str, dict, bytes]] = []
        self.password: str | None = None  # the admin's password, once one exists
        self.initialized = False
        self.keys: dict[str, str] = {}  # key -> name
        self.tokens: set[str] = set()
        self.next_key = 1
        self.writes = 0
        self.hardened = False  # True: ``/api/server/config`` sits behind a 401, as a hardened proxy makes it

    def add_admin(self, password: str, *, initialized: bool = True) -> None:
        """An admin the operator made before StackHull ran (a wrong stored password is then refused)."""
        self.password, self.initialized = password, initialized

    @staticmethod
    def _r(status: int, payload=None, headers=()):
        body = b"" if payload is None else json.dumps(payload).encode()
        return status, [*headers, ("Content-Type", "application/json")], body

    def _authed(self, headers) -> bool:
        auth = headers.get("Authorization", "")
        key = headers.get("x-api-key") or headers.get("X-Api-Key", "")
        return (auth.startswith("Bearer ") and auth.removeprefix("Bearer ") in self.tokens) or key in self.keys

    def handle(self, method, path, headers, body):
        self.requests.append((method, path, dict(headers), body))
        route = urlsplit(path).path.removeprefix("/api").strip("/").split("/")
        data = json.loads(body) if body else None
        if route == ["server", "config"]:
            if self.hardened:
                return self._r(401, {"message": "Unauthorized"})
            if not self.initialized and self.password is None:
                return self._r(200, {"isInitialized": False})
            return self._r(200, {"isInitialized": True, "loginPageMessage": ""})
        if route == ["server", "ping"]:
            return self._r(200, {"res": "pong"})
        if route == ["auth", "admin-sign-up"] and method == "POST":
            if self.initialized or self.password is not None:
                self.writes += 1
                return self._r(400, {"message": "The server has already been initialized"})
            self.writes += 1
            self.password, self.initialized = data["password"], True
            return self._r(201, {"id": "admin-id", "email": data["email"], "name": data["name"]})
        if route == ["auth", "login"] and method == "POST":
            if self.initialized and self.password is not None and data["password"] == self.password:
                token = f"fake-immich-access-{len(self.tokens) + 1}"
                self.tokens.add(token)
                return self._r(201, {"accessToken": token, "userId": "admin-id", "isAdmin": True})
            return self._r(401, {"message": "Incorrect email or password"})
        if route == ["api-keys"] and method == "POST":
            if not self._authed(headers):
                return self._r(401)
            if not isinstance((data or {}).get("permissions"), list):  # v3.4.2: a key is made for its permissions
                return self._r(400, {"message": "Validation failed", "errors": [{"path": ["permissions"]}]})
            self.writes += 1
            key = f"fake-immich-key-{self.next_key}"
            self.next_key += 1
            self.keys[key] = data["name"]
            return self._r(201, {"id": key, "name": data["name"], "secret": key})
        if route in (["users", "me"], ["users", "me", ""]):
            return self._r(200, {"id": "admin-id", "email": "admin@cs.invalid"}) if self._authed(headers) else self._r(401)
        return self._r(404, {"message": "not found"})
