"""An in-process Audiobookshelf 2.38 for the hook contract tests.

The answers follow the smoke run on the pinned image: ``/status.isInit``, ``POST /init`` (500 once initialised),
``POST /login`` -> ``user.accessToken`` (401 for a wrong password), ``/api/me``, ``/api/api-keys`` (the clear key only in
the POST answer), ``/api/libraries`` (401 without a token; ``POST`` is not idempotent: the same name and folder twice
make two libraries). Tokens and keys are reissued on every count; a request is authenticated only with a session
token or an API key's clear value, never with a key's id (as on the real server).
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit


class FakeAudiobookshelf:
    """One Audiobookshelf: the root account, the live tokens, the API keys and the libraries."""

    def __init__(self):
        self.admins: dict[str, str] = {}
        self.uid = "u-1"
        self.tokens: set[str] = set()
        self.keys: dict[str, dict] = {}
        self.libraries: list[dict] = []
        self.inits = 0
        self.keys_created = 0
        self.next_id = 1
        self.requests: list[tuple[str, str]] = []

    def _r(self, status, body):
        return status, [], json.dumps(body).encode() if not isinstance(body, bytes) else body

    def _token(self, headers):
        auth = headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        keys = {v["key"] for v in self.keys.values()}  # the clear values; a key's id is not a credential
        return token if token in self.tokens or token in keys else ""

    def claim(self, username="admin", password="theirs"):
        """The first visitor's claim, made outside StackHull (no write counted)."""
        self.admins[username] = password

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        route = urlsplit(path).path.rstrip("/") or "/"
        data = json.loads(body) if body else {}
        if route == "/status":
            return self._r(200, {"app": "audiobookshelf", "serverVersion": "2.38.0", "isInit": bool(self.admins),
                                 "authMethods": ["local"]})  # fmt: skip
        if route == "/healthcheck":
            return 200, [], b"OK"
        if route == "/init" and method == "POST":
            self.inits += 1
            if self.admins:
                return self._r(500, b"Internal Server Error")
            new = data.get("newRoot") or {}
            self.admins[str(new.get("username"))] = str(new.get("password"))
            return 200, [], b"OK"
        if route == "/login" and method == "POST":
            if self.admins.get(data.get("username")) != data.get("password"):
                return 401, [], b"Unauthorized"
            self.next_id += 1
            token = f"tok-{self.next_id}"
            self.tokens.add(token)
            return self._r(200, {"user": {"id": self.uid, "username": data["username"], "type": "root",
                                          "accessToken": token}})  # fmt: skip
        if not route.startswith("/api/"):
            return self._r(404, {"error": "not found"})
        who = self._token(headers)
        if not who:
            return 401, [], b"Unauthorized"
        if route == "/api/me":
            return self._r(200, {"id": self.uid, "username": "admin", "type": "root"})
        if route == "/api/api-keys" and method == "GET":
            return self._r(200, {"apiKeys": [{"id": k, "name": v["name"], "isActive": True} for k, v in self.keys.items()]})
        if route == "/api/api-keys" and method == "POST":
            self.keys_created += 1
            self.next_id += 1
            kid = f"k-{self.next_id}"
            key = f"{self.uid}.{self.next_id}.secret"
            self.keys[kid] = {"name": data.get("name"), "key": key, "userId": data.get("userId")}
            return self._r(200, {"apiKey": {"id": kid, "apiKey": key, "name": data.get("name"),
                                            "userId": data.get("userId"), "isActive": True}})  # fmt: skip
        if route.startswith("/api/api-keys/") and method == "DELETE":
            kid = route.rsplit("/", 1)[-1]
            return self._r(200 if self.keys.pop(kid, None) else 404, b"OK")
        if route == "/api/libraries" and method == "GET":
            return self._r(200, {"libraries": self.libraries})
        if route == "/api/libraries" and method == "POST":
            self.next_id += 1
            made = {"id": f"lib-{self.next_id}", "name": data.get("name"), "mediaType": data.get("mediaType"),
                    "folders": data.get("folders") or []}  # fmt: skip
            self.libraries.append(made)  # not idempotent, as the real one: no name/folder check
            return self._r(200, made)
        return self._r(404, {"error": "not found"})
