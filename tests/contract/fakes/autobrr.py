"""An in-process autobrr API over a real ``autobrr.db`` fixture (WP-28c, R17).

The shapes are modelled on autobrr's source at v1.91.0 (re-read at the gate): onboarding is 204 while
open; once an account exists the pinned image answers 503 with ``{"error": "onboarding unavailable: user already
registered"}`` (confirmed live), and ``onboard_refusal=True`` models the bare 403 refusal instead. A login answers
204 with a session cookie, and since migration 101 an ``api_key`` row keeps only ``key_hash`` (SHA-256 hex) and its
``scopes`` — the clear key comes back once, in the 201 of ``POST /api/keys``, and a key needs at least one
``resource:access`` scope. ``/api/downloaders`` (renamed from ``download_clients`` in v1.86.0) takes the id in the
body of a PUT, answers a POST with 201 and the stored object, and redacts the password and ``settings.apikey`` on
every read. A PUT that echoes ``<redacted>`` keeps the secret. ``build_db(legacy=True)`` makes the pre-migration
table, whose ``key`` column is still clear.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

SESSION = "user_session=s1"
REDACTED = "<redacted>"
SCOPES = ["downloaders:read", "downloaders:write"]
ONBOARDED = 503  # the pinned image's answer once an account exists
ONBOARDED_BODY = {"error": "onboarding unavailable: user already registered"}


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def build_db(path: Path, keys: dict[str, str] | None = None, *, legacy: bool = False) -> Path:
    """``autobrr.db`` with an ``api_key`` table; ``keys`` maps a name to its clear key (stored hashed unless legacy)."""
    con = sqlite3.connect(path)
    try:
        if legacy:  # migration 101 has not run: the clear key is still a column
            con.execute("CREATE TABLE api_key (key TEXT PRIMARY KEY, name TEXT, scopes TEXT, created_at TEXT)")
            for name, key in (keys or {}).items():
                con.execute("INSERT INTO api_key VALUES (?, ?, '[]', '2026-01-01')", (key, name))
        else:
            con.execute(
                "CREATE TABLE api_key (id INTEGER PRIMARY KEY, name TEXT, key_hash TEXT NOT NULL UNIQUE,"
                " scopes TEXT NOT NULL DEFAULT '{}', created_at TEXT)"
            )
            for i, (name, key) in enumerate((keys or {}).items(), start=1):
                con.execute("INSERT INTO api_key VALUES (?, ?, ?, ?, '2026-01-01')", (i, name, _hash(key), "{}"))
        con.commit()
    finally:
        con.close()
    return path


class FakeAutobrr:
    """``handle(method, path, headers, body)`` -> ``(status, headers, body)``."""

    def __init__(self, db: Path, onboarded: bool = False, *, onboard_refusal: bool = False):
        self.db, self.user, self.requests = db, ("admin", "pw") if onboarded else None, []
        self.onboard_refusal = onboard_refusal  # answer a bare 403 once onboarded instead of the real 503 marker
        self.clients: dict[int, dict] = {}
        self.next_id, self.writes = 1, 0

    def add_client(self, name, kind, host, **extra):
        """An operator-made client (no write counted)."""
        self.clients[self.next_id] = {"id": self.next_id, "name": name, "enabled": True, "type": kind, "host": host,
                                      "settings": {}, **extra}  # fmt: skip
        self.next_id += 1
        return self.next_id - 1

    def add_key(self, name, key, scopes=None):
        """An operator-made API key (a row of its hash, no write counted)."""
        con = sqlite3.connect(self.db)
        try:
            con.execute("INSERT INTO api_key (name, key_hash, scopes, created_at) VALUES (?, ?, ?, '2026-01-03')",
                        (name, _hash(key), json.dumps(scopes or SCOPES)))  # fmt: skip
            con.commit()
        finally:
            con.close()

    def _hashes(self) -> set[str]:
        con = sqlite3.connect(self.db)
        try:
            return {r[0] for r in con.execute("SELECT key_hash FROM api_key")}
        finally:
            con.close()

    def _rows(self) -> int:
        con = sqlite3.connect(self.db)
        try:
            return int(con.execute("SELECT COUNT(*) FROM api_key").fetchone()[0])
        finally:
            con.close()

    @staticmethod
    def _redact(client):
        out = {**client, "settings": dict(client.get("settings") or {})}
        if out.get("password"):
            out["password"] = REDACTED
        if out["settings"].get("apikey"):
            out["settings"]["apikey"] = REDACTED
        return out

    def _keep_secrets(self, data):
        """A PUT that echoes ``<redacted>`` keeps the stored secret (``Service.Update``)."""
        old = self.clients[data["id"]]
        if data.get("password") == REDACTED:
            data["password"] = old.get("password", "")
        if (data.get("settings") or {}).get("apikey") == REDACTED:
            data["settings"]["apikey"] = (old.get("settings") or {}).get("apikey", "")
        return data

    @staticmethod
    def _r(status, payload=None, headers=()):
        body = b"" if payload is None else json.dumps(payload).encode()
        return status, [*headers, ("Content-Type", "application/json")], body

    def handle(self, method, path, headers, body):
        self.requests.append((method, path, dict(headers), body))
        route = urlsplit(path).path.removeprefix("/api").strip("/").split("/")
        data = json.loads(body) if body else None
        if route == ["healthz", "liveness"]:
            return self._r(200)
        if route == ["auth", "onboard"]:
            if method == "GET":
                if not self.user:
                    return self._r(204)
                return self._r(403) if self.onboard_refusal else self._r(ONBOARDED, ONBOARDED_BODY)
            if self.user:
                return self._r(403)
            self.writes += 1
            self.user = (data["username"], data["password"])
            return self._r(204)
        if route == ["auth", "login"]:
            if self.user and (data["username"], data["password"]) == self.user:
                return self._r(204, headers=[("Set-Cookie", SESSION + "; HttpOnly; Path=/")])
            return self._r(401)
        session = SESSION in headers.get("Cookie", "")
        token = _hash(headers.get("X-API-Token", "")) in self._hashes()
        if not (session or token):
            return self._r(401)
        if route == ["auth", "validate"]:
            return self._r(204)
        if route == ["keys"] and method == "POST":
            if not data.get("scopes"):  # APIKey.Validate: at least one resource:access scope
                return self._r(400, {"error": "at least one scope is required"})
            self.writes += 1
            key = f"fake-autobrr-key-{self._rows() + 1}"
            kid = self._rows() + 1
            con = sqlite3.connect(self.db)
            try:
                con.execute("INSERT INTO api_key VALUES (?, ?, ?, ?, '2026-01-02')",
                            (kid, data["name"], _hash(key), json.dumps(data["scopes"])))  # fmt: skip
                con.commit()
            finally:
                con.close()
            return self._r(201, {"id": kid, "name": data["name"], "key": key, "scopes": data["scopes"]})
        if route[0] != "downloaders":  # /api/download_clients answers 404 since v1.86.0
            return self._r(404)
        if method == "GET":
            return self._r(200, [self._redact(c) for c in self.clients.values()])
        self.writes += 1
        if method == "POST":
            cid, self.next_id = self.next_id, self.next_id + 1
            self.clients[cid] = {**data, "id": cid}
            return self._r(201, self._redact(self.clients[cid]))
        if method == "PUT" and data.get("id") in self.clients:
            self.clients[data["id"]] = self._keep_secrets(data)
            return self._r(200, self._redact(data))
        if method == "DELETE":
            return self._r(204 if self.clients.pop(int(route[1]), None) else 404)
        return self._r(404)
