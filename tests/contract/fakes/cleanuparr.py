"""An in-process Cleanuparr API over a real ``users.db`` fixture.

The shapes are what an earlier spike saw on ``ghcr.io/cleanuparr/cleanuparr:2.11.2``: a fresh install has no account;
``POST /api/auth/setup/account`` makes it (201, 409 when it exists but the setup is open, 403 once the setup is closed) and
``POST /api/auth/setup/complete`` closes it. The API key is made with the account and sits in clear in
``users.api_key``; every other ``/api`` route wants it as ``X-Api-Key`` (401 without it). A download client and an Arr
instance are created by a POST (201 and the object), changed by ``PUT /{id}`` and removed by ``DELETE /{id}`` (204, 404
when gone); a GET shows every stored secret as bullets and a PUT that echoes the bullets keeps the stored secret.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

MASK = "•" * 8
ARRS = ("sonarr", "radarr", "lidarr", "whisparr", "readarr")
VERSIONS = {"sonarr": {4}, "radarr": {6}, "lidarr": {3}, "whisparr": {2, 3}}  # what the Cleanuparr UI offers


def build_db(path: Path) -> Path:
    """``users.db`` as Cleanuparr leaves it before the first visit: the table, no account."""
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL, "
                    "api_key TEXT NOT NULL, setup_completed INTEGER NOT NULL)")  # fmt: skip
        con.commit()
    finally:
        con.close()
    return path


class FakeCleanuparr:
    """``handle(method, path, headers, body)`` -> ``(status, headers, body)``."""

    def __init__(self, db: Path):
        self.db, self.requests, self.writes = db, [], 0
        self.password: str | None = None
        self.general = {"dryRun": False, "httpMaxRetries": 0,
                        "auth": {"disableAuthForLocalAddresses": False, "trustForwardedHeaders": False, "trustedNetworks": []}}  # fmt: skip
        self.clients: dict[str, dict] = {}
        self.instances: dict[str, dict[str, dict]] = {a: {} for a in ARRS}
        self.next_id = 1

    # -- fixtures an operator would make ------------------------------------------------------------------------------

    def add_user(self, key: str = "operator-made-key", closed: bool = True) -> None:
        con = sqlite3.connect(self.db)
        try:
            con.execute("INSERT INTO users VALUES ('u1', 'someone', 'hash', ?, ?)", (key, int(closed)))
            con.commit()
        finally:
            con.close()

    def add_client(self, name: str, host: str, **extra) -> str:
        cid, self.next_id = f"c{self.next_id}", self.next_id + 1
        self.clients[cid] = {"id": cid, "enabled": True, "name": name, "typeName": "qBittorrent", "type": "Torrent", "host": host,
                             "username": "someone", "password": "theirs", "apiKey": "", "httpAuthType": "Basic", **extra}  # fmt: skip
        return cid

    def add_instance(self, app: str, name: str, url: str, **extra) -> str:
        iid, self.next_id = f"i{self.next_id}", self.next_id + 1
        self.instances[app][iid] = {"id": iid, "enabled": True, "version": next(iter(VERSIONS[app])), "name": name,
                                    "url": url.rstrip("/") + "/", "apiKey": "theirs", "externalUrl": None, **extra}  # fmt: skip
        return iid

    # -- the file ------------------------------------------------------------------------------------------------------

    def _user(self):
        con = sqlite3.connect(self.db)
        try:
            return con.execute("SELECT api_key, setup_completed FROM users LIMIT 1").fetchone()
        finally:
            con.close()

    def _put_user(self, username: str, closed: bool = False) -> None:
        con = sqlite3.connect(self.db)
        try:
            con.execute("INSERT INTO users VALUES ('u1', ?, 'hash', 'fake-cleanuparr-key-1', ?)", (username, int(closed)))
            con.commit()
        finally:
            con.close()

    def _close_setup(self) -> None:
        con = sqlite3.connect(self.db)
        try:
            con.execute("UPDATE users SET setup_completed = 1")
            con.commit()
        finally:
            con.close()

    # -- http ------------------------------------------------------------------------------------------------------------

    @staticmethod
    def _r(status, payload=None):
        if payload is None:
            return status, [], b""
        if isinstance(payload, str):
            return status, [("Content-Type", "text/plain")], payload.encode()
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()

    @staticmethod
    def _show(entry, secrets):
        return {**entry, **{k: MASK for k in secrets if entry.get(k)}}

    @staticmethod
    def _keep(old, new, secrets):
        """A PUT that echoes the bullets keeps the stored secret (checked in ``cleanuparr.db``)."""
        return {**new, **{k: old.get(k, "") for k in secrets if new.get(k) == MASK}}

    def handle(self, method, path, headers, body):
        self.requests.append((method, path, dict(headers), body))
        route = urlsplit(path).path.strip("/").split("/")
        data = json.loads(body) if body else None
        user = self._user()
        if route == ["health"]:
            return self._r(200, "healthy")
        if route == ["api", "auth", "status"]:
            return self._r(200, {"setupCompleted": bool(user and user[1])})
        if route == ["api", "auth", "setup", "account"] and method == "POST":
            if user and user[1]:
                return self._r(403, {"error": "Setup already completed"})
            if user:
                return self._r(409, {"error": "Account already exists"})
            if len(data.get("password", "")) < 8:
                return self._r(400, {"error": "password too short"})
            self.writes += 1
            self.password = data["password"]
            self._put_user(data["username"])
            return self._r(201, {"userId": "u1"})
        if route == ["api", "auth", "setup", "complete"] and method == "POST":
            if user and user[1]:
                return self._r(403, {"error": "Setup already completed"})
            if not user:
                return self._r(400, {"error": "Create the account first"})
            self.writes += 1
            self._close_setup()
            return self._r(200, {"message": "Setup completed"})
        want = {k.lower(): v for k, v in headers.items()}.get("x-api-key")
        if not (user and user[1] and want == user[0]):
            return self._r(401)
        if route == ["api", "account"]:
            return self._r(200, {"username": "admin"})
        if route[:2] != ["api", "configuration"] or len(route) < 3:
            return self._r(404)
        return self._config(method, route[2], route[3:], data)

    def _config(self, method, section, rest, data):
        if section == "general" and not rest:
            if method == "GET":
                return self._r(200, self.general)
            if method == "PUT":
                self.writes += 1
                self.general = data
                return self._r(200, data)
        if section == "download_client":
            return self._clients(method, rest, data)
        if section in ARRS:
            return self._arr(method, section, rest, data)
        return self._r(404)

    def _clients(self, method, rest, data):
        if method == "GET" and not rest:
            return self._r(200, {"clients": [self._show(c, ("password", "apiKey", "httpAuthPassword")) for c in self.clients.values()]})
        if method == "POST" and not rest:
            usenet = data.get("typeName") == "Sabnzbd"  # SABnzbd's one credential is its API key (source-read)
            if usenet and not data.get("apiKey"):
                return self._r(400, {"detail": "a Sabnzbd client needs an apiKey"})
            self.writes += 1
            cid, self.next_id = f"c{self.next_id}", self.next_id + 1
            self.clients[cid] = {**data, "id": cid, "type": "Usenet" if usenet else "Torrent"}
            return self._r(201, self._show(self.clients[cid], ("password", "apiKey", "httpAuthPassword")))
        if len(rest) == 1 and rest[0] in self.clients and method == "PUT":
            self.writes += 1
            keep = self._keep(self.clients[rest[0]], data, ("password", "apiKey", "httpAuthPassword"))
            self.clients[rest[0]] = {**keep, "id": rest[0]}
            return self._r(200, self._show(self.clients[rest[0]], ("password", "apiKey", "httpAuthPassword")))
        if len(rest) == 1 and method == "DELETE":
            self.writes += 1
            return self._r(204) if self.clients.pop(rest[0], None) else self._r(404, {"detail": "not found"})
        return self._r(404)

    def _arr(self, method, app, rest, data):
        items = self.instances[app]
        if method == "GET" and not rest:
            return self._r(200, {"id": f"cfg-{app}", "type": app.title(), "failedImportMaxStrikes": -1,
                                 "instances": [self._show(i, ("apiKey",)) for i in items.values()]})  # fmt: skip
        if rest[:1] != ["instances"]:
            return self._r(404)
        if method == "POST" and len(rest) == 1:
            if data.get("version") not in VERSIONS.get(app, set()):
                return self._r(400, {"detail": f"version {data.get('version')} is not offered for {app}"})
            self.writes += 1
            iid, self.next_id = f"i{self.next_id}", self.next_id + 1
            items[iid] = {**data, "id": iid, "url": data["url"].rstrip("/") + "/", "externalUrl": None}  # the url gets a slash
            return self._r(201, self._show(items[iid], ("apiKey",)))
        if len(rest) == 2 and rest[1] in items and method == "PUT":
            self.writes += 1
            keep = self._keep(items[rest[1]], data, ("apiKey",))
            items[rest[1]] = {**keep, "id": rest[1], "url": data["url"].rstrip("/") + "/"}
            return self._r(200, self._show(items[rest[1]], ("apiKey",)))
        if len(rest) == 2 and method == "DELETE":
            self.writes += 1
            return self._r(204) if items.pop(rest[1], None) else self._r(404, {"detail": "not found"})
        return self._r(404)
