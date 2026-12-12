"""An in-process Maintainerr 3.x for the contract tests: ``/api/settings``, ``/api/settings/tautulli`` and the arr lists.

The shape is the one the hooks expect (see ``apps/maintainerr/hooks.py``), pinned here as a fixture (seen on a real host
run 2 proved the ``{data, status, code, message}`` write envelope against the pinned image). ``writes`` counts every POST/PATCH/PUT/DELETE.

``POST``/``PATCH /api/settings`` enforce what the image's zod ``settingsUpdateSchema`` and ``updateSettings`` do
(read on a real host): no ``null`` for an optional key, ``plex_ssl`` an int 0/1, and Plex server
settings refused until ``POST /api/settings/plex/token`` stored a token (a 2xx ``NOK`` envelope). ``GET`` shows a
stored token masked to its first and last 3 characters around ``...``. ``/api/settings/tautulli``
follows v3.32.0's controller: ``GET`` answers ``{url, api_key}`` unmasked, ``POST`` takes both through
``tautulliSettingSchema`` (an http(s) ``url`` with its trailing slashes stripped, a non-empty ``api_key``) and
``DELETE`` clears both.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit


class FakeMaintainerr:
    """One Maintainerr: the settings object and the two arr lists."""

    def __init__(self):
        self.settings = {"plex_hostname": "", "plex_port": 32400, "plex_ssl": 0, "plex_auth_token": None,
                         "media_server_type": None, "tautulli_url": None, "tautulli_api_key": None}  # fmt: skip
        self.servers = {"sonarr": {}, "radarr": {}}
        self.next_id, self.writes, self.requests = 1, 0, []

    def add(self, kind, name, url, key="theirs"):
        """An operator-made server (no write is counted)."""
        self.servers[kind][self.next_id] = {"id": self.next_id, "serverName": name, "url": url, "apiKey": key}
        self.next_id += 1

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        route = urlsplit(path).path.removeprefix("/api/settings").strip("/").split("/")
        data = json.loads(body) if body else None
        if route == [""]:
            return self._settings(method, data)
        if route == ["plex", "token"] and method == "POST":
            self.writes += 1
            if not str((data or {}).get("plex_auth_token", "")).strip():
                return self._r(400, {})
            self.settings["plex_auth_token"] = data["plex_auth_token"]
            return self._r(201, self._env(None))
        if route == ["tautulli"]:
            return self._tautulli(method, data)
        if route == ["plex", "auth"] and method == "DELETE":
            self.writes += 1
            self.settings["plex_auth_token"] = None
            return self._r(200, self._env(None))
        kind = route[0]
        if kind not in self.servers:
            return self._r(404, {})
        items = self.servers[kind]
        if method == "GET":
            return self._r(200, list(items.values()))
        if method == "POST":
            self.writes += 1
            items[self.next_id] = {**data, "id": self.next_id}
            self.next_id += 1
            return self._r(201, self._env(items[self.next_id - 1]))
        item = int(route[1])
        if method == "PUT" and item in items:
            self.writes += 1
            items[item] = {**data, "id": item}
            return self._r(200, self._env(items[item]))
        if method == "DELETE":
            self.writes += 1
            return self._r(200 if items.pop(item, None) else 404, {})
        return self._r(404, {})

    def _tautulli(self, method, data):
        if method == "GET":
            return self._r(200, {"url": self.settings["tautulli_url"], "api_key": self.settings["tautulli_api_key"]})
        self.writes += 1
        if method == "DELETE":
            self.settings.update(tautulli_url=None, tautulli_api_key=None)
            return self._r(200, {"status": "OK", "code": 1, "message": "Success"})
        url = data.get("url") if isinstance(data, dict) else None
        key = data.get("api_key") if isinstance(data, dict) else None
        if not (isinstance(url, str) and isinstance(key, str) and key.strip()):
            return self._r(400, {})  # the zod pipe: both are required strings
        url = url.strip()
        while url.endswith("/"):
            url = url[:-1]
        if not (url.startswith("http://") or url.startswith("https://")):
            return self._r(400, {})  # serviceUrlSchema accepts only http(s)
        self.settings.update(tautulli_url=url, tautulli_api_key=key.strip())
        return self._r(201, {"status": "OK", "code": 1, "message": "Success"})

    def _settings(self, method, data):
        if method == "GET":
            tok = self.settings["plex_auth_token"]
            return self._r(200, {**self.settings, "plex_auth_token": tok and f"{tok[:3]}...{tok[-3:]}"})
        self.writes += 1
        ssl, port = data.get("plex_ssl", 0), data.get("plex_port", 1)
        nullable = ("media_server_type", "download_client_type")
        if (any(v is None and k not in nullable for k, v in data.items()) or isinstance(ssl, bool) or ssl not in (0, 1)
                or isinstance(port, bool) or not isinstance(port, int)):  # fmt: skip
            return self._r(400, {})  # the zod pipe
        merged = {**self.settings, **data}
        plex = merged["media_server_type"] == "plex"
        moved = any(self.settings[k] != merged[k] for k in ("plex_hostname", "plex_port", "plex_ssl"))
        if plex and moved and not self.settings["plex_auth_token"]:
            return self._r(200, {"status": "NOK", "code": 0, "message": "Authenticate with Plex before saving Plex server settings."})
        self.settings = merged
        return self._r(200, {"status": "OK", "code": 1, "message": "Success"})

    @staticmethod
    def _env(entity):
        return {"data": entity, "status": "OK", "code": 1, "message": "Success"}

    @staticmethod
    def _r(status, payload):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()
