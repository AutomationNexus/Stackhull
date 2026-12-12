"""An in-process Seerr for the contract tests: ``/api/v1/settings/{public,sonarr,radarr}``.

Modelled on Seerr's documented API (``X-Api-Key`` header); NOT captured from the pinned image.
``writes`` counts every POST/PUT/DELETE. A body carrying ``id`` gets the 400 a real Seerr sends
(``request/body/id is read-only``, seen on a live Seerr).
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit


class FakeSeerr:
    """One Seerr: the ``initialized`` flag and the two server lists."""

    def __init__(self, key, initialized=False):
        self.key, self.initialized = key, initialized
        self.servers = {"sonarr": {}, "radarr": {}}
        self.next_id, self.writes, self.requests = 1, 0, []

    def add(self, kind, name, **fields):
        """An operator-made server (no write is counted)."""
        entry = {"id": self.next_id, "name": name, "hostname": "elsewhere", "port": 8989, "apiKey": "theirs",
                 "useSsl": False, "baseUrl": "", "isDefault": False, "is4k": False, **fields}
        self.servers[kind][self.next_id] = entry
        self.next_id += 1
        return entry

    def names(self, kind):
        return sorted(e["name"] for e in self.servers[kind].values())

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        route = urlsplit(path).path.removeprefix("/api/v1/settings/").split("/")
        if route == ["public"]:
            return self._r(200, {"initialized": self.initialized})
        if headers.get("X-Api-Key") != self.key:
            return self._r(403, {"message": "no"})
        kind = route[0]
        if kind not in self.servers:
            return self._r(404, {})
        items, data = self.servers[kind], json.loads(body) if body else None
        if method == "GET":
            return self._r(200, list(items.values()))
        if method in ("POST", "PUT") and "id" in (data or {}):
            return self._r(400, {"message": "request/body/id is read-only"})
        if method == "POST":
            self.writes += 1
            items[self.next_id] = {**data, "id": self.next_id}
            self.next_id += 1
            return self._r(201, items[self.next_id - 1])
        item = int(route[1])
        if method == "PUT" and item in items:
            self.writes += 1
            items[item] = {**data, "id": item}
            return self._r(200, items[item])
        if method == "DELETE":
            self.writes += 1
            return self._r(200 if items.pop(item, None) else 404, {})
        return self._r(404, {})

    @staticmethod
    def _r(status, payload):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()
