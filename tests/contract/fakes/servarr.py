"""An in-process Servarr API (Sonarr ``/api/v3``, Prowlarr ``/api/v1``) for the contract tests.

The schemas are modelled on the real apps (field names from the apps' own APIs); they were NOT captured
from the pinned images (a gate check). Passwords and API keys read back masked, like the real
apps. ``writes`` counts every POST/PUT/DELETE; ``host_puts`` records each host-config PUT.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

MASK = "********"


def field(name, value=None, privacy="normal"):
    return {"name": name, "value": value, "privacy": privacy}


QBIT_SCHEMA = [{
    "implementation": "QBittorrent", "implementationName": "qBittorrent", "configContract": "QBittorrentSettings",
    "protocol": "torrent", "enable": True, "priority": 1,
    "fields": [field("host", "localhost"), field("port", 8080), field("useSsl", False),
               field("username"), field("password", None, "password"), field("tvCategory", "tv-sonarr"),
               field("recentTvPriority", 0)],
}]
QBIT_MOVIES_SCHEMA = [{
    **QBIT_SCHEMA[0],
    "fields": [field("host", "localhost"), field("port", 8080), field("useSsl", False),
               field("username"), field("password", None, "password"), field("movieCategory", "radarr"),
               field("movieImportedCategory"), field("recentMoviePriority", 0)],
}]
QBIT_MUSIC_SCHEMA = [{  # Lidarr (captured from the pinned image): the category field is musicCategory
    **QBIT_SCHEMA[0],
    "fields": [field("host", "localhost"), field("port", 8080), field("useSsl", False),
               field("username"), field("password", None, "password"), field("musicCategory", "lidarr"),
               field("musicImportedCategory"), field("recentMusicPriority", 0)],
}]


def _sab(category, *priorities):
    """Sabnzbd's download client: the field names Sonarr 4.0.20 returned in a smoke run (the others are modelled)."""
    return [{
        "implementation": "Sabnzbd", "implementationName": "SABnzbd", "configContract": "SabnzbdSettings",
        "protocol": "usenet", "enable": True, "priority": 1,
        "fields": [field("host", "localhost"), field("port", 8080), field("useSsl", False), field("urlBase"),
                   field("apiKey", None, "apiKey"), field("username"), field("password", None, "password"),
                   field(category), *[field(p, -100) for p in priorities]],
    }]


SAB_SCHEMA = _sab("tvCategory", "recentTvPriority", "olderTvPriority")
SAB_MOVIES_SCHEMA = _sab("movieCategory", "recentMoviePriority", "olderMoviePriority")
SAB_MUSIC_SCHEMA = _sab("musicCategory", "recentMusicPriority", "olderMusicPriority")


def _app(name):
    return {"implementation": name, "implementationName": name, "configContract": f"{name}Settings",
            "syncLevel": "disabled",
            "fields": [field("prowlarrUrl"), field("baseUrl"), field("apiKey", None, "apiKey"),
                       field("syncCategories", [5030, 5040])]}  # fmt: skip


APP_SCHEMA = [_app("Sonarr"), _app("Radarr"), _app("Whisparr"), _app("Lidarr")]


PROXY_SCHEMA = [{
    "implementation": "FlareSolverr", "implementationName": "FlareSolverr", "configContract": "FlareSolverrSettings",
    "tags": [], "fields": [field("host", "http://localhost:8191/"), field("requestTimeout", 60)],
}]


class FakeServarr:
    """One Servarr app: managed-entry resources, ``/system/status`` and ``/config/host``."""

    def __init__(self, api="/api/v3", key="key", resource="downloadclient", schema=None, validate=None):
        self.api, self.key, self.resource = api, key, resource
        self.schema = json.loads(json.dumps(schema or (QBIT_SCHEMA if resource == "downloadclient" else APP_SCHEMA)))
        self.validate = validate  # (entry) -> error message or None
        self.tester = None  # (entry) -> error message or None: ``POST <resource>/test``; None passes
        self.tests: list[dict] = []
        self.items: dict[int, dict] = {}
        self.next_id, self.writes, self.requests, self.host_puts = 1, 0, [], []
        self.profiles = [{"id": 4, "name": "HD-1080p"}, {"id": 5, "name": "Any"}]
        self.roots = [{"id": 1, "path": "/other/tv"}, {"id": 2, "path": "/homeserver/data/media/tv"}]
        self.root_posts, self.root_error = [], None
        self.root_required: tuple[str, ...] = ()  # fields the app's root folder POST must carry (Lidarr: name + profiles)
        self.metadata_profiles = [{"id": 1, "name": "Standard"}]  # Lidarr only
        self.host = {"id": 1, "authenticationMethod": "none",
                     "authenticationRequired": "disabledForLocalAddresses", "username": "", "password": ""}

    # -- helpers the tests use ------------------------------------------------------------------
    def add(self, name, implementation, **values):
        """An operator-made entry (no write is counted)."""
        tpl = json.loads(json.dumps(next(s for s in self.schema if s["implementation"] == implementation)))
        for f in tpl["fields"]:
            f["value"] = values.get(f["name"], f["value"])
        entry = {**tpl, "id": self.next_id, "name": name}
        self.items[self.next_id] = entry
        self.next_id += 1
        return entry

    def value(self, entry_id, name):
        return next(f["value"] for f in self.items[entry_id]["fields"] if f["name"] == name)

    def names(self):
        return sorted(i["name"] for i in self.items.values())

    # -- the wire -------------------------------------------------------------------------------
    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        if headers.get("X-Api-Key") != self.key:
            return self._r(401, {"error": "Unauthorized"})
        route = urlsplit(path).path.removeprefix(self.api).strip("/").split("/")
        data = json.loads(body) if body else None
        if route == ["system", "status"]:
            return self._r(200, {"appName": "fake"})
        if route[0] == "config" and route[1] == "host":
            return self._host(method, data)
        if route == ["qualityprofile"]:
            return self._r(200, self.profiles)
        if route == ["metadataprofile"]:
            return self._r(200, self.metadata_profiles)
        if route == ["rootfolder"]:
            return self._rootfolder(method, data)
        if route[0] != self.resource:
            return self._r(404, {})
        if route[1:] == ["schema"]:
            return self._r(200, self.schema)
        if route[1:] == ["test"] and method == "POST":  # the app's own connection test: no write
            self.tests.append(data)
            if self.tester and (why := self.tester(data)):
                return self._r(400, [{"propertyName": "", "errorMessage": why}])
            return self._r(200, {})
        if method == "GET" and len(route) == 1:
            return self._r(200, [self._masked(i) for i in self.items.values()])
        if method == "POST" and len(route) == 1:
            return self._save(None, data)
        item = int(route[1])
        if method == "PUT" and item in self.items:
            return self._save(item, data)
        if method == "DELETE":
            self.writes += 1
            return self._r(200 if self.items.pop(item, None) else 404, {})
        return self._r(404, {})

    def _rootfolder(self, method, data):
        """``GET`` lists ``roots``; ``POST {"path"}`` adds one (``root_error`` is the app's 400 for a missing folder)."""
        if method == "GET":
            return self._r(200, self.roots)
        self.writes += 1
        if absent := [k for k in self.root_required if not data.get(k)]:  # the real app's own validators
            return self._r(400, [{"propertyName": k, "errorMessage": f"'{k}' must not be empty."} for k in absent])
        if self.root_error:
            return self._r(400, [{"propertyName": "Path", "errorMessage": self.root_error}])
        made = {"id": max((r["id"] for r in self.roots), default=0) + 1, "path": data["path"], "accessible": True}
        self.roots.append(made)
        self.root_posts.append(data)
        return self._r(201, made)

    def _host(self, method, data):
        if method == "GET":
            return self._r(200, {**self.host, "password": ""})
        self.writes += 1
        self.host_puts.append(dict(data))
        self.host.update({k: v for k, v in data.items() if k not in ("password", "passwordConfirmation")})
        return self._r(202, self.host)

    def _save(self, item, data):
        self.writes += 1
        if self.validate and (why := self.validate(data)):
            return self._r(400, [{"propertyName": "x", "errorMessage": why}])
        if item is None:
            item, self.next_id = self.next_id, self.next_id + 1
        for f in data["fields"]:  # a masked value in a PUT means "keep what is stored"
            if f["value"] == MASK and item in self.items:
                f["value"] = next(g["value"] for g in self.items[item]["fields"] if g["name"] == f["name"])
        self.items[item] = {**data, "id": item}
        return self._r(201, self._masked(self.items[item]))

    @staticmethod
    def _masked(entry):
        out = json.loads(json.dumps(entry))
        for f in out["fields"]:
            if f.get("privacy") in ("password", "apiKey") and f["value"]:
                f["value"] = MASK
        return out

    @staticmethod
    def _r(status, payload):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()


class FakeProwlarr(FakeServarr):
    """Prowlarr: ``applications`` plus the ``indexerProxy`` and ``tag`` resources of the solver link."""

    def __init__(self, key):
        super().__init__("/api/v1", key, "applications", APP_SCHEMA)
        self.proxy = FakeServarr("/api/v1", key, "indexerProxy", PROXY_SCHEMA)
        self.tags: dict[int, str] = {}
        self.tag_writes, self.tag_in_use, self.next_tag = 0, False, 1
        self.indexers: list[dict] = []  # GET /api/v1/indexer (crossseed's torznab list)

    @property
    def total_writes(self):
        return self.writes + self.proxy.writes + self.tag_writes

    def add_tag(self, label):
        self.tags[self.next_tag] = label
        self.next_tag += 1
        return self.next_tag - 1

    def handle(self, method, path, headers, body):
        route = urlsplit(path).path.removeprefix(self.api).strip("/").split("/")
        if route[0] == "indexerProxy":
            return self.proxy.handle(method, path, headers, body)
        if route[0] == "indexer" and method == "GET" and headers.get("X-Api-Key") == self.key:
            return self._r(200, self.indexers)
        if route[0] != "tag":
            return super().handle(method, path, headers, body)
        if headers.get("X-Api-Key") != self.key:
            return self._r(401, {"error": "Unauthorized"})
        if method == "GET":
            return self._r(200, [{"id": i, "label": label} for i, label in self.tags.items()])
        self.tag_writes += 1
        if method == "POST":
            return self._r(201, {"id": self.add_tag(json.loads(body)["label"]), "label": json.loads(body)["label"]})
        if self.tag_in_use:
            return self._r(400, {"message": "tag is in use"})
        return self._r(200 if self.tags.pop(int(route[1]), None) else 404, {})


class Net:
    """Routes ``ctx.http`` requests by host name to the fakes (plugs into ``hookctx._transport``)."""

    def __init__(self, **hosts):
        self.hosts = hosts

    def transport(self, method, url, headers, body, timeout):
        u = urlsplit(url)
        return self.hosts[u.hostname].handle(method, u.path + (f"?{u.query}" if u.query else ""), headers, body)
