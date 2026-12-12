"""An in-process Plex Media Server for the contract tests: ``/identity`` and ``/:/prefs``.

Modelled on Plex's documented API (``X-Plex-Token`` header, ``PUT /:/prefs?<id>=<value>``); NOT captured
from the pinned image. ``puts`` lists each prefs write; ``sections`` starts empty like a freshly claimed server
(``GET``/``POST /library/sections``, scanner and agent names as Plex's own web client sends them) and
``creates`` lists each section POST's query. ``refused_creates`` makes that many section POSTs answer 403 first,
as a freshly claimed server does while it signs in: it serves reads before it accepts writes; ``create_error``
makes every section POST answer one other status instead (a hard error, not a sign-in refusal).
``refused_puts`` and ``put_error`` do the same for ``PUT /:/prefs``.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit

PREF_IDS = ("customCertificatePath", "customCertificateKey", "customCertificateDomain")


class FakePlex:
    """One Plex server with a token and a settings table."""

    def __init__(self, token, machine="0123456789abcdef"):
        self.token, self.machine = token, machine
        self.prefs = {k: "" for k in PREF_IDS}
        self.puts: list[dict] = []
        self.sections: list[dict] = []
        self.creates: list[dict] = []
        self.refused_creates = 0  # section POSTs answered 403 first (a fresh claim signs in; reads come first)
        self.create_error = 0  # a status every section POST answers instead (a hard error, never waited out)
        self.refused_puts = 0  # prefs PUTs answered 403 first (the same sign-in window)
        self.put_error = 0  # a status every prefs PUT answers instead
        self.requests: list[tuple[str, str]] = []

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        u = urlsplit(path)
        if u.path == "/identity":
            return 200, [("Content-Type", "text/xml")], f'<MediaContainer machineIdentifier="{self.machine}"/>'.encode()
        if headers.get("X-Plex-Token") != self.token:
            return 401, [], b""
        if u.path == "/:/prefs" and method == "GET":
            doc = {"MediaContainer": {"Setting": [{"id": k, "value": v} for k, v in self.prefs.items()]}}
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode()
        if u.path == "/:/prefs" and method == "PUT":
            if self.put_error:
                return self.put_error, [], b""
            if self.refused_puts:
                self.refused_puts -= 1
                return 403, [], b""
            changes = dict(parse_qsl(u.query, keep_blank_values=True))
            self.puts.append(changes)
            self.prefs.update(changes)
            return 200, [], b""
        if u.path == "/library/sections" and method == "GET":
            doc = {"MediaContainer": {"size": len(self.sections), **({"Directory": self.sections} if self.sections else {})}}
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode()
        if u.path == "/library/sections" and method == "POST":
            if self.create_error:
                return self.create_error, [], b""
            if self.refused_creates:
                self.refused_creates -= 1
                return 403, [], b""
            q = dict(parse_qsl(u.query, keep_blank_values=True))
            if not all(q.get(k) for k in ("name", "type", "agent", "scanner", "language", "location")):
                return 400, [], b""
            self.creates.append(q)
            self.sections.append({"key": str(len(self.sections) + 1), "title": q["name"], "type": q["type"]})
            return 201, [], b""
        return 404, [], b""
