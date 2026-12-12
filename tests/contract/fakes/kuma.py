"""A minimal Uptime Kuma 2.x socket (Engine.IO v4 long polling) for ``links/kuma.py`` and its hooks.

The server side of the protocol the real client speaks, from the pinned tag's ``server/server.js``: the open packet,
the Socket.IO CONNECT, one POST per event with an acknowledgement id, and the answer in the session's next GET. It
keeps an admin map (the ``setup`` event) and answers ``needSetup`` and ``login`` from it; ``disable_auth`` models the
app's own setting that logs a connection in without one.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

SEP = "\x1e"


class FakeKuma:
    """``handle(method, path, headers, body)`` -> ``(status, headers, body)``."""

    def __init__(self):
        self.admins: dict[str, str] = {}
        self.disable_auth = False
        self.sessions: dict[str, dict] = {}
        self.next = 0
        self.requests = []

    def handle(self, method, path, headers, body):
        self.requests.append((method, path, body))
        if not path.startswith("/socket.io/"):
            return 404, [], b""
        sid = (parse_qs(urlsplit(path).query).get("sid") or [None])[0]
        text = (body or b"").decode() if isinstance(body, bytes) else (body or "")
        if method == "GET" and sid is None:
            self.next += 1
            sid = f"s{self.next}"
            self.sessions[sid] = {"queue": [], "open": False}
            opened = {"sid": sid, "upgrades": [], "pingInterval": 25000, "pingTimeout": 20000}
            return 200, [], ("0" + json.dumps(opened)).encode()
        session = self.sessions.get(sid)
        if session is None:
            return 400, [], b"no session"
        if method == "GET":
            out, session["queue"] = SEP.join(session["queue"]), []
            return 200, [], out.encode()
        if text == "40":  # the Socket.IO CONNECT, then Kuma's own answer to every new socket
            session["open"] = True
            session["queue"] += ['40{"sid":"' + sid + '"}',
                                 '42["autoLogin"]' if self.disable_auth else '42["loginRequired"]']
        elif text == "1":  # the Engine.IO close
            self.sessions.pop(sid, None)
        elif text.startswith("42") and "[" in text:
            ack, payload = text[2:].split("[", 1)
            event, *args = json.loads("[" + payload)
            session["queue"].append(f"43{ack}" + json.dumps([self._answer(event, args)]))
        return 200, [], b"ok"

    def _answer(self, event, args):
        if event == "needSetup":
            return not self.admins
        if event == "setup":
            username, password = args
            if self.admins:
                return {"ok": False, "msg": "Uptime Kuma has been initialized"}
            self.admins[username] = password
            return {"ok": True, "msg": "successAdded"}
        if event == "login":
            data = args[0]
            if self.admins.get(data.get("username")) == data.get("password"):
                return {"ok": True, "token": "jwt"}
            return {"ok": False, "msg": "authInvalidPassword"}
        return {"ok": False, "msg": "unknown event"}
