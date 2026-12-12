"""An in-process Jellyfin for the contract tests: the first-run wizard, the login, the API keys and the libraries.

Modelled on Jellyfin 12.4 and a smoke run against the pinned image:

* Two processes: before ``ready`` the setup one answers ``/System/Info/Public`` with a camelCase body
  (``startupWizardCompleted``) and everything else a 503 loading page; the main app turns the body PascalCase
  (``StartupWizardCompleted``) and opens the API.
* ``GET /Startup/User`` runs the first-user creation and answers 404-less; ``POST /Startup/User`` only updates the
  first user and answers 404 while none exists. ``POST /Startup/Complete`` closes the wizard; ``/Startup/*`` then 401s.
* A session token works on every endpoint as ``Authorization: MediaBrowser Token="<token>"``; so does an API key
  (``X-Emby-Token``, ``?api_key=`` and ``Bearer`` do not: they answer 401, like the image).
"""

from __future__ import annotations

import json
import re
import secrets as _secrets
from urllib.parse import parse_qsl, urlsplit

_TOKEN = re.compile(r'MediaBrowser Token="([^"]+)"')
_CLIENT = re.compile(r'MediaBrowser Client="[^"]+"')


class FakeJellyfin:
    """One Jellyfin server: the wizard, the admin password, the session tokens, the keys and the libraries."""

    def __init__(self, *, ready=True, claimed=False, admin=None, password=None):
        self.ready = ready  # False: the setup process holds the port (503 everywhere but /System/Info/Public)
        self.claimed = claimed
        self.users = [admin] if admin else []
        self.password = password
        self.sessions: set[str] = set()
        self.keys: list[dict] = []
        self.libraries: list[dict] = []
        self.requests: list[tuple[str, str]] = []
        self.writes = 0

    # -- helpers ---------------------------------------------------------------------------------

    @staticmethod
    def _json(doc):
        return 200, [("Content-Type", "application/json")], json.dumps(doc).encode()

    def _authed(self, headers):
        m = _TOKEN.fullmatch(headers.get("Authorization", ""))
        tok = m.group(1) if m else None
        return tok if tok and (tok in self.sessions or any(k["AccessToken"] == tok for k in self.keys)) else None

    def key(self, name="Stackhull"):
        return next((k["AccessToken"] for k in self.keys if k["AppName"] == name), None)

    # -- the API ---------------------------------------------------------------------------------

    def handle(self, method, path, headers, body):
        u = urlsplit(path)
        query = dict(parse_qsl(u.query, keep_blank_values=True))
        self.requests.append((method, u.path))
        if method != "GET":
            self.writes += 1
        if not self.ready:  # the setup process: its two public answers, then the loading page everywhere else
            if u.path == "/System/Info/Public":
                return self._json({"startupWizardCompleted": self.claimed})
            return 503, [("Content-Type", "text/html")], b"<html><body>Jellyfin is starting</body></html>"
        if u.path == "/System/Info/Public":
            return self._json({"StartupWizardCompleted": self.claimed, "ServerName": "jellyfin"})
        if u.path.startswith("/Startup/"):
            return self._startup(method, u.path, body)
        if u.path == "/Users/AuthenticateByName" and method == "POST":
            return self._login(headers, body)
        if u.path == "/Sessions/Logout" and method == "POST":
            tok = self._authed(headers)
            if tok:
                self.sessions.discard(tok)
            return 204, [], b""
        if self._authed(headers) is None:
            return 401, [], b""
        if u.path == "/System/Info" and method == "GET":
            return self._json({"ServerName": "jellyfin"})
        if u.path == "/Auth/Keys":
            if method == "POST":
                self.keys.append({"AppName": query.get("app") or "", "AccessToken": _secrets.token_hex(10)})
                return 204, [], b""
            return self._json({"Items": [dict(k) for k in self.keys]})
        if u.path == "/Library/VirtualFolders":
            if method == "POST":
                self.libraries.append({"Name": query.get("name"), "CollectionType": query.get("collectionType"),
                                       "Locations": [{"Path": p} for p in query.get("paths", "").split("|") if p]})
                return 204, [], b""
            return self._json([dict(lib) for lib in self.libraries])
        return 404, [], b""

    def _startup(self, method, path, body):
        if self.claimed:
            return 401, [], b""
        if path == "/Startup/Configuration":
            if method == "GET":
                return self._json({"UICulture": "en-US", "MetadataCountryCode": "US",
                                   "PreferredMetadataLanguage": "en"})
            return 204, [], b""
        if path == "/Startup/User":
            if method == "GET":
                if not self.users:  # UserManager.InitializeAsync creates the first user (named after the container)
                    self.users.append("jellyfin")
                return self._json({"Name": self.users[0]})
            if not self.users:  # 12.4: UpdateStartupUser only updates the first user, and 404s while none exists
                return 404, [], b""
            doc = json.loads(body or b"{}")
            self.users[0] = doc.get("Name") or self.users[0]
            self.password = doc.get("Password")
            return 204, [], b""
        if path == "/Startup/Complete":
            self.claimed = True
            return 204, [], b""
        return 404, [], b""

    def _login(self, headers, body):
        if _CLIENT.search(headers.get("Authorization", "")) is None:
            return 400, [], b""
        doc = json.loads(body or b"{}")
        if not self.users or not self.password:
            return 401, [], b""
        if doc.get("Username") != self.users[0] or doc.get("Pw") != self.password:
            return 401, [], b""
        token = _secrets.token_hex(10)
        self.sessions.add(token)
        return self._json({"AccessToken": token, "User": {"Name": self.users[0]}})
