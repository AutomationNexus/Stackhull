"""An in-process Profilarr v2 for the contract tests: first-run setup, form sign-in and the Arr form action.

Modelled on the v2 source (``/auth/setup``, ``/auth/login``, ``/arr/new``, ``GET /api/v1/arr``) and confirmed for
the delete path against v2.3.1: ``docs/api/v1/schemas/arr.yaml`` marks ``id`` a required integer of every listed
instance, and ``src/routes/arr/+page.server.ts`` reads the ``id`` form field, deletes, and redirects 303 to ``/arr``
(404 when the instance is already gone, 400 without an id). The ``/arr/new`` action needs the ``Origin`` header
and a session cookie, like a SvelteKit form action. Every form POST is CSRF-checked like SvelteKit's: ``Host`` must be the
authority of ``Origin`` (the transport dials the bridge IP, so the hook sets ``Host`` itself; proven on the VM).
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit

ARR_FIELDS = ("name", "type", "url", "external_url", "api_key", "tags")


class FakeProfilarr:
    """One Profilarr: ``user`` is None until the setup form is posted."""

    def __init__(self, key, origin="http://profilarr:6868"):
        self.key, self.origin = key, origin
        self.user: tuple[str, str] | None = None
        self.arr: list[dict] = []
        self.arr_seq = 0  # the id the next ``/arr/new`` entry gets
        self.delete_status: int | None = None  # make the delete form action answer this status instead
        self.delete_loc: str | None = None  # the Location a 3xx delete answers with instead of /arr
        self.delete_noop = False  # answer the usual 303 to /arr but keep the entry (a delete that did not happen)
        self.sessions: set[str] = set()
        self.requests: list[tuple[str, str]] = []
        self.forms: list[tuple[str, dict]] = []
        self.form_headers: list[tuple[str, dict]] = []
        self.databases: list[dict] = []
        self.db_writes: list[tuple[str, dict]] = []  # (method, body) of each POST/PATCH to /api/v1/databases

    def claim(self, username, password):
        """The operator's own account (an adopted host)."""
        self.user = (username, password)

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        p = urlsplit(path).path
        if headers.get("X-Api-Key") and not p.startswith("/api/v1/"):
            return self._r(403)  # 2.3: "API key auth is not accepted for this path"
        form = dict(parse_qsl((body or b"").decode(), keep_blank_values=True)) if method == "POST" else {}
        if method == "POST":
            self.forms.append((p, form))
            if "x-www-form-urlencoded" in headers.get("Content-Type", ""):  # a form action, not the JSON API
                self.form_headers.append((p, dict(headers)))
                if headers.get("Host") != urlsplit(self.origin).netloc:
                    return self._r(403)  # SvelteKit's CSRF check: Origin must match the request's Host
        if p == "/auth/setup":
            if self.user is not None:
                return self._r(303, loc="/auth/login")
            if method == "GET":
                return self._r(200)
            ok = len(form.get("username", "")) >= 3 and len(form.get("password", "")) >= 8
            if not ok or form.get("password") != form.get("confirmPassword"):
                return self._r(400)
            self.user = (form["username"], form["password"])
            return self._r(303, loc="/")
        if p == "/auth/login" and method == "POST":
            if self.user != (form.get("username"), form.get("password")):
                return self._r(401)
            self.sessions.add("sess-1")
            return self._r(303, loc="/", cookie="session=sess-1; Path=/; HttpOnly")
        if p == "/api/v1/arr" and method == "GET":
            if headers.get("X-Api-Key") != self.key:
                return self._r(401)
            return self._r(200, [{k: v for k, v in e.items() if k != "api_key"} for e in self.arr])
        if p.startswith("/api/v1/databases"):
            return self._databases(method, p, headers, body)
        if p == "/arr/new" and method == "POST":
            if headers.get("Origin") != self.origin or "session=sess-1" not in headers.get("Cookie", ""):
                return self._r(403)
            if set(form) != set(ARR_FIELDS):
                return self._r(400)
            self.arr_seq += 1
            self.arr.append({**form, "id": self.arr_seq})
            return self._r(303, loc="/arr")
        if p == "/arr" and method == "POST" and urlsplit(path).query == "/delete":
            # the /arr page's delete form action: same session and CSRF check as /arr/new; the id in the form
            if headers.get("Origin") != self.origin or "session=sess-1" not in headers.get("Cookie", ""):
                return self._r(403)
            if self.delete_status is not None:
                loc = self.delete_loc if 300 <= self.delete_status < 400 else None
                return self._r(self.delete_status, loc=loc)
            try:
                ident = int(form.get("id", ""))
            except (TypeError, ValueError):
                return self._r(400)
            row = next((e for e in self.arr if e.get("id") == ident), None)
            if row is None:
                return self._r(404)
            if self.delete_noop:
                return self._r(303, loc="/arr")  # the success answer without the effect: the hook must re-list
            self.arr.remove(row)
            return self._r(303, loc="/arr")
        return self._r(404)

    def _databases(self, method, p, headers, body):
        """``/api/v1/databases``: the reply carries ``hasPat``, never the token (expected shape)."""
        if headers.get("X-Api-Key") != self.key:
            return self._r(401)
        if method == "GET" and p == "/api/v1/databases":
            return self._r(200, [{k: v for k, v in d.items() if k != "personal_access_token"} for d in self.databases])
        data = json.loads(body) if body else {}
        self.db_writes.append((method, data))
        if method == "POST" and p == "/api/v1/databases":
            row = {**data, "id": len(self.databases) + 1, "uuid": f"db-uuid-{len(self.databases) + 1}", "enabled": True,
                   "last_synced_at": None, "hasPat": bool(data.get("personal_access_token"))}
            self.databases.append(row)
            return self._r(201, {k: v for k, v in row.items() if k != "personal_access_token"})
        row = next((d for d in self.databases if p == f"/api/v1/databases/{d['id']}"), None)
        if method == "PATCH" and row is not None:
            row.update(data)
            row["hasPat"] = bool(row.get("personal_access_token"))
            return self._r(200, {k: v for k, v in row.items() if k != "personal_access_token"})
        return self._r(404)

    @staticmethod
    def _r(status, payload=None, loc=None, cookie=None):
        hdrs = [("Content-Type", "application/json")]
        if loc:
            hdrs.append(("Location", loc))
        if cookie:
            hdrs.append(("Set-Cookie", cookie))
        return status, hdrs, json.dumps(payload if payload is not None else {}).encode()
