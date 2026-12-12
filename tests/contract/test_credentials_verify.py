"""Every ``verify_credentials`` hook against an in-process fake of its app.

Each app is checked four ways: the stored value logs in (accepted), it is refused (rejected), the app is
unreachable (unknown) and the app's own login is off or not clear (unknown). An accepted/rejected verdict sets
``in_use`` and ``verified_at``; an unknown leaves the row as it was. No stored value, reply body, cookie or token
may reach the job log or the activity rows. All values are fakes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

import pytest
from _lifecycle_helpers import make_runtime
from _links_helpers import LinkCtx, install

from stackhull.core import activity
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import credentials_verify as cv
from stackhull.lifecycle import hookctx
from stackhull.links.harvest import qbit_pbkdf2, tautulli_pbkdf2
from stackhull.render.compose import config_dir as real_config_dir

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"

BODY_SECRET, COOKIE_SECRET = "SECRET-BODY-c0ffee", "SECRET-COOKIE-beef"
MODES = ("ok", "bad", "down", "off")
# every stored value changes under URL and JSON encoding, so a leak of the encoded form is caught too
ODD = "+&= %/\\\"'"


def _basic_ok(headers, user, pw):
    want = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    return headers.get("Authorization") == want


def _form(body):
    return {k: v[0] for k, v in parse_qs((body or b"").decode()).items()}


def _json(body):
    return json.loads(body or b"{}")


def ok_json(extra=None):
    return 200, [("Content-Type", "application/json")], json.dumps({"token": BODY_SECRET, **(extra or {})}).encode()


def cookie(name):
    return ("Set-Cookie", f"{name}={COOKIE_SECRET}; Path=/; HttpOnly")


# -- the fakes: (method, path, headers, body, ctx) -> (status, headers, body) ------------------------------------------


def servarr(api):
    def serve(method, path, headers, body, s):
        if path == f"{api}/config/host":
            if headers.get("X-Api-Key") != s.secret("api_key"):
                return 401, [], b""
            meth = "external" if s.mode == "off" else "forms"
            return 200, [], json.dumps({"id": 1, "authenticationMethod": meth, "authenticationRequired": "enabled",
                                        "username": "admin", "urlBase": "", "apiKey": BODY_SECRET}).encode()  # fmt: skip
        if path == "/login" and method == "POST":
            f = _form(body)
            if f.get("username") == "admin" and f.get("password") == s.secret("ui_password"):
                return 302, [("Location", "/"), cookie("RadarrAuth")], b""
            return 302, [("Location", "/login?returnUrl=%2F&loginFailed=true")], b""
        return 404, [], b""

    return serve


def bazarr(method, path, headers, body, s):
    if path.startswith("/api/system/account") and method == "POST":
        f = _form(body)
        good = f.get("action") == "login" and f.get("password") == s.secret("admin_password")
        if good:
            return 204, [cookie("session")], b""
        if getattr(s, "bazarr403", False):
            return 403, [("Content-Type", "text/plain")], b'"Authentication failed"'
        return 401, [], BODY_SECRET.encode()
    return 404, [], b""


CSRF = "t" * 43  # a fake token of Tautulli's length


def tautulli(method, path, headers, body, s):
    if path == "/auth/login" and method == "GET":
        if getattr(s, "page", 200) != 200:
            return s.page, [], b""
        meta = "" if getattr(s, "notoken", False) else f'<meta name="csrf-token" content="{CSRF}">'
        return 200, [("Content-Type", "text/html"), cookie("tautulli_session_ab12")], f"<html><head>{meta}</head></html>".encode()
    if path == "/auth/signin" and method == "POST":
        s.signins = getattr(s, "signins", [])
        s.signins.append((headers.get("X-CSRF-Token"), "tautulli_session_ab12=" in headers.get("Cookie", "")))
        if not getattr(s, "notoken", False) and headers.get("X-CSRF-Token") != CSRF:
            return 403, [], json.dumps({"status": "403 Forbidden", "message": "Request forbidden"}).encode()
        f = _form(body)
        if f.get("username") == "admin" and f.get("password") == s.secret("admin_password"):
            return ok_json({"status": "success"})
        return 401, [], json.dumps({"status": "error", "message": "Invalid credentials."}).encode()
    return 404, [], b""


def profilarr(method, path, headers, body, s):
    if path == "/api/v1/databases":
        return (200, [], b"[]") if headers.get("X-Api-Key") == s.secret("api_key") else (401, [], b"")
    if path == "/auth/setup":
        return (200, [], b"<form>") if s.mode == "off" else (303, [("Location", "/auth/login")], b"")
    if path == "/auth/login" and method == "POST":
        f = _form(body)
        if f.get("username") == "admin" and f.get("password") == s.secret("admin_password"):
            return 303, [("Location", "/"), cookie("session")], b""
        return 400, [], BODY_SECRET.encode()
    return 404, [], b""


def qbittorrent(method, path, headers, body, s):
    if path == "/api/v2/app/version":
        return (200, [], b"v5.1.0") if s.mode == "off" or "SID=" in headers.get("Cookie", "") else (403, [], b"")
    if path == "/api/v2/auth/login" and method == "POST":
        s.logins += 1
        f = _form(body)
        good = f.get("username") == s.secret("webui_username") and f.get("password") == s.secret("webui_password")
        return (204, [cookie("SID")], b"") if good else (401, [], b"Fails.")
    return 404, [], b""


def sftpgo(method, path, headers, body, s):
    if path == "/api/v2/token":
        return ok_json() if _basic_ok(headers, "admin", s.secret("admin_password")) else (401, [], b"")
    return 404, [], b""


def vaultwarden(method, path, headers, body, s):
    if path == "/admin" and method == "POST":
        if s.mode == "off":
            return 404, [], b""
        if _form(body).get("token") == s.secret("admin_token"):
            return 303, [("Location", "/admin"), cookie("VW_ADMIN")], b""
        return 401, [], BODY_SECRET.encode()
    return 404, [], b""


def adguard(method, path, headers, body, s):
    if path == "/control/install/get_addresses":
        return (200, [], b"{}") if s.mode == "off" else (404, [], b"")
    if path == "/control/login" and method == "POST":
        good = _json(body) == {"name": "admin", "password": s.secret("admin_password")}
        return (200, [cookie("agh_session")], b"OK") if good else (401, [], b"")
    return 404, [], b""


def paperless(method, path, headers, body, s):
    if headers.get("Host") != "localhost:8000":  # Django ALLOWED_HOSTS
        return 400, [], b""
    if path == "/api/":  # the real app redirects to its schema view whatever the auth
        return 302, [("Location", "/api/schema/view/")], b""
    if path == "/api/profile/":
        if s.mode == "off":
            return 403, [], b""
        return ok_json() if _basic_ok(headers, "admin", s.secret("admin_password")) else (401, [], b"")
    return 404, [], b""


def portainer(method, path, headers, body, s):
    if path == "/api/auth" and method == "POST":
        if s.mode == "off":
            return 429, [], b""
        good = _json(body) == {"username": "admin", "password": s.secret("admin_password")}
        return ok_json({"jwt": BODY_SECRET}) if good else (422, [], b'{"message":"Invalid credentials"}')
    return 404, [], b""


def code_server(method, path, headers, body, s):
    if path == "/login" and method == "POST":
        if s.mode == "off":
            return 302, [("Location", "./")], b""
        if _form(body).get("password") == s.secret("password"):
            return 302, [("Location", "./"), cookie("code-server-session")], b""
        return 200, [], b"<div class=error>Incorrect password</div>"
    return 404, [], b""


def stalwart(method, path, headers, body, s):
    if path.startswith("/api/principal"):
        if s.mode == "off":
            return 404, [], b""
        return ok_json() if _basic_ok(headers, "admin", s.secret("admin_password")) else (401, [], b"")
    return 404, [], b""


def wg_easy(method, path, headers, body, s):
    if path == "/api/auth/methods" and method == "GET":
        return 200, [], json.dumps({"passwordDisabled": s.mode == "off"}).encode()
    if path == "/api/auth/password" and method == "POST":
        data = _json(body)
        if "remember" not in data:  # v15's zod schema rejects a bare username/password
            return 400, [], b'{"statusCode":400,"message":"Validation Error"}'
        if data.get("username") == "admin" and data.get("password") == s.secret("password"):
            return 200, [cookie("wg-session")], b'{"status":"success"}'
        return 401, [], b'{"statusCode":401,"message":"Invalid username or password"}'
    return 404, [], b""


# -- config files the hooks read -----------------------------------------------------------------------------------


def _bazarr_files(d, s):
    pw = s.secret("admin_password") if s.mode != "bad" else "other"
    kind = "" if s.mode == "off" else "form"
    (d / "config").mkdir(parents=True, exist_ok=True)
    md5 = hashlib.md5(pw.encode(), usedforsecurity=False).hexdigest()
    (d / "config" / "config.yaml").write_text(f"auth:\n  type: '{kind}'\n  username: admin\n  password: {md5}\n"
                                              "general:\n  base_url: ''\n", encoding="utf-8")  # fmt: skip


def _tautulli_files(d, s):
    value = '""' if s.mode == "off" else tautulli_pbkdf2(s.secret("admin_password"))
    (d / "config.ini").write_text(f"[General]\nhttp_username = admin\nhttp_password = {value}\nhttp_root = \"\"\n",
                                  encoding="utf-8")  # fmt: skip


def _qbit_files(d, s):
    (d / "qBittorrent").mkdir(parents=True, exist_ok=True)
    pw = s.secret("webui_password") if s.mode != "bad" else "a-different-password"
    (d / "qBittorrent" / "qBittorrent.conf").write_text(
        f"[Preferences]\nWebUI\\Username={s.secret('webui_username')}\n"
        f"WebUI\\Password_PBKDF2=\"{qbit_pbkdf2(pw)}\"\n", encoding="utf-8")  # fmt: skip


def _adguard_files(d, s, users=("admin",)):
    body = "".join(f"  - name: {u}\n    password: $2y$10$fake\n" for u in users)
    (d / "AdGuardHome.yaml").write_text("users:\n" + body if users else "users: []\n", encoding="utf-8")


def _stalwart_files(d, s, user="admin", secret="%{env:CS_FALLBACK_ADMIN_HASH}%"):
    (d / "etc").mkdir(parents=True, exist_ok=True)
    (d / "etc" / "config.toml").write_text(
        f'authentication.fallback-admin.user = "{user}"\nauthentication.fallback-admin.secret = "{secret}"\n',
        encoding="utf-8")  # fmt: skip


def _profilarr_files(d, s, users=("admin",)):
    (d / "data").mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(d / "data" / "profilarr.db")
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    con.executemany("INSERT INTO users (username) VALUES (?)", [(u,) for u in users])
    con.commit()
    con.close()


def _sftpgo_files(d, s):
    con = sqlite3.connect(d / "sftpgo.db")
    con.execute("CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT, filters TEXT)")
    if s.mode != "off":
        con.execute("INSERT INTO admins (username, filters) VALUES ('admin', '{}')")
    con.commit()
    con.close()


# app -> (fake, the secret every mode is judged on, an optional file writer)
APPS = {
    "prowlarr": (servarr("/api/v1"), "ui_password", None),
    "radarr": (servarr("/api/v3"), "ui_password", None),
    "sonarr": (servarr("/api/v3"), "ui_password", None),
    "whisparr": (servarr("/api/v3"), "ui_password", None),
    "bazarr": (bazarr, "admin_password", _bazarr_files),
    "tautulli": (tautulli, "admin_password", _tautulli_files),
    "profilarr": (profilarr, "admin_password", _profilarr_files),
    "qbittorrent": (qbittorrent, "webui_password", _qbit_files),
    "sftpgo": (sftpgo, "admin_password", _sftpgo_files),
    "vaultwarden": (vaultwarden, "admin_token", None),
    "adguard": (adguard, "admin_password", _adguard_files),
    "paperless": (paperless, "admin_password", None),
    "portainer": (portainer, "admin_password", None),
    "code-server": (code_server, "password", None),
    "stalwart": (stalwart, "admin_password", _stalwart_files),
    "wg-easy": (wg_easy, "password", None),
}


@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    boxes = []

    def build(app, mode):
        rt = make_runtime(state_dir, BUNDLED)
        cfg = tmp_path / "cfg"
        monkeypatch.setattr(hookctx, "render_config_dir", lambda m, root, opts: real_config_dir(m, str(cfg), opts))
        install(rt, app)
        rt.docker.add_container(f"cs-{app}", project=f"cs-{app}", service="main", labels={MANAGED_LABEL: "true"})
        for spec in rt.registry.get(app).secrets:  # unique values; the stored row starts unknown
            value = f"pw{len(spec.name)}-{hashlib.sha256(f'{app}{spec.name}'.encode()).hexdigest()[:20]}{ODD}"
            if spec.name.endswith("username"):  # a login name stays a plain word
                value = value[: -len(ODD)]
            rt.secrets.set(f"{app}.{spec.name}", value, kind=spec.kind, owner_app=app)
        with rt.db.transaction() as conn:
            conn.execute("UPDATE secrets_index SET in_use = NULL")
        fake, judged, files = APPS[app]

        def live(name):  # what the fake app accepts: the stored value, except the judged one in "bad" mode
            return f"the-app-uses-another-{name}" if mode == "bad" and name == judged else \
                rt.secrets.get(f"{app}.{name}").reveal()  # fmt: skip

        s = SimpleNamespace(mode=mode, calls=[], logins=0, secret=live, sent=[], force=None)
        d = Path(real_config_dir(rt.registry.get(app), str(cfg)) or cfg / app)
        if files:
            d.mkdir(parents=True, exist_ok=True)
            files(d, s)

        def transport(method, url, headers, body, timeout):
            u = urlsplit(url)
            s.calls.append((method, u.path, timeout))
            s.sent += [v for v in (headers.get("Authorization"), (body or b"").decode("utf-8", "replace"), u.query) if v]
            if mode == "down":
                raise ConnectionRefusedError("refused")
            return s.force if s.force else fake(method, u.path, headers, body, s)

        monkeypatch.setattr(hookctx, "_transport", transport)
        monkeypatch.setattr(hookctx, "_bridge", lambda _rt, app_id, port: (lambda: f"http://{app_id}"))
        boxes.append(rt)
        return SimpleNamespace(rt=rt, s=s, judged=judged, dir=d)

    yield build
    for rt in boxes:
        rt.db.close()


WANT = {"ok": ("accepted", True), "bad": ("rejected", False), "down": ("unknown", None), "off": ("unknown", None)}
# a config file alone never proves a refusal (it may be stale): these stay unknown and send nothing
# Profilarr answers a bad sign-in with a 400, which a CSRF or form error also gives: only a 401 is a refusal
WANT_FOR = {("qbittorrent", "bad"): ("unknown", None), ("profilarr", "bad"): ("unknown", None)}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("app", sorted(APPS))
def test_verifier(env, app, mode):
    e = env(app, mode)
    rt, ctx = e.rt, LinkCtx(e.rt)
    rows = cv.run_verify(ctx, app)
    got = {r["name"]: r for r in rows}
    state, in_use = WANT_FOR.get((app, mode), WANT[mode])
    assert got[e.judged]["verdict"] == state, (app, mode, got)
    meta = rt.secrets.meta(f"{app}.{e.judged}")
    assert meta.in_use is in_use
    assert (meta.verified_at is not None) == (state != "unknown")
    if mode == "down":
        assert got[e.judged]["reason"] == "unreachable"
    # one attempt per request, each capped at 10 s; a config file that already answers needs no request
    offline = {("bazarr", "off"), ("tautulli", "off"), ("sftpgo", "off"), ("qbittorrent", "bad")}
    assert bool(e.s.calls) != ((app, mode) in offline)
    assert all(t <= 10.0 for _m, _p, t in e.s.calls)
    assert len([c for c in e.s.calls if c[0] == "POST"]) <= 1  # one login, never retried
    if app == "qbittorrent":
        assert e.s.logins <= 1
        if mode == "bad":
            assert e.s.logins == 0  # the conf hash already says no: no login, no ban counter
            assert got[e.judged]["reason"] == "conf hash differs"
    acts = activity.list_recent(rt.db, 200, action=cv.ACTION, target=app)
    assert {a.detail["name"] for a in acts} == set(got)
    assert_no_leak(e, ctx, rows)


def leak_forms(e, app):
    """Every form a stored value travels in: plain, URL-encoded, JSON-escaped, and inside a Basic header."""
    values = [e.rt.secrets.get(f"{app}.{s.name}").reveal() for s in e.rt.registry.get(app).secrets
              if e.rt.secrets.meta(f"{app}.{s.name}")]  # fmt: skip
    forms = {BODY_SECRET, COOKIE_SECRET}
    for v in values:
        forms |= {v, quote(v, safe=""), quote_plus(v), json.dumps(v)[1:-1]}
        forms |= {base64.b64encode(f"{u}:{v}".encode()).decode() for u in ["admin", *values]}
    forms |= {x.partition(" ")[2] for x in e.s.sent if x.startswith("Basic ")}  # the header as sent
    forms |= {x for x in e.s.sent if any(v in x or quote_plus(v) in x for v in values)}  # whole request bodies
    return {f for f in forms if len(f) >= 8}


def assert_no_leak(e, ctx, rows):
    """Nothing secret reaches the job log, the activity rows or the returned rows, in any encoding."""
    acts = activity.list_recent(e.rt.db, 200, action=cv.ACTION)
    text = ctx.text + json.dumps([a.detail for a in acts]) + json.dumps(rows)
    app = e.rt.registry.get(rows[0]["app"]).id if rows else None
    for form in leak_forms(e, app) if app else ():
        assert form not in text, "a secret form leaked"


@pytest.mark.parametrize("reply", [
    (429, [("Retry-After", "60")], b""),
    (500, [], BODY_SECRET.encode()),
    (503, [], b""),
    (302, [("Location", "/elsewhere")], b""),
], ids=["429", "500", "503", "302"])  # fmt: skip
@pytest.mark.parametrize("app", sorted(APPS))
def test_an_unclear_reply_is_unknown_and_never_retried(env, app, reply):
    e = env(app, "ok")
    e.s.force = reply
    ctx = LinkCtx(e.rt)
    rows = cv.run_verify(ctx, app)
    assert rows and {r["verdict"] for r in rows} == {"unknown"}, (app, rows)
    for r in rows:
        meta = e.rt.secrets.meta(f"{app}.{r['name']}")
        assert meta.in_use is None and meta.verified_at is None  # an unknown leaves the row as it was
    assert len([c for c in e.s.calls if c[0] == "POST"]) <= 1 and len(e.s.calls) <= 3, e.s.calls
    if app == "qbittorrent":
        assert e.s.logins == 0  # the version probe already answered: no login
    assert_no_leak(e, ctx, rows)


def _adopted(monkeypatch):
    from stackhull.lifecycle import records

    monkeypatch.setattr(records, "active_deployment",
                        lambda db, app_id: SimpleNamespace(image_refs={"main": {"adopted": True}}))  # fmt: skip


# app -> how its admin gets another name than StackHull's ``admin`` (a v1 install keeps its own)
OTHER_ADMIN = {
    "adguard": lambda e, mp: _adguard_files(e.dir, e.s, users=("v1-owner",)),
    "stalwart": lambda e, mp: _stalwart_files(e.dir, e.s, user="v1-owner"),
    "profilarr": lambda e, mp: (e.dir / "data" / "profilarr.db").unlink() or _profilarr_files(e.dir, e.s, ("v1-owner",)),
    "sftpgo": lambda e, mp: (e.dir / "sftpgo.db").unlink() or _sftpgo_files(e.dir, SimpleNamespace(mode="off")),
    "paperless": lambda e, mp: _adopted(mp),
    "portainer": lambda e, mp: _adopted(mp),
}


@pytest.mark.parametrize("app", sorted(OTHER_ADMIN))
def test_an_admin_name_cs_does_not_know_is_not_tried(env, monkeypatch, app):
    e = env(app, "ok")
    OTHER_ADMIN[app](e, monkeypatch)
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), app)}
    assert rows["admin_password"]["verdict"] == "unknown"
    assert e.rt.secrets.meta(f"{app}.admin_password").in_use is None
    # no login: profilarr still checks its API key with one GET
    assert [c for c in e.s.calls if c[0] == "POST"] == [] and len(e.s.calls) <= (1 if app == "profilarr" else 0)
    assert all(p != "/api/" and "principal" not in p and "token" not in p for _m, p, _t in e.s.calls)


def test_stalwart_with_an_unmanaged_fallback_secret_is_not_tried(env):
    e = env("stalwart", "ok")
    _stalwart_files(e.dir, e.s, secret="$6$v1-own-hash")
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "stalwart")}
    assert rows["admin_password"]["reason"] == "fallback admin not managed" and e.s.calls == []


@pytest.mark.parametrize("app", ["bazarr", "profilarr"])
@pytest.mark.parametrize("status", [400, 403, 404, 422])
def test_only_a_401_is_a_refusal(env, app, status):
    e = env(app, "bad")  # the value differs (bazarr: its conf hash too), but the app's answer is not a 401
    e.s.force = (status, [], BODY_SECRET.encode())
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), app)}
    assert rows["admin_password"]["verdict"] == "unknown"
    assert e.rt.secrets.meta(f"{app}.admin_password").in_use is None


def _posts(e):
    return len([c for c in e.s.calls if c[0] == "POST"])


def test_a_refusal_sends_no_more_logins_until_a_manual_check_or_a_new_value(env):
    e = env("bazarr", "bad")
    ctx = LinkCtx(e.rt)
    first = {r["name"]: r for r in cv.run_verify(ctx, "bazarr")}
    assert first["admin_password"]["verdict"] == "rejected" and _posts(e) == 1
    calls, acts = len(e.s.calls), len(activity.list_recent(e.rt.db, 200, action=cv.ACTION, target="bazarr"))
    again = cv.run_verify(ctx, "bazarr")  # automatic (post-deploy, daily): no request at all, nothing recorded
    got = {r["name"]: r for r in again}
    assert len(e.s.calls) == calls and got["admin_password"]["verdict"] == "rejected"
    assert all(r["reason"] == cv.BLOCKED for n, r in got.items() if n != "admin_password")
    assert len(activity.list_recent(e.rt.db, 200, action=cv.ACTION, target="bazarr")) == acts
    cv.run_verify(ctx, "bazarr", manual=True)  # the operator's Check: exactly one fresh login
    assert _posts(e) == 2
    cv.run_verify(ctx, "bazarr")
    assert _posts(e) == 2  # still refused: the block holds
    e.rt.secrets.set("bazarr.admin_password", "a-new-value" + ODD, kind="password", owner_app="bazarr")
    with e.rt.db.transaction() as conn:  # stamps are second-resolution: put the rotation after the check
        conn.execute("UPDATE secrets_index SET rotated_at = '2999-01-01T00:00:00Z' "
                     "WHERE name = 'bazarr.admin_password'")  # fmt: skip
    cv.run_verify(ctx, "bazarr")
    assert _posts(e) == 3  # a new value clears the block
    assert_no_leak(e, ctx, again)


@pytest.mark.parametrize(("status", "want"), [(401, "rejected"), (403, "unknown"), (500, "unknown")])
def test_profilarr_api_key_only_a_401_refuses(env, monkeypatch, status, want):
    def keyed(method, path, headers, body, s):
        return (status, [], b"") if path == "/api/v1/databases" else profilarr(method, path, headers, body, s)

    monkeypatch.setitem(APPS, "profilarr", (keyed, "admin_password", _profilarr_files))
    e = env("profilarr", "ok")
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "profilarr")}
    assert rows["api_key"]["verdict"] == want
    assert e.rt.secrets.meta("profilarr.api_key").in_use is (False if want == "rejected" else None)


@pytest.mark.parametrize("error", ["ScopeError", "HookRevoked"])
@pytest.mark.parametrize(("app", "swallowed"), [("profilarr", "users unreadable"), ("sftpgo", "admins unreadable")])
def test_a_scope_error_in_the_store_read_is_not_swallowed(env, monkeypatch, app, swallowed, error):
    from stackhull.lifecycle import hooks

    def violate(self, *a, **k):
        raise getattr(hooks, error)("out of scope")

    e = env(app, "ok")
    monkeypatch.setattr(hookctx.Files, "sqlite_query", violate)
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), app)}
    assert rows["admin_password"]["verdict"] == "unknown"
    assert rows["admin_password"]["reason"] != swallowed  # the hook failed: not a quiet "cannot tell"
    assert _posts(e) == 0


def test_profilarr_401_is_a_refusal(env, monkeypatch):
    def refusing(method, path, headers, body, s):
        status, hdrs, data = profilarr(method, path, headers, body, s)
        return (401, [], b"") if path == "/auth/login" and status == 400 else (status, hdrs, data)

    monkeypatch.setitem(APPS, "profilarr", (refusing, "admin_password", _profilarr_files))
    e = env("profilarr", "bad")
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "profilarr")}
    assert rows["admin_password"]["verdict"] == "rejected"
    assert e.rt.secrets.meta("profilarr.admin_password").in_use is False


def test_qbit_hash_match_but_login_refused_is_rejected(env):
    e = env("qbittorrent", "ok")
    e.s.secret = lambda n: "nobody-knows" if n == "webui_password" else e.rt.secrets.get(f"qbittorrent.{n}").reveal()
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "qbittorrent")}
    assert rows["webui_password"]["verdict"] == "rejected" and e.s.logins == 1
    assert rows["webui_username"]["verdict"] == "unknown"


def _qbit_conf(e, user_line, hash_line):
    (e.dir / "qBittorrent" / "qBittorrent.conf").write_text(f"[Preferences]\n{user_line}{hash_line}", encoding="utf-8")


@pytest.mark.parametrize(("user_line", "hash_line", "reason"), [
    ("WebUI\\Username=someone-else\n", None, "username differs"),
    (None, "WebUI\\Password_PBKDF2=\"@ByteArray(:)\"\n", "conf hash unreadable"),
    (None, "WebUI\\Password_PBKDF2=\"@ByteArray(bm90LWE=)\"\n", "conf hash unreadable"),
    (None, "WebUI\\Password_PBKDF2=\"@ByteArray(!!!:???)\"\n", "conf hash unreadable"),
    (None, "WebUI\\Password_PBKDF2=\"\"\n", "conf hash unreadable"),
    (None, "", "conf hash unreadable"),
])  # fmt: skip
def test_qbit_sends_no_login_that_cannot_succeed(env, user_line, hash_line, reason):
    e = env("qbittorrent", "ok")
    user = e.s.secret("webui_username")
    _qbit_conf(e, f"WebUI\\Username={user}\n" if user_line is None else user_line,
               f"WebUI\\Password_PBKDF2=\"{qbit_pbkdf2(e.s.secret('webui_password'))}\"\n" if hash_line is None
               else hash_line)  # fmt: skip
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "qbittorrent")}
    assert e.s.calls == [] and e.s.logins == 0  # no request at all, so no ban counter
    assert {n: (r["verdict"], r["reason"]) for n, r in rows.items()} == {
        "webui_username": ("unknown", reason), "webui_password": ("unknown", reason)}
    assert e.rt.secrets.meta("qbittorrent.webui_password").in_use is None
    assert e.rt.secrets.meta("qbittorrent.webui_username").in_use is None


def test_qbit_missing_conf_sends_nothing(env):
    e = env("qbittorrent", "ok")
    (e.dir / "qBittorrent" / "qBittorrent.conf").unlink()
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "qbittorrent")}
    assert e.s.calls == []
    assert {r["verdict"] for r in rows.values()} == {"unknown"}


def test_qbit_username_is_only_accepted_by_a_real_login(env):
    e = env("qbittorrent", "ok")
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "qbittorrent")}
    assert e.s.logins == 1 and rows["webui_username"]["verdict"] == "accepted"
    assert rows["webui_username"]["status"] == "2xx"


def test_servarr_api_key_refused(env):
    e = env("sonarr", "ok")
    with e.rt.db.transaction() as conn:
        conn.execute("UPDATE secrets_index SET in_use = 1")
    e.s.secret = lambda n: "wrong-key" if n == "api_key" else e.rt.secrets.get(f"sonarr.{n}").reveal()
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "sonarr")}
    assert rows["api_key"]["verdict"] == "rejected"
    assert rows["ui_password"]["verdict"] == "unknown"
    assert e.rt.secrets.meta("sonarr.ui_password").in_use is True  # unknown leaves the row as it was
    assert e.rt.secrets.meta("sonarr.api_key").in_use is False


def operator_servarr(api, method, user):
    """A Servarr whose login the operator owns: an IdP login, or a Forms/Basic login under another name."""
    def serve(method_, path, headers, body, s):
        if path == f"{api}/config/host":
            if headers.get("X-Api-Key") != s.secret("api_key"):
                return 401, [], b""
            return 200, [], json.dumps({"id": 1, "authenticationMethod": method, "authenticationRequired": "enabled",
                                        "username": user, "urlBase": ""}).encode()  # fmt: skip
        if path == "/login" and method_ == "POST":
            return 302, [("Location", "/login?returnUrl=%2F&loginFailed=true")], b""
        return 404, [], b""
    return serve


@pytest.mark.parametrize(("method", "user"),
                         [("forms", "operator"), ("basic", "operator"), ("oidc", ""), ("external", "")])
def test_an_operator_managed_login_is_not_tried(env, monkeypatch, method, user):
    monkeypatch.setitem(APPS, "sonarr", (operator_servarr("/api/v3", method, user), "ui_password", None))
    e = env("sonarr", "ok")
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "sonarr")}
    assert rows["ui_password"]["verdict"] == "unknown"
    assert rows["ui_password"]["reason"] == "operator-managed login"  # recorded as managed, never a refusal
    assert e.rt.secrets.meta("sonarr.ui_password").in_use is None  # untouched: no cleared in_use, no Rotate prompt
    assert [c for c in e.s.calls if c[0] == "POST"] == []  # no login with a password that is not the app's


def test_bazarr_refusal_with_a_matching_hash_stays_unknown(env):
    e = env("bazarr", "ok")
    real = e.s.secret
    e.s.secret = lambda n: "not-it" if n == "admin_password" else real(n)  # the app refuses, the conf hash matches
    rows = {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), "bazarr")}
    assert rows["admin_password"]["verdict"] == "unknown"
    assert rows["admin_password"]["reason"] == "refused but hash matches"


def _row(e, app, name):
    return {r["name"]: r for r in cv.run_verify(LinkCtx(e.rt), app)}[name]


def _qbit_conf_as(e, user_line):
    pw = qbit_pbkdf2(e.s.secret("webui_password"))
    _qbit_conf(e, user_line, f'WebUI\\Password_PBKDF2="{pw}"\n')


@pytest.mark.parametrize("user_line", ["", "WebUI\\Username=\n"], ids=["absent", "empty"])
def test_qbittorrent_without_a_username_logs_in_as_admin(env, user_line):
    e = env("qbittorrent", "ok")
    e.rt.secrets.set("qbittorrent.webui_username", "admin", kind="password", owner_app="qbittorrent")
    _qbit_conf_as(e, user_line)
    assert _row(e, "qbittorrent", "webui_password")["verdict"] == "accepted"
    assert e.s.logins == 1


@pytest.mark.parametrize("user_line", ["", "WebUI\\Username=\n"], ids=["absent", "empty"])
def test_qbittorrent_absent_username_with_another_stored_user_is_unknown(env, user_line):
    e = env("qbittorrent", "ok")  # the stored username is not ``admin``
    _qbit_conf_as(e, user_line)
    row = _row(e, "qbittorrent", "webui_password")
    assert row["verdict"] == "unknown" and row["reason"] == "username differs"
    assert e.s.logins == 0 and e.s.calls == []


def test_bazarr_403_authentication_failed_is_a_refusal(env):
    e = env("bazarr", "bad")
    e.s.bazarr403 = True
    assert _row(e, "bazarr", "admin_password")["verdict"] == "rejected"
    assert e.rt.secrets.meta("bazarr.admin_password").in_use is False


def test_bazarr_403_authentication_failed_with_a_matching_hash_is_unknown(env):
    e = env("bazarr", "ok")
    e.s.force = (403, [("Content-Type", "text/plain")], b'"authentication FAILED"\n')
    row = _row(e, "bazarr", "admin_password")
    assert row["verdict"] == "unknown" and row["reason"] == "refused but hash matches"


def test_bazarr_another_403_body_is_not_a_refusal(env):
    e = env("bazarr", "bad")
    e.s.force = (403, [], b'"Forbidden"')
    row = _row(e, "bazarr", "admin_password")
    assert row["verdict"] == "unknown" and row["reason"] == "unexpected reply"


def test_tautulli_sends_the_page_token_and_cookie_once(env):
    e = env("tautulli", "ok")
    ctx = LinkCtx(e.rt)
    rows = cv.run_verify(ctx, "tautulli")
    assert rows[0]["verdict"] == "accepted"
    assert [c[:2] for c in e.s.calls] == [("GET", "/auth/login"), ("POST", "/auth/signin")]
    assert e.s.signins == [(CSRF, True)]
    assert_no_leak(e, ctx, rows)
    assert CSRF not in ctx.text + json.dumps(rows)


def test_tautulli_wrong_password_is_rejected(env):
    e = env("tautulli", "bad")
    assert _row(e, "tautulli", "admin_password")["verdict"] == "rejected"
    assert len(e.s.signins) == 1


def test_tautulli_without_a_token_posts_without_the_header(env):
    e = env("tautulli", "ok")
    e.s.notoken = True
    assert _row(e, "tautulli", "admin_password")["verdict"] == "accepted"
    assert e.s.signins == [(None, True)]


def test_tautulli_login_page_failure_sends_no_signin(env):
    e = env("tautulli", "ok")
    e.s.page = 500
    assert _row(e, "tautulli", "admin_password")["verdict"] == "unknown"
    assert [c[:2] for c in e.s.calls] == [("GET", "/auth/login")]
