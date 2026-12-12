"""Profilarr hooks: key and password preseed, the first-run claim and the Arr entries (LINKS sections 3, 5).

Profilarr v2's REST API only lists Arr instances, so a link signs in on the bridge alias and posts the
``/arr/new`` form action. That action is not a documented API (RISKS R37); the contract test pins it.
"""

from __future__ import annotations

from stackhull.apps.profilarr import pcd
from stackhull.lifecycle.hooks import HookRevoked, LinkFailed, ManagedRef, ScopeError
from stackhull.links.formats import form_encode
from stackhull.links.harvest import ensure_secret
from stackhull.links.markers import is_ours_name, strip_suffix, with_suffix
import stackhull.links.verify as cv

ORIGIN = "http://profilarr:6868"
# SvelteKit's CSRF check compares Origin with Host; the transport dials the bridge IP, so Host is set explicitly
FORM = {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN, "Host": "profilarr:6868"}
DB = "data/profilarr.db"
V1_DB = "profilarr.db"  # the v1 line keeps its database at the config root (v1.cutover, MIGRATION section 9.1)
ENTER = "Enter current value"
DBS = "/api/v1/databases"


def _key(ctx):
    """Return the key header for ``/api/v1`` requests only: 2.3 answers 403 to a key on any other path (RISKS R49)."""
    return {"X-Api-Key": ctx.secrets.get("api_key").reveal()}


def harvest(ctx):
    """Preseed ``admin_password`` and ``api_key`` (the app reads the key from the environment)."""
    ensure_secret(ctx, "admin_password", kind="password")
    ensure_secret(ctx, "api_key", kind="api_key")


def post_install(ctx):
    """Claim the first-run setup as ``admin``; an already claimed app is left alone."""
    if 300 <= ctx.http.get("/auth/setup").status < 400:
        return
    pw = ctx.secrets.get("admin_password").reveal()
    body = form_encode({"username": "admin", "password": pw, "confirmPassword": pw})
    r = ctx.http.post("/auth/setup", data=body, headers=FORM)
    if r.status >= 400:
        raise LinkFailed(f"profilarr /auth/setup returned {r.status}", r.status)


def login_check(ctx):
    """``on`` with a local user and the local bypass off, ``off`` otherwise, ``unknown`` if unreadable.

    2.3 dropped ``auth_settings.local_bypass_enabled``; without the column a user row alone means ``on``.
    Without ``data/profilarr.db`` the v1 layout is read instead (WP-300, see ``_v1_login``).
    """
    try:
        cols = {r[0] for r in ctx.files.sqlite_query("config", DB, "SELECT name FROM pragma_table_info('auth_settings')")}
        sql = "SELECT (SELECT COUNT(*) FROM users)"
        if "local_bypass_enabled" in cols:
            sql += ", (SELECT local_bypass_enabled FROM auth_settings LIMIT 1)"
        row = ctx.files.sqlite_query("config", DB, sql)[0]
    except FileNotFoundError:  # no 2.x store: the v1 line image may still be the one running
        return _v1_login(ctx)
    except Exception:  # a missing store or another shape both mean "cannot tell"
        return "unknown"
    return "on" if row[0] and not (row[1] if len(row) > 1 else 0) else "off"


def _v1_login(ctx):
    """Judge the v1 line's own login: ``on`` with an ``auth`` row, ``off`` with none, ``unknown`` if unreadable.

    ``v1.cutover`` keeps the app on ``santiagosayshey/profilarr`` until MIGRATION section 9.1, so the live database is
    ``profilarr.db`` at the config root with ``auth(username, password_hash, api_key, session_id, created_at)``, not
    the 2.x ``data/profilarr.db`` (WP-300). v1 has no local-bypass setting, so a row means the login is required. Only
    the row count is read: the hash, key and session columns are never selected.
    """
    try:
        row = ctx.files.sqlite_query("config", V1_DB, "SELECT COUNT(*) FROM auth")[0]
    except Exception:  # no store, another shape or an unreadable file all mean "cannot tell"
        return "unknown"
    return "on" if row[0] >= 1 else "off"


def _sign_in(ctx):
    pw = ctx.secrets.get("admin_password").reveal()
    body = form_encode({"username": "admin", "password": pw})
    r = ctx.http.post("/auth/login", data=body, headers=FORM, auth=True)
    if r.status >= 400 or not ctx.http.cookies:
        raise LinkFailed(f"profilarr refused the admin sign-in ({r.status})", r.status, ENTER)


def _ours(value, base):
    """Return True when ``value`` is one of our display names for ``base`` (either suffix spelling).

    Profilarr keys an Arr entry by its name, so both spellings are accepted here and an entry is never renamed.
    """
    return is_ours_name(value) and strip_suffix(value) == base


def _link(ctx, provider, kind):
    name, url = with_suffix(kind), f"http://{provider.alias}:{provider.port}"
    listed = ctx.http.get("/api/v1/arr", headers=_key(ctx))
    if listed.status >= 400:
        raise LinkFailed(f"profilarr /api/v1/arr returned {listed.status}", listed.status)
    have = next((e for e in listed.json() if _ours(e.get("name"), kind)), None)
    if have is None:
        key = provider.secret("api_key").reveal()
        ctx.remember(key)
        _sign_in(ctx)
        fields = {"name": name, "type": kind.lower(), "url": url, "external_url": "", "api_key": key, "tags": ""}
        r = ctx.http.post("/arr/new", data=form_encode(fields), headers=FORM)
        if r.status >= 400:
            raise LinkFailed(f"profilarr /arr/new returned {r.status}", r.status)
    elif have.get("url") != url:
        raise LinkFailed(f"profilarr already has {name} at another address")
    ref = str(have["name"]) if have is not None else name
    return [ManagedRef("arr", ref, ref)]


def link_arr_tv(ctx, provider):
    """Ensure the managed ``Sonarr (CS)`` entry."""
    return _link(ctx, provider, "Sonarr")


def link_arr_movies(ctx, provider):
    """Ensure the managed ``Radarr (CS)`` entry."""
    return _link(ctx, provider, "Radarr")


def _unlink(ctx, provider, kind):
    """Delete the managed ``<kind> (CS)`` entry; one that is already gone counts as done.

    The DELETE is the ``/arr`` page's delete form action (``POST /arr?/delete``, the instance id in ``id``), sent on
    the same admin session ``/arr/new`` uses (RISKS R37; the contract test pins it). It needs the same Origin/Host
    headers (SvelteKit's CSRF check) and answers 303 → ``/arr``; a client that follows the redirect may see 200.
    Only an entry at the address ``_link`` writes is removed: an operator's row with the same name is left alone.
    """
    name, url = with_suffix(kind), f"http://{provider.alias}:{provider.port}"

    def listed():
        """Return the current entry with one of the managed names, or ``None``."""
        r = ctx.http.get("/api/v1/arr", headers=_key(ctx))
        if r.status >= 400:
            raise LinkFailed(f"profilarr /api/v1/arr returned {r.status}", r.status)
        return next((e for e in r.json() if _ours(e.get("name"), kind)), None)

    have = listed()
    attempts = deleted = 0
    while True:  # duplicates are deleted one at a time; every pass re-lists, so success is proven, not assumed
        if have is None:
            if deleted:
                ctx.activity.log("link.deleted", {"entry": name})
            return  # idempotent: nothing of Stackhull's is there to delete
        if attempts >= 3:
            raise LinkFailed(f"profilarr {name} is still listed after {attempts} delete attempts")
        if have.get("url") != url:
            raise LinkFailed(f"profilarr has {name} at {have.get('url')!r}, not {url!r}: leaving it alone")
        ident = have.get("id")
        if ident is None:
            raise LinkFailed(f"profilarr /api/v1/arr listed {name} without an id")
        _sign_in(ctx)
        r = ctx.http.post("/arr?/delete", data=form_encode({"id": str(ident)}), headers=FORM)
        attempts += 1
        if r.status == 404:  # not proof it is gone: a moved action path answers 404 too, so look again
            have = listed()
            continue
        if 300 <= r.status < 400:
            if "/arr" not in r.headers.get("location", ""):
                raise LinkFailed(
                    f"profilarr /arr?/delete redirected to {r.headers.get('location', '')!r}, not to /arr", r.status)
        elif not 200 <= r.status < 300:
            raise LinkFailed(f"profilarr /arr?/delete returned {r.status}", r.status)
        deleted += 1
        have = listed()


def unlink_arr_tv(ctx, provider):
    """Delete the managed ``Sonarr (CS)`` entry."""
    _unlink(ctx, provider, "Sonarr")


def unlink_arr_movies(ctx, provider):
    """Delete the managed ``Radarr (CS)`` entry."""
    _unlink(ctx, provider, "Radarr")


def _token(ctx):
    try:
        return ctx.secrets.get("pcd_token").reveal().strip() or None
    except Exception:  # not entered yet
        return None


def _databases(ctx):
    r = ctx.http.get(DBS, headers=_key(ctx))
    if r.status >= 400:
        raise LinkFailed(f"profilarr {DBS} returned {r.status}", r.status)
    return r.json()


def configure(ctx):
    """Link the operator's mirror (ADR-015); skip while ``options.pcd`` or ``pcd_token`` is unset (checklist ``pcd-link``)."""
    try:
        o = pcd.parse(ctx.app.options.get("pcd"))
    except ValueError as exc:
        raise LinkFailed(str(exc)) from None
    token = _token(ctx)
    if o is None or token is None:
        return
    ctx.remember(token)
    action, ident = pcd.plan(_databases(ctx), o)
    if action == "noop":
        return
    body = pcd.link_body(o, token)
    if action == "post":
        r = ctx.http.post(DBS, json=body, headers=_key(ctx))
    else:
        r = ctx.http.request("PATCH", f"{DBS}/{ident}", json=body, headers=_key(ctx))
    if r.status >= 400:
        raise LinkFailed(f"profilarr {DBS} returned {r.status}", r.status)


def health(ctx):
    """Judge the mirror by outcome (ADR-015); passes while nothing is linked yet, except in ``check`` mode."""
    o = pcd.parse(ctx.app.options.get("pcd"))
    if o is None or _token(ctx) is None:
        return None
    row = pcd.find(_databases(ctx), o)
    if row is None and ctx.mode != "check":
        return None  # install and redeploy run this before ``configure`` has linked it
    uuid = pcd.database_uuid(row)
    pcd.tweaks(ctx.files.listdir("config", f"data/databases/{uuid}/tweaks"), o)
    by_arr = {}
    for name, view in ctx.providers.items():
        key = view.secret("api_key").reveal()
        ctx.remember(key)
        view.http.headers["X-Api-Key"] = key
        r = view.http.get("/api/v3/qualityprofile")
        if r.status >= 400:
            raise LinkFailed(f"{name} /api/v3/qualityprofile returned {r.status}", r.status)
        by_arr[name] = r.json()
    if not by_arr and ctx.mode == "check":
        raise LinkFailed("point 3: no linked Arr app to check the profiles on")
    state = ctx.app.options.get("pcd_state") or {}
    value = {"profiles": pcd.profiles(by_arr, o, state.get("profiles") or {})}
    seen = pcd.scores(by_arr, o)  # R39: the sync is Profilarr's own full-replace PUT, so Stackhull only snapshots and reports
    if seen:
        value["scores"] = seen
        if dropped := pcd.lost(state.get("scores") or {}, seen):
            value["lost"] = dropped
    return value


def verify_credentials(ctx):
    """Check the key on ``/api/v1``, then sign in once as ``admin`` (WP-192); an unclaimed first-run setup checks nothing.

    The sign-in needs an ``admin`` row in ``users`` (the user Stackhull's setup claim creates); another name is not
    checked (no request). Only a 401 is a refusal: 400 and 403 also answer a CSRF or form error.
    """

    def run():
        out = {}
        key, pw = cv.stored(ctx, "api_key"), cv.stored(ctx, "admin_password")
        if key is not None:
            # only a 401 refuses the key: a 403 may be a proxy or a path rule, not the key
            out["api_key"] = cv.by_status(ctx.http.get(DBS, headers={"X-Api-Key": key}).status, refused=(401,))
        if pw is None:
            return out
        try:
            users = {r[0] for r in ctx.files.sqlite_query("config", DB, "SELECT username FROM users")}
        except (ScopeError, HookRevoked):  # cv.guard decides these: a scope violation, or the deadline
            raise
        except Exception:  # a missing store or another shape both mean "cannot tell"
            return {**out, "admin_password": cv.unknown("users unreadable")}
        if "admin" not in users:
            return {**out, "admin_password": cv.unknown("admin user differs" if users else "setup not claimed")}
        if not 300 <= ctx.http.get("/auth/setup").status < 400:
            return {**out, "admin_password": cv.unknown("setup not claimed")}
        before = set(ctx.http.cookies)
        r = ctx.http.post("/auth/login", data=form_encode({"username": "admin", "password": pw}), headers=FORM,
                          auth=True)  # fmt: skip
        new = set(ctx.http.cookies) - before
        if 300 <= r.status < 400 and new:
            out["admin_password"] = cv.accepted(r.status)
        elif r.status == 401 and not new:
            out["admin_password"] = cv.rejected(r.status)
        else:
            out["admin_password"] = cv.other(r.status) if r.status >= 400 else cv.unknown("unexpected reply", r.status)
        return out

    return cv.guard(("api_key", "admin_password"), run)
