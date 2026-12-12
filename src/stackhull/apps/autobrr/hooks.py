"""autobrr hooks: claim onboarding, make the API key, and manage the download clients (LINKS sections 3 and 5, ADR-048).

Notes
-----
Verified on the pinned image (M4 gate, WP-38; re-read at v1.91.0): onboarding and login are unchanged, and
``POST /api/keys`` takes ``{"name", "scopes"}`` and answers 201 with the stored object. Since migration 101
(``domain.APIKey``, ``internal/http/apikey.go``) autobrr keeps only the SHA-256 of a key: the clear value is in that
201 and nowhere else, a key needs at least one ``resource:access`` scope (``downloaders:write`` implies read and is
all these hooks need), and a clear key can no longer be read back from ``autobrr.db`` — which is why the install
harvest captures it from the response and the checklist item the operator completes stores it here instead. The
download-client API is ``/api/downloaders`` since v1.86.0 (autobrr #2650; ``internal/http/downloader.go``): ``GET``
lists, ``POST`` stores (201 with the object and its ``id``), ``PUT`` updates (the id is in the body), ``DELETE /{id}``
removes. A ``GET`` redacts the password and ``settings.apikey`` to ``<redacted>``; a ``PUT`` that echoes the redacted
value keeps the stored secret (``internal/downloader/service.go``). So a redacted value is never a difference. The
header is ``X-API-Token``.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import (
    AdoptResult, ChecklistPending, ExistsUnmanaged, LinkFailed, ManagedRef, SqliteQueryError,
)
from stackhull.links.markers import CURRENT, NAMES, is_ours_name, strip_suffix, with_suffix
from stackhull.links.servarr import _check, delete_refs

DB = "autobrr.db"
KEY_NAME = CURRENT  # the API key's name, written under the current spelling
ITEM = "api-key"  # declared in app.yml's checklist
API = "/api"
RES = "downloaders"  # the pre-v1.86.0 name of this route is gone
REDACTED = "<redacted>"  # what a GET shows for a stored secret
SCOPES = ["downloaders:write"]  # the only resource these hooks touch; write implies read (domain.APIKey.HasAccess)


def _db_key(ctx):
    """Return the clear key a pre-hashing autobrr stored in ``api_key.key``; None since keys are kept as ``key_hash``."""
    marks = ",".join("?" * len(NAMES))
    try:
        sql = f"SELECT name, key FROM api_key WHERE name IN ({marks})"  # nosec B608 - only ? placeholders
        rows = ctx.files.sqlite_query("config", DB, sql, NAMES)
    except FileNotFoundError:
        return None
    except SqliteQueryError:  # migration 101 renamed the column: the clear value is not in the file any more
        return None
    found = {str(name): key for name, key in rows}
    return next((found[name] for name in NAMES if found.get(name)), None)


def _known(ctx):
    """Return the key Stackhull already holds, or the clear one a pre-hashing DB has; None when there is neither."""
    try:
        key = ctx.secrets.get("api_key").reveal()
    except KeyError:  # SecretNotFound: nothing harvested or saved yet
        return _db_key(ctx)
    return key or _db_key(ctx)


def setup_check(ctx):
    """Return "on" once the first account exists, "off" while onboarding is open, else "unknown".

    ``GET /api/auth/onboard`` answers 204 while onboarding is open. Once an account exists the pinned image
    answers 503 with ``{"error": "onboarding unavailable: user already registered"}`` (confirmed live); a bare
    401/403 authentication refusal is also proof. Every other answer (a 3xx, 404, 429, a 503 without that marker)
    proves nothing, so it stays "unknown" and the policy leaves the app behind Stackhull's sign-in (fail closed).
    """
    r = ctx.http.get(f"{API}/auth/onboard")
    if r.status == 204:
        return "off"
    if r.status in (401, 403):
        return "on"
    if r.status == 503 and "user already registered" in r.text:
        return "on"
    return "unknown"


def harvest(ctx):
    """Take the key Stackhull holds; on a fresh install claim onboarding and create one. Never on an adopted host."""
    if ctx.stage != "readback":
        return
    key = _db_key(ctx)  # a v1 host whose DB still carries the clear key
    if key:
        ctx.secrets.put("api_key", str(key))
        return
    if ctx.http.get(f"{API}/auth/onboard").status != 204:  # onboarding is closed: the login is not Stackhull's to make
        return
    pw = ctx.secrets.get("admin_password").reveal()
    ctx.remember(pw)
    _check(ctx, ctx.http.post(f"{API}/auth/onboard", json={"username": "admin", "password": pw}), "onboarding")
    _check(ctx, ctx.http.post(f"{API}/auth/login", json={"username": "admin", "password": pw}, auth=True), "login")
    made = _check(ctx, ctx.http.post(f"{API}/keys", json={"name": KEY_NAME, "scopes": SCOPES}), "POST /api/keys").json()
    key = (made.get("key") if isinstance(made, dict) else None) or _db_key(ctx)
    if not key:
        raise LinkFailed("autobrr did not return the API key it created")
    ctx.secrets.put("api_key", str(key))


def adopt(ctx, v1):
    """Take a clear key a pre-hashing v1 DB holds; otherwise ask for one (the v1 login stays as it is)."""
    key = _db_key(ctx)
    if key:
        ctx.secrets.adopt("api_key", str(key))
        return AdoptResult(secrets_adopted=["api_key"])
    return AdoptResult(checklist=["autobrr: create an API key (Settings, API), then save it as this app's API key"])


def _token(ctx):
    key = _known(ctx)  # the harvested key, or a clear key in a pre-hashing DB
    if not key:
        raise ChecklistPending(ITEM)
    ctx.secrets.put("api_key", str(key))
    ctx.remember(str(key))
    ctx.http.headers["X-API-Token"] = str(key)


def _want(provider, kind, user=None, password=None, key=None):
    want = {"name": with_suffix(provider.name), "enabled": True, "type": kind, "host": provider.url}
    if kind == "QBITTORRENT":
        want |= {"username": user, "password": password}
    return want, ({"apikey": key} if key else {})


def _differs(cur, want, settings):
    """Report whether a field differs; a redacted secret in ``cur`` is not a difference (the server keeps it)."""
    seen = lambda have, v: have == v or have == REDACTED  # noqa: E731
    return any(not seen(cur.get(k), v) for k, v in want.items()) or any(
        not seen((cur.get("settings") or {}).get(k), v) for k, v in settings.items())


def _link(ctx, provider, kind, **creds):
    _token(ctx)
    want, settings = _want(provider, kind, **creds)
    items = _check(ctx, ctx.http.get(f"{API}/{RES}"), f"GET {API}/{RES}").json() or []
    by_id = {str(i["id"]): i for i in items}
    cur = next((by_id[r.id] for r in ctx.link.managed_refs if r.id in by_id), None)
    base = strip_suffix(want["name"])  # an orphan of ours may carry either spelling; the lowest id wins
    cur = cur or next((i for i in sorted(items, key=lambda i: i["id"])
                       if is_ours_name(i.get("name")) and strip_suffix(i["name"]) == base), None)  # fmt: skip
    if cur is None:
        foreign = [i for i in items if i.get("type") == kind and str(i.get("host", "")).lower() == provider.url.lower()
                   and not is_ours_name(i.get("name"))]  # fmt: skip
        if foreign and not ctx.link.takeover:
            raise ExistsUnmanaged(f"autobrr already has a {kind} client {foreign[0]['name']!r} for {provider.url}")
        cur = foreign[0] if foreign else None
    body = {**(cur or {}), **want, "settings": {**((cur or {}).get("settings") or {}), **settings}}
    if cur is None:
        made = _check(ctx, ctx.http.post(f"{API}/{RES}", json=body), f"POST {API}/{RES}").json()  # 201 + the object
        if not isinstance(made, dict) or made.get("id") is None:
            raise LinkFailed("autobrr did not return the id of the client it was asked to create")
        cur = made
    elif _differs(cur, want, settings):
        _check(ctx, ctx.http.request("PUT", f"{API}/{RES}", json=body), f"PUT {API}/{RES}")
    return [ManagedRef("download_client", str(cur["id"]), want["name"])]


def _unlink(ctx):
    if _known(ctx):
        _token(ctx)
        delete_refs(ctx, API, RES, "download_client", ctx.link.managed_refs)


def _arr(ctx, provider, kind):
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    return _link(ctx, provider, kind, key=key)


def link_torrent_client(ctx, provider):
    """Ensure ``Qbittorrent (CS)`` with the WebUI login."""
    password = provider.secret("webui_password").reveal()
    ctx.remember(password)
    return _link(ctx, provider, "QBITTORRENT", user=provider.secret("webui_username").reveal(), password=password)


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent client."""
    _unlink(ctx)


def link_arr_tv(ctx, provider):
    """Ensure ``Sonarr (CS)``."""
    return _arr(ctx, provider, "SONARR")


def unlink_arr_tv(ctx, provider):
    """Delete the managed Sonarr client."""
    _unlink(ctx)


def link_arr_movies(ctx, provider):
    """Ensure ``Radarr (CS)``."""
    return _arr(ctx, provider, "RADARR")


def unlink_arr_movies(ctx, provider):
    """Delete the managed Radarr client."""
    _unlink(ctx)


def link_arr_adult(ctx, provider):
    """Ensure ``Whisparr (CS)``."""
    return _arr(ctx, provider, "WHISPARR")


def unlink_arr_adult(ctx, provider):
    """Delete the managed Whisparr client."""
    _unlink(ctx)
