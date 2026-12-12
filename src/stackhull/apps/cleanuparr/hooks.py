"""Cleanuparr hooks: claim the first-run setup, read the API key, and manage the download client and the Arr instances.

Notes
-----
Verified on the pinned image (WP-266 spike, 2.11.2):

* A fresh Cleanuparr has no account. ``POST /api/auth/setup/account`` makes it (201; 409 when the account exists but the
  setup is not closed yet), ``POST /api/auth/setup/complete`` closes it (403 on both once it is closed). Nothing here ever
  logs in: a failed login counts toward Cleanuparr's lockout, and the setup needs none.
* The API key is made with the account and stored in clear in ``users.db`` (``users.api_key``); every ``/api`` call takes
  it as ``X-Api-Key``. So it is read from the file, never from an endpoint.
* ``/api/configuration/download_client`` lists as ``{"clients": [...]}``; a client is created by ``POST`` (201 and the
  object) and changed by ``PUT /{id}``. A ``GET`` shows a stored password as bullets, so a secret can never be compared:
  the hook sends the real one on every run.
* ``/api/configuration/<sonarr|radarr|lidarr|whisparr>`` lists as ``{"instances": [...]}``; an instance is created by
  ``POST .../instances`` (201 and the object, the url gets a trailing slash), changed by ``PUT .../instances/{id}`` and
  removed by ``DELETE .../instances/{id}`` (204; 404 when it is gone). ``version`` is the API generation Cleanuparr offers:
  Sonarr 4, Radarr 6, Lidarr 3, Whisparr 2.
* WP-265, read from the 2.11.2 source (``ArrConfigController``, ``arr-app-meta.ts``, ``DownloadClientTypeName``): Lidarr
  has its own ``configuration/lidarr`` route with the one version ``3``; a ``Sabnzbd`` client (a Usenet one) takes
  ``host`` and ``apiKey``, its only credential (a username and password do not apply to it).
* Every cleaning rule ships off. The one setting this hook writes beyond the connections is ``general.dryRun = true``,
  once, at the claim; it never turns a rule on, never touches ``general.auth`` (the local-address bypass stays off) and
  never turns dry run off again.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import ChecklistPending, ExistsUnmanaged, LinkFailed, ManagedRef
from stackhull.links.markers import is_ours_name, strip_suffix, with_suffix
from stackhull.links.servarr import _check, delete_refs

DB = "users.db"
ITEM = "api-key"  # declared in app.yml's checklist
USER = "admin"
API = "/api"
CLIENTS = "configuration/download_client"
GENERAL = f"{API}/configuration/general"
HEADER = "X-Api-Key"
MASK = "•"  # what a GET shows for a stored secret: a run of bullets
CLIENT_KIND = "download_client"
INSTANCE_KIND = "arr_instance"
# the API generation Cleanuparr offers for each Arr, not the Arr's own major (Cleanuparr has one choice for Sonarr and
# Radarr and two for Whisparr; Stackhull's Whisparr is the v2 line)
ARRS = {"SONARR": ("sonarr", 4), "RADARR": ("radarr", 6), "LIDARR": ("lidarr", 3), "WHISPARR": ("whisparr", 2)}


def _stored(ctx):
    """Return ``(api_key, setup_closed)`` from users.db, or ``(None, False)`` while there is no account."""
    try:
        rows = ctx.files.sqlite_query("config", DB, "SELECT api_key, setup_completed FROM users LIMIT 1")
    except FileNotFoundError:
        return None, False
    if not rows or not rows[0][0]:
        return None, False
    return str(rows[0][0]), bool(rows[0][1])


def _claim(ctx):
    """Make the account and close the setup. Safe to repeat: a crash between the two calls resumes on the 409."""
    pw = ctx.secrets.get("admin_password").reveal()
    ctx.remember(pw)
    made = ctx.http.post(f"{API}/auth/setup/account", json={"username": USER, "password": pw})
    if made.status != 409:  # 409: the account is there, the setup is not closed yet
        _check(ctx, made, "setup account")
    _check(ctx, ctx.http.post(f"{API}/auth/setup/complete", json={}), "setup complete")


def _dry_run(ctx, key):
    """Put Cleanuparr in dry run once, at the claim, so a rule the operator turns on later only logs until they say so."""
    ctx.http.headers[HEADER] = key
    cur = _check(ctx, ctx.http.get(GENERAL), f"GET {GENERAL}").json()
    if isinstance(cur, dict) and not cur.get("dryRun"):
        _check(ctx, ctx.http.request("PUT", GENERAL, json={**cur, "dryRun": True}), f"PUT {GENERAL}")


def harvest(ctx):
    """Read the API key; on a fresh install close the first-run setup with the Stackhull password first. Never on an adopted host."""
    if ctx.stage != "readback":
        return
    key, closed = _stored(ctx)
    if not closed:
        status = _check(ctx, ctx.http.get(f"{API}/auth/status"), "auth status").json()
        if isinstance(status, dict) and not status.get("setupCompleted"):  # nobody has an account yet
            _claim(ctx)
            key, closed = _stored(ctx)
            if not key:
                raise LinkFailed("users.db has no API key after the setup")
            _dry_run(ctx, key)
    if key and closed:
        ctx.secrets.put("api_key", key)


def _token(ctx):
    key, closed = _stored(ctx)  # from the file: the account may have been made since the install
    if not key or not closed:
        raise ChecklistPending(ITEM)
    ctx.secrets.put("api_key", key)
    ctx.remember(key)
    ctx.http.headers[HEADER] = key


def _norm(url):
    return str(url or "").rstrip("/").lower()  # Cleanuparr stores a url with a trailing slash


def _pick(ctx, items, name, same, what, where):
    """Return the entry this link manages: the one a managed ref names, else the one with Stackhull's name, else a foreign twin."""
    by_id = {str(i["id"]): i for i in items}
    cur = next((by_id[r.id] for r in ctx.link.managed_refs if r.id in by_id), None)
    base = strip_suffix(name)  # an orphan of ours may carry either spelling
    cur = cur or next((i for i in items if is_ours_name(i.get("name")) and strip_suffix(i["name"]) == base), None)
    if cur is None:
        foreign = [i for i in items if same(i) and not is_ours_name(i.get("name"))]
        if foreign and not ctx.link.takeover:
            raise ExistsUnmanaged(f"Cleanuparr already has {what} {foreign[0].get('name')!r} for {where}")
        cur = foreign[0] if foreign else None
    return cur


def _masked(value):
    return bool(value) and set(str(value)) <= {MASK}


def _differs(ctx, cur, want, secrets):
    """Return True when the entry needs a PUT; a masked secret counts only under ``force_secrets``."""
    if any(_norm(cur.get(k)) != _norm(v) if k in ("host", "url") else cur.get(k) != v for k, v in want.items()):
        return True
    for k, v in secrets.items():
        have = cur.get(k)
        if _masked(have):
            if ctx.link.force_secrets:
                return True
        elif have != v:
            return True
    return False


def _save(ctx, path, cur, want, secrets, what):
    """Create, or PUT the drift; a second run writes nothing. The body keeps what Stackhull does not manage. Return the id."""
    body = {**{k: v for k, v in (cur or {}).items() if k != "id"}, **want, **secrets}
    if cur is None:
        made = _check(ctx, ctx.http.post(path, json=body), f"POST {path}").json()
        if not isinstance(made, dict) or made.get("id") is None:
            raise LinkFailed(f"Cleanuparr did not return the id of the {what} it was asked to create")
        return str(made["id"])
    if _differs(ctx, cur, want, secrets):
        _check(ctx, ctx.http.request("PUT", f"{path}/{cur['id']}", json=body), f"PUT {path}/{cur['id']}")
    return str(cur["id"])


def _link_client(ctx, provider, type_name, fields, secrets):
    """Ensure the one managed client of ``type_name``; ``fields`` are compared, ``secrets`` are sent on every run."""
    _token(ctx)
    path = f"{API}/{CLIENTS}"
    name = with_suffix(provider.name)
    listed = _check(ctx, ctx.http.get(path), f"GET {path}").json() or {}
    items = listed.get("clients", []) if isinstance(listed, dict) else listed
    cur = _pick(ctx, items, name, lambda i: i.get("typeName") == type_name and _norm(i.get("host")) == _norm(provider.url),
                f"a {type_name} client", provider.url)  # fmt: skip
    want = {"enabled": True, "name": name, "typeName": type_name, "host": provider.url, **fields(cur or {})}
    return [ManagedRef(CLIENT_KIND, _save(ctx, path, cur, want, secrets, "client"), name)]


def _link_arr(ctx, provider, kind):
    _token(ctx)
    app, version = ARRS[kind]
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    name = with_suffix(provider.name)
    path = f"{API}/configuration/{app}/instances"
    config = _check(ctx, ctx.http.get(f"{API}/configuration/{app}"), f"GET {API}/configuration/{app}").json() or {}
    items = config.get("instances", []) if isinstance(config, dict) else []
    cur = _pick(ctx, items, name, lambda i: _norm(i.get("url")) == _norm(provider.url), f"a {kind.title()} instance", provider.url)
    want = {"enabled": True, "name": name, "url": provider.url, "version": version}
    return [ManagedRef(INSTANCE_KIND, _save(ctx, path, cur, want, {"apiKey": key}, "instance"), name)]


def _unlink(ctx, resource, kind):
    key, closed = _stored(ctx)
    if key and closed:  # no account, nothing was linked
        _token(ctx)
        delete_refs(ctx, API, resource, kind, ctx.link.managed_refs)


def link_torrent_client(ctx, provider):
    """Ensure ``Qbittorrent (CS)`` with the WebUI login."""
    password = provider.secret("webui_password").reveal()
    ctx.remember(password)
    user = provider.secret("webui_username").reveal()
    return _link_client(ctx, provider, "qBittorrent",
                        lambda cur: {"username": user, "httpAuthType": cur.get("httpAuthType") or "Basic"},
                        {"password": password})  # fmt: skip


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent client."""
    _unlink(ctx, CLIENTS, CLIENT_KIND)


def link_usenet_client(ctx, provider):
    """Ensure ``SABnzbd (CS)`` with SABnzbd's API key (its only credential here)."""
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    return _link_client(ctx, provider, "Sabnzbd", lambda cur: {}, {"apiKey": key})


def unlink_usenet_client(ctx, provider):
    """Delete the managed SABnzbd client."""
    _unlink(ctx, CLIENTS, CLIENT_KIND)


def link_arr_tv(ctx, provider):
    """Ensure ``Sonarr (CS)``."""
    return _link_arr(ctx, provider, "SONARR")


def unlink_arr_tv(ctx, provider):
    """Delete the managed Sonarr instance."""
    _unlink(ctx, "configuration/sonarr/instances", INSTANCE_KIND)


def link_arr_movies(ctx, provider):
    """Ensure ``Radarr (CS)``."""
    return _link_arr(ctx, provider, "RADARR")


def unlink_arr_movies(ctx, provider):
    """Delete the managed Radarr instance."""
    _unlink(ctx, "configuration/radarr/instances", INSTANCE_KIND)


def link_arr_music(ctx, provider):
    """Ensure ``Lidarr (CS)``."""
    return _link_arr(ctx, provider, "LIDARR")


def unlink_arr_music(ctx, provider):
    """Delete the managed Lidarr instance."""
    _unlink(ctx, "configuration/lidarr/instances", INSTANCE_KIND)


def link_arr_adult(ctx, provider):
    """Ensure ``Whisparr (CS)``."""
    return _link_arr(ctx, provider, "WHISPARR")


def unlink_arr_adult(ctx, provider):
    """Delete the managed Whisparr instance."""
    _unlink(ctx, "configuration/whisparr/instances", INSTANCE_KIND)


def login_check(ctx):
    """``on`` only once the first-run setup is CLOSED; ``off`` while a first visitor could still claim it.

    Every ``/api`` route answers 401 without the key even while the setup is open (or after a restore without
    ``users.db``), so a probe of ``/api/account`` cannot tell the two apart (WP-273a, audit M1). The
    unauthenticated ``GET /api/auth/status`` answers ``setupCompleted``: false on a fresh install, true once the
    hook's ``_claim`` closed the setup (verified on 2.11.2 in the WSL smoke). No login is ever attempted: a wrong
    one counts toward Cleanuparr's lockout.
    """
    try:
        status = _check(ctx, ctx.http.get(f"{API}/auth/status"), "auth status").json()
        return "on" if isinstance(status, dict) and status.get("setupCompleted") is True else "off"
    except Exception:  # no answer is "unknown", never a claim that the login is on
        return "unknown"
