"""Maintainerr 3.x hooks: the media-server, media-stats, Sonarr and Radarr slots in its settings API.

Notes
-----
Maintainerr has no API key and no login (SSO fronts it), so ``ctx.http`` needs no header. Each slot is
single: it is ours when empty or when it names the provider alias; anything else is the operator's
(``SlotConflict``). Shapes (sources: Maintainerr ``apps/server/src/modules/settings/*``; a real host proved
the create envelope against the pinned 3.x image):

- media server: ``GET /api/settings`` -> ``plex_hostname`` / ``plex_port`` / ``plex_ssl`` / ``plex_auth_token``;
  the token goes in with ``POST /api/settings/plex/token``, then ``PATCH /api/settings`` carries only
  ``media_server_type``, ``plex_hostname``, ``plex_port`` and ``plex_ssl`` (an int 0/1; zod refuses ``null``, and the
  server refuses Plex server settings until a token is stored); ``DELETE /api/settings/plex/auth`` clears it;
  the ``GET`` masks a stored token as its first and last 3 characters around ``...``, so the
  masked form of ours counts as stored;
- media stats (Tautulli): ``GET /api/settings/tautulli`` -> ``{url, api_key}`` (the raw key: that controller returns
  ``settings.tautulli_api_key`` unmasked, unlike the ``GET /api/settings`` row, which masks it); ``POST
  /api/settings/tautulli`` takes both (``tautulliSettingSchema`` at the pinned v3.32.0: an http(s) ``url``, its
  trailing slashes stripped, and a non-empty ``api_key``; sources ``apps/server/src/modules/settings/
  settings.controller.ts`` and ``packages/contracts/src/settings/tautulli/tautulliSetting.ts``) and ``DELETE
  /api/settings/tautulli`` clears both columns;
- arrs: ``GET /api/settings/{sonarr,radarr}`` -> ``[{id, serverName, url, apiKey}]``; ``POST`` creates,
  ``PUT /{id}`` updates, ``DELETE /{id}`` removes; a write answers ``{status: "OK"|"NOK", code, message, data}``
  (a failure can be HTTP 2xx with ``status: "NOK"``) and the created entity, id included, is under ``data``;
- the database is ``/opt/data/maintainerr.sqlite``.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import ChecklistPending, LinkFailed, ManagedRef, SlotConflict
from stackhull.links.markers import is_ours_name, strip_suffix, with_suffix

FREE = ("", "localhost", "127.0.0.1")


def _host(url):
    rest = str(url or "").split("://", 1)[-1]
    return rest.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0].lower()


def _ok(r, what):
    if r.status >= 400:
        raise LinkFailed(f"maintainerr {what} returned {r.status}", r.status)
    return r


def _written(r, what):
    """Check a write's envelope: ``status`` must be ``OK`` even on a 2xx; return the ``data`` entity."""
    _ok(r, what)
    try:
        body = r.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and "status" in body and body["status"] != "OK":
        raise LinkFailed(f"maintainerr {what} failed: {body.get('message') or body['status']}", r.status)
    return body.get("data") if isinstance(body, dict) else None


def _masked(token):
    """Return what ``GET /api/settings`` shows for a stored Plex token."""
    return f"{token[:3]}...{token[-3:]}"


def _same(a, b):
    return str(a or "").strip().rstrip("/").lower() == str(b or "").strip().rstrip("/").lower()


def _ours(value, base):
    """Return True when ``value`` is one of our display names for ``base`` (either suffix spelling)."""
    return is_ours_name(value) and strip_suffix(value) == base


PLEX_ONLY = "media-server-plex-only"


def link_media_server(ctx, provider):
    """Fill the Plex slot with the provider; a slot that names another host is the operator's."""
    if provider.id != "plex":
        # ``plex_*`` settings and the token StackHull posts are Plex's (Jellyfin has no ``token`` secret here); the
        # operator wires another server in Maintainerr's own settings, and this note says so instead of crashing
        raise ChecklistPending(PLEX_ONLY, f"Maintainerr works with Plex only: connect {provider.name} in its own "
                                          "settings by hand")  # fmt: skip
    token = provider.secret("token").reveal()
    ctx.remember(token)
    cur = _ok(ctx.http.get("/api/settings"), "GET /api/settings").json()
    host = str(cur.get("plex_hostname") or "").lower()
    if host not in FREE + (provider.alias.lower(),):
        raise SlotConflict(f"maintainerr's Plex slot points at {host}")
    if cur.get("plex_auth_token") not in (token, _masked(token)):  # Plex settings are refused until a token is stored
        _written(ctx.http.post("/api/settings/plex/token", json={"plex_auth_token": token}), "POST /api/settings/plex/token")
    want = {"media_server_type": "plex", "plex_hostname": provider.alias, "plex_port": provider.port, "plex_ssl": 0}
    if any(cur.get(k) != v for k, v in want.items()):  # only these keys: the body merges over the row, null is refused
        _written(ctx.http.request("PATCH", "/api/settings", json=want), "PATCH /api/settings")
    return [ManagedRef("config", "plex", "plex")]


def unlink_media_server(ctx, provider):
    """Clear the slot if it still names the provider: the host first (needs the token), then the token."""
    cur = _ok(ctx.http.get("/api/settings"), "GET /api/settings").json()
    if str(cur.get("plex_hostname") or "").lower() == provider.alias.lower():
        _written(ctx.http.request("PATCH", "/api/settings", json={"plex_hostname": ""}), "PATCH /api/settings")
        _written(ctx.http.request("DELETE", "/api/settings/plex/auth"), "DELETE /api/settings/plex/auth")


TAUTULLI = "/api/settings/tautulli"


def link_media_stats(ctx, provider):
    """Fill the Tautulli slot: a URL that names another host is the operator's."""
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    cur = _ok(ctx.http.get(TAUTULLI), f"GET {TAUTULLI}").json()
    if not isinstance(cur, dict):
        raise LinkFailed(f"maintainerr GET {TAUTULLI} returned no settings", 200)
    url = str(cur.get("url") or "").strip()
    if url and not _same(url, provider.url):
        raise SlotConflict(f"maintainerr's Tautulli settings point at {url}")
    if not (_same(url, provider.url) and cur.get("api_key") == key):
        # one POST carries both: the schema requires url and api_key together, so "only what differs" is not an option
        _written(ctx.http.post(TAUTULLI, json={"url": provider.url, "api_key": key}), f"POST {TAUTULLI}")
    return [ManagedRef("config", "tautulli", "Tautulli")]


def unlink_media_stats(ctx, provider):
    """Clear the Tautulli slot only while it still names the provider (never an operator's other Tautulli)."""
    cur = _ok(ctx.http.get(TAUTULLI), f"GET {TAUTULLI}").json()
    if isinstance(cur, dict) and _same(cur.get("url"), provider.url):
        _written(ctx.http.request("DELETE", TAUTULLI), f"DELETE {TAUTULLI}")


def _link(ctx, provider, kind, label):
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    path, name = f"/api/settings/{kind}", with_suffix(label)
    items = _ok(ctx.http.get(path), f"GET {path}").json()
    cur = next((i for i in items if _host(i.get("url")) == provider.alias.lower() or _same(i.get("url"), provider.url)
                or _same(i.get("serverName"), name) or _ours(i.get("serverName"), label)), None)  # fmt: skip
    if cur is None and items:
        raise SlotConflict(f"maintainerr already has a {label} server ({items[0].get('serverName') or items[0].get('url')})")
    want = {"serverName": name, "url": provider.url, "apiKey": key}
    if cur is None:
        made = _written(ctx.http.post(path, json=want), f"POST {path}")
        if not isinstance(made, dict) or made.get("id") is None:
            raise LinkFailed(f"maintainerr POST {path} returned no data.id", 200)
        return [ManagedRef(kind, str(made["id"]), name)]
    if any(cur.get(k) != v for k, v in want.items()):
        _written(ctx.http.request("PUT", f"{path}/{cur['id']}", json={**cur, **want}), f"PUT {path}/{cur['id']}")
    return [ManagedRef(kind, str(cur["id"]), name)]


def _unlink(ctx, provider, kind):
    path = f"/api/settings/{kind}"
    for i in _ok(ctx.http.get(path), f"GET {path}").json():
        if _host(i.get("url")) == provider.alias.lower():
            r = ctx.http.request("DELETE", f"{path}/{i['id']}")
            if r.status != 404:
                _ok(r, f"DELETE {path}/{i['id']}")


def link_arr_tv(ctx, provider):
    """Ensure the single Sonarr slot names the provider."""
    return _link(ctx, provider, "sonarr", "Sonarr")


def unlink_arr_tv(ctx, provider):
    """Remove the Sonarr entry if it names the provider."""
    _unlink(ctx, provider, "sonarr")


def link_arr_movies(ctx, provider):
    """Ensure the single Radarr slot names the provider."""
    return _link(ctx, provider, "radarr", "Radarr")


def unlink_arr_movies(ctx, provider):
    """Remove the Radarr entry if it names the provider."""
    _unlink(ctx, provider, "radarr")
