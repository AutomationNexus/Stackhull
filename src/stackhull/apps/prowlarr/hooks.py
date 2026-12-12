"""Prowlarr hooks: key harvest, Forms login and the Sonarr application (LINKS section 5)."""

from __future__ import annotations

from stackhull.lifecycle.hooks import ManagedRef
from stackhull.links.markers import CURRENT_PROXY_TAG, is_ours_name, is_ours_tag, with_suffix
from stackhull.links.servarr import _check, ensure_entry
from stackhull.links.servarr import adopt as _adopt
from stackhull.links.servarr import configure as _configure
from stackhull.links.servarr import delete_refs, ensure_application, tested_save
from stackhull.links.servarr import harvest as _harvest
from stackhull.links.servarr import verify as _verify

API = "/api/v1"
PROXY_TAG = CURRENT_PROXY_TAG
PROXY_NAME = with_suffix("FlareSolverr")
SOLVER_HOSTS = ("flaresolverr", "byparr", "trawl")
# a proxy write first waits for Prowlarr's own proxy test (up to 60 s), and a refused save waits and retries once
TIMEOUTS = {"link_cf_solver": 300}


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    _harvest(ctx, API)


def adopt(ctx, v1):
    """Take over the v1 app's API key (read-only)."""
    return _adopt(ctx, v1)


def configure(ctx):
    """Apply the app's own settings (idempotent)."""
    _configure(ctx, API)


def _link(ctx, provider, implementation):
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    own = f"http://{ctx.app.id}:{ctx.app.http_port}"  # Prowlarr's own alias and port (a shared VPN moves the port)
    values = {"prowlarrUrl": own,
              "baseUrl": f"http://{provider.alias}:{provider.port}", "apiKey": key}  # fmt: skip
    return ensure_application(ctx, API, name=with_suffix(implementation), implementation=implementation, values=values)


def _unlink(ctx):
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "applications", "application", ctx.link.managed_refs)


def link_arr_tv(ctx, provider):
    """Ensure the managed Sonarr application in Prowlarr."""
    return _link(ctx, provider, "Sonarr")


def unlink_arr_tv(ctx, provider):
    """Delete the managed Sonarr application from Prowlarr."""
    _unlink(ctx)


def link_arr_movies(ctx, provider):
    """Ensure the managed Radarr application in Prowlarr."""
    return _link(ctx, provider, "Radarr")


def unlink_arr_movies(ctx, provider):
    """Delete the managed Radarr application from Prowlarr."""
    _unlink(ctx)


def link_arr_adult(ctx, provider):
    """Ensure the managed Whisparr application in Prowlarr."""
    return _link(ctx, provider, "Whisparr")


def unlink_arr_adult(ctx, provider):
    """Delete the managed Whisparr application from Prowlarr."""
    _unlink(ctx)


def link_arr_music(ctx, provider):
    """Ensure the managed Lidarr application in Prowlarr."""
    return _link(ctx, provider, "Lidarr")


def unlink_arr_music(ctx, provider):
    """Delete the managed Lidarr application from Prowlarr."""
    _unlink(ctx)


def _tag(ctx):
    """Return the id of the ``cs-cf`` tag, creating it when missing; it is a managed ref too."""
    tags = _check(ctx, ctx.http.get(f"{API}/tag"), f"GET {API}/tag").json()
    by_id = {str(t["id"]): t for t in tags}
    mine = [r for r in ctx.link.managed_refs if r.kind == "tag"]
    cur = next((by_id[r.id] for r in mine if r.id in by_id), None)
    if cur is None:
        cur = next(iter(sorted((t for t in tags if is_ours_tag(t.get("label"))), key=lambda t: t["id"])), None)
    if cur is None:
        cur = _check(ctx, ctx.http.post(f"{API}/tag", json={"label": PROXY_TAG}), f"POST {API}/tag").json()
    return cur["id"], ManagedRef("tag", str(cur["id"]), PROXY_TAG)


def _solver_alias(host):
    """Return the solver alias a proxy ``host`` value names, else ``None`` (the migration's dry-run uses it too).

    Private on purpose: the hook loader refuses a public function that is not a known hook.
    """
    name = str(host or "").split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    return name if name in SOLVER_HOSTS else None


def _names_solver(item):
    """Return True when the proxy's ``host`` field names a solver alias (the v1 ``FlareSolverr`` included)."""
    return _solver_alias(next((f.get("value") for f in item.get("fields", []) if f.get("name") == "host"), None)) is not None


def _solver_proxy(item):
    """Return True for a proxy the migration's takeover changes: a FlareSolverr one, not ``(CS)``-named, on a solver alias.

    Step 8's snapshot saves every such proxy.
    """
    return item.get("implementation") == "FlareSolverr" and not is_ours_name(item.get("name")) and _names_solver(item)


def _retarget_others(ctx, managed_id, host, save):
    """Point every other v1 solver proxy at the new solver; its name, tags and other fields stay as v1 had them.

    Migration takeover only: the indexers tagged to such a proxy keep working. It stays an operator entry (no
    ref, no rename), so StackHull never touches it again; step 8's snapshot and undo put it back.
    """
    items = _check(ctx, ctx.http.get(f"{API}/indexerProxy"), f"GET {API}/indexerProxy").json()
    for item in sorted(items, key=lambda i: i["id"]):
        fields = item.get("fields", [])
        if str(item["id"]) == managed_id or not _solver_proxy(item):
            continue
        if next((f.get("value") for f in fields if f.get("name") == "host"), None) == host:
            continue
        body = {**item, "fields": [{**f, "value": host} if f.get("name") == "host" else f for f in fields]}
        path = f"{API}/indexerProxy/{item['id']}"
        _check(ctx, save("PUT", path, body), f"PUT {path}")


def link_cf_solver(ctx, provider):
    """Ensure the managed ``FlareSolverr (CS)`` indexer proxy, tagged ``cs-cf``, on the chosen solver.

    Every proxy write waits for Prowlarr's own proxy test first (``tested_save``, never ``forceSave``). Under the
    migration's takeover the other v1 solver proxies are retargeted too (``_retarget_others``).
    """
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    tag_id, tag_ref = _tag(ctx)
    values = {"host": f"http://{provider.alias}:{provider.port or 8191}/", "requestTimeout": 60}
    save = tested_save(ctx, API, "indexerProxy")
    proxy = ensure_entry(ctx, API, "indexerProxy", "indexerproxy", implementation="FlareSolverr",
                         name=PROXY_NAME, values=values, top={"tags": [tag_id]},
                         points_here=_names_solver, save=save)  # fmt: skip
    if ctx.link.takeover:
        _retarget_others(ctx, proxy[0].id, values["host"], save)
    return [tag_ref, *proxy]


def unlink_cf_solver(ctx, provider):
    """Delete the managed proxy, then its tag unless an indexer still uses it."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "indexerProxy", "indexerproxy", ctx.link.managed_refs)
    for ref in ctx.link.managed_refs:
        if ref.kind == "tag":
            ctx.http.request("DELETE", f"{API}/tag/{ref.id}")  # refused while in use: leave it


def verify_credentials(ctx):
    """One login with the stored key and UI password against the running app."""
    return _verify(ctx, API)
