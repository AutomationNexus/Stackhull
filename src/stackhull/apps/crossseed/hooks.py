"""crossseed hooks: the managed ``config.js`` block, the v1 split and the four links.

Notes
-----
Verified on a real host: the daemon starts with an empty ``torrentClients`` (``action: "save"`` until
the qBittorrent link exists) and reads ``/config/config.js`` as the manifest's uid. Checked in the v6.13.9 source:
``torrentDir`` needs at least one ``*.fastresume`` in it when a qBittorrent client is configured, and a fresh
qBittorrent has none, so the qBittorrent link sets ``useClientTorrents: true`` with ``torrentDir: null``;
the two are refused together. ``action: save`` with ``linkDirs`` logs an error, so ``linkDirs`` is set only with
``inject`` (which needs ``linkDirs`` unless ``matchMode`` is strict). The hooks write the file, and the qBittorrent
link creates ``<data_root>/cross-seeds`` when it is the link dir and absent; the reconciler restarts
crossseed once after a sync that changed it (LINKS rule 11).
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import AdoptResult, ChecklistPending, LinkFailed, ManagedRef
import stackhull.links.crossseed as cfg
from stackhull.links.formats import quote_userinfo

FILE = "config.js"
ITEM = "config-layout"  # declared in app.yml's checklist
MOVE = "crossseed: move config.js to the user/cs layout"


def _text(ctx):
    raw = ctx.files.read("config", FILE)
    return None if raw is None else raw.decode("utf-8", "replace")


def _render(ctx, user=None, v1=None):
    """Render the file; a split v1 file (``v1`` is its text) keeps its literal ``dataDirs``/``linkDirs`` in the block."""
    key = ctx.secrets.get("api_key").reveal()
    ctx.remember(key)
    block = cfg.fresh(key)
    if v1 is not None:
        block.update(cfg.adopted_dirs(v1))
        cfg.settle(block, user or "")
    ctx.files.render("config", FILE, "config.js.j2", secret=True, managed=cfg.region(block),
                     **({"user": user} if user else {}))  # fmt: skip


def pre_install(ctx):
    """Write the file with an empty ``user`` object, only while it is absent."""
    if _text(ctx) is None:
        _render(ctx)


def configure(ctx):
    """Split a v1 file once (text only) and keep ``apiKey`` equal to the stored secret."""
    text = _text(ctx)
    if text is None:
        return _render(ctx)
    if cfg.BLOCK.search(text):
        return _edit(ctx, lambda d: d.update(apiKey=ctx.secrets.get("api_key").reveal()))
    user = cfg.split_user(text)
    if user is not None:
        _render(ctx, user, text)
        ctx.activity.log("link.config_split", {"text": "split crossseed's config.js into the user/cs layout"})


def adopt(ctx, v1):
    """Take over v1's ``apiKey`` and describe the planned split (the file is only read)."""
    text = _text(ctx)
    if text is None:
        return AdoptResult(checklist=["crossseed: no config.js found in the v1 config directory"])
    key = cfg.adopted_key(text)
    if key:
        ctx.secrets.adopt("api_key", key)
    if cfg.BLOCK.search(text) or cfg.split_user(text) is not None:
        note = "crossseed: config.js is split into user/cs; entries for the linked apps move into the StackHull block"
        return AdoptResult(secrets_adopted=["api_key"] if key else [], notes=[note])
    return AdoptResult(secrets_adopted=["api_key"] if key else [], checklist=[MOVE + " (computed values)"],
                       notes=["crossseed: config.js is left untouched; every link waits on the config-layout item"])  # fmt: skip


def _edit(ctx, mutate):
    """Apply ``mutate`` to the managed block; write only a real change. No markers means the checklist item."""
    text = _text(ctx)
    if text is None:
        raise LinkFailed("config.js is not there yet")
    block = cfg.parse(text)
    if block is None:
        raise ChecklistPending(ITEM, MOVE)
    new = {k: list(v) if isinstance(v, list) else v for k, v in block.items()}
    mutate(new)
    cfg.settle(new, text)
    if new != block:
        ctx.files.write("config", FILE, cfg.replace(text, new), secret=True)


def link_torrent_client(ctx, provider):
    """Point ``torrentClients`` at qBittorrent, read its torrents through the API and ``inject`` with ``linkDirs``."""
    user, password = provider.secret("webui_username").reveal(), provider.secret("webui_password").reveal()
    enc = quote_userinfo(password)
    ctx.remember(password)
    ctx.remember(enc)
    url = f"qbittorrent:http://{quote_userinfo(user)}:{enc}@{provider.alias}:{provider.port or 8080}"

    def mutate(d):
        if not d.get("linkDirs"):  # an adopted v1 link dir is kept; LINK_DIR only when there is none
            _link_dir(ctx)
            d["linkDirs"] = [cfg.LINK_DIR]
        d.update(torrentClients=[url], action="inject", linkType="hardlink", useClientTorrents=True, torrentDir=None)

    _edit(ctx, mutate)
    return [ManagedRef("config", "torrentClients", "torrentClients")]


def _link_dir(ctx):
    """Create ``LINK_DIR`` (``<data_root>/cross-seeds``) as the app's uid/gid when absent, or fail the link naming it.

    An adopted v1 data root may lack it (only a fresh layout creates it), and the daemon cannot make it itself
    under a ``root:root 0755`` data root: it would crash-loop on ``mkdir`` instead of failing this link.
    """
    ctx.writable("crossseed: create the link directory")
    where = f"{ctx.settings.data_root.rstrip('/')}/{cfg.LINK_SUBDIR}"
    try:
        cfg.ensure_link_dir(ctx.settings.data_root, ctx.settings.puid, ctx.settings.pgid)
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise LinkFailed(f"crossseed's link directory {where} ({cfg.LINK_DIR} in the container) could not be "
                         f"created as {ctx.settings.puid}:{ctx.settings.pgid}: {reason}") from None  # fmt: skip


def unlink_torrent_client(ctx, provider):
    """Empty ``torrentClients``, fall back to ``save`` and to the ``BT_backup`` mount.

    ``linkDirs`` goes back to ``[]`` when it was StackHull's own ``LINK_DIR``; an adopted v1 list is kept, so a re-link
    finds it again (cross-seed only logs about ``linkDirs`` beside ``save``).
    """
    def mutate(d):
        d.update(torrentClients=[], action="save", useClientTorrents=False, torrentDir=cfg.TORRENT_DIR)
        if d.get("linkDirs") == [cfg.LINK_DIR]:
            d["linkDirs"] = []

    _edit(ctx, mutate)


def _arr(ctx, provider, key):
    secret = provider.secret("api_key").reveal()
    ctx.remember(secret)
    url = f"http://{provider.alias}:{provider.port}/?apikey={secret}"
    _edit(ctx, lambda d: d.update({key: cfg.upsert(d.get(key, []), provider.alias, url)}))
    return [ManagedRef("config", key, provider.alias)]


def link_arr_tv(ctx, provider):
    """Upsert the Sonarr URL (keyed by its alias)."""
    return _arr(ctx, provider, "sonarr")


def unlink_arr_tv(ctx, provider):
    """Remove the provider's Sonarr entry."""
    _edit(ctx, lambda d: d.update(sonarr=cfg.drop(d.get("sonarr", []), provider.alias)))


def link_arr_movies(ctx, provider):
    """Upsert the Radarr URL (keyed by its alias)."""
    return _arr(ctx, provider, "radarr")


def unlink_arr_movies(ctx, provider):
    """Remove the provider's Radarr entry."""
    _edit(ctx, lambda d: d.update(radarr=cfg.drop(d.get("radarr", []), provider.alias)))


def link_indexer_manager(ctx, provider):
    """Rebuild ``torznab`` from the enabled torrent indexers of Prowlarr (a new one shows up on the next sync)."""
    key = provider.secret("api_key").reveal()
    ctx.remember(key)
    r = provider.http.get("/api/v1/indexer", headers={"X-Api-Key": key})
    if r.status >= 400:
        raise LinkFailed(f"{provider.name} returned {r.status} to GET /api/v1/indexer", r.status)
    ids = sorted(i["id"] for i in r.json() if i.get("enable") is True and i.get("protocol") == "torrent")
    urls = [f"http://{provider.alias}:{provider.port}/{i}/api?apikey={key}" for i in ids]
    _edit(ctx, lambda d: d.update(torznab=urls))
    return [ManagedRef("config", "torznab", provider.alias)]


def unlink_indexer_manager(ctx, provider):
    """Empty ``torznab``."""
    _edit(ctx, lambda d: d.update(torznab=[]))
