"""Radarr hooks: key harvest, Forms login, the first root folder and the qBittorrent download client."""

from __future__ import annotations

from stackhull.links.servarr import adopt as _adopt
from stackhull.links.servarr import configure as _configure
from stackhull.links.servarr import delete_refs, ensure_root_folder, link_qbit
from stackhull.links.servarr import harvest as _harvest
from stackhull.links.servarr import verify as _verify
from stackhull.links.servarr import link_plex, link_sab, unlink_plex

API = "/api/v3"


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    _harvest(ctx, API)


def adopt(ctx, v1):
    """Take over the v1 app's API key (read-only)."""
    return _adopt(ctx, v1)


def configure(ctx):
    """Forms login, then the ``movies`` root folder on an arr that has none."""
    _configure(ctx, API)
    ensure_root_folder(ctx, API, "movies")


def link_torrent_client(ctx, provider):
    """Ensure the managed qBittorrent download client in Radarr."""
    return link_qbit(ctx, provider, API, "radarr")


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent download client from Radarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_usenet_client(ctx, provider):
    """Ensure the managed SABnzbd download client in Radarr."""
    return link_sab(ctx, provider, API, "radarr")


def unlink_usenet_client(ctx, provider):
    """Delete the managed SABnzbd download client from Radarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_media_server(ctx, provider):
    """Ensure the managed Plex notification in Radarr."""
    return link_plex(ctx, provider, API)


def unlink_media_server(ctx, provider):
    """Delete the managed Plex notification from Radarr."""
    unlink_plex(ctx, API)


def verify_credentials(ctx):
    """One login with the stored key and UI password against the running app."""
    return _verify(ctx, API)
