"""Whisparr hooks: key harvest, Forms login and the qBittorrent download client."""

from __future__ import annotations

from stackhull.links.servarr import adopt as _adopt
from stackhull.links.servarr import configure as _configure
from stackhull.links.servarr import delete_refs, link_qbit, link_sab
from stackhull.links.servarr import harvest as _harvest
from stackhull.links.servarr import verify as _verify

API = "/api/v3"


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    _harvest(ctx, API)


def adopt(ctx, v1):
    """Take over the v1 app's API key (read-only)."""
    return _adopt(ctx, v1)


def configure(ctx):
    """Apply the app's own settings (idempotent)."""
    _configure(ctx, API)


def link_torrent_client(ctx, provider):
    """Ensure the managed qBittorrent download client in Whisparr."""
    return link_qbit(ctx, provider, API, "whisparr")


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent download client from Whisparr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_usenet_client(ctx, provider):
    """Ensure the managed SABnzbd download client in Whisparr."""
    return link_sab(ctx, provider, API, "whisparr")


def unlink_usenet_client(ctx, provider):
    """Delete the managed SABnzbd download client from Whisparr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def verify_credentials(ctx):
    """One login with the stored key and UI password against the running app."""
    return _verify(ctx, API)
