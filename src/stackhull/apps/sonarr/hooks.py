"""Sonarr hooks: key harvest, Forms login, the first root folder and the qBittorrent download client."""

from __future__ import annotations

from stackhull.links.markers import with_suffix
from stackhull.links.servarr import adopt as _adopt
from stackhull.links.servarr import configure as _configure
from stackhull.links.servarr import delete_refs, ensure_download_client, ensure_root_folder
from stackhull.links.servarr import harvest as _harvest
from stackhull.links.servarr import verify as _verify
from stackhull.links.servarr import link_plex, link_sab, unlink_plex

API = "/api/v3"
CATEGORY = "tv-sonarr"  # the download category Sonarr's clients use; one of the default media.categories


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    _harvest(ctx, API)


def adopt(ctx, v1):
    """Take over the v1 app's API key (read-only)."""
    return _adopt(ctx, v1)


def configure(ctx):
    """Forms login, then the ``tvshows`` root folder on an arr that has none."""
    _configure(ctx, API)
    ensure_root_folder(ctx, API, "tvshows")


def link_torrent_client(ctx, provider):
    """Ensure the managed qBittorrent download client in Sonarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    password = provider.secret("webui_password").reveal()
    ctx.remember(password)
    values = {"host": provider.alias, "port": provider.port, "useSsl": False,
              "username": provider.secret("webui_username").reveal(), "password": password,
              "tvCategory": CATEGORY}  # fmt: skip
    return ensure_download_client(ctx, API, name=with_suffix("Qbittorrent"), implementation="QBittorrent", values=values)


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent download client from Sonarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_usenet_client(ctx, provider):
    """Ensure the managed SABnzbd download client in Sonarr."""
    return link_sab(ctx, provider, API, CATEGORY)


def unlink_usenet_client(ctx, provider):
    """Delete the managed SABnzbd download client from Sonarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_media_server(ctx, provider):
    """Ensure the managed Plex notification in Sonarr."""
    return link_plex(ctx, provider, API)


def unlink_media_server(ctx, provider):
    """Delete the managed Plex notification from Sonarr."""
    unlink_plex(ctx, API)


def verify_credentials(ctx):
    """One login with the stored key and UI password against the running app."""
    return _verify(ctx, API)
