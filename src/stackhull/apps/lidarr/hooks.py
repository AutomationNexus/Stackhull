"""Lidarr hooks: key harvest, Forms login, the first root folder and the qBittorrent download client.

Lidarr speaks the Servarr API ``v1`` (Sonarr and Radarr speak ``v3``) and files music under ``media/music``.
"""

from __future__ import annotations

from stackhull.links.servarr import configure as _configure
from stackhull.links.servarr import delete_refs, ensure_root_folder, link_qbit
from stackhull.links.servarr import harvest as _harvest
from stackhull.links.servarr import verify as _verify
from stackhull.links.servarr import link_plex, link_sab, unlink_plex

API = "/api/v1"


def harvest(ctx):
    """Preseed, read back or rotate the app's credentials."""
    _harvest(ctx, API)


def _root_fields(ctx):
    """Return what Lidarr's root folder needs besides ``path``: a name and the first quality and metadata profile.

    Lidarr (unlike Sonarr and Radarr) answers 400 to a bare ``{"path"}`` (smoke-verified). A fresh install ships both
    profile lists; with either empty or unreadable this returns ``None`` and no root folder is added.
    """
    ids = []
    for resource in ("qualityprofile", "metadataprofile"):
        r = ctx.http.get(f"{API}/{resource}")
        found = r.json() if r.status == 200 else None
        if not found:
            return None
        ids.append(min(p["id"] for p in found))
    return {"name": "Music", "defaultQualityProfileId": ids[0], "defaultMetadataProfileId": ids[1]}


def configure(ctx):
    """Forms login, then the ``music`` root folder on an arr that has none."""
    _configure(ctx, API)
    ensure_root_folder(ctx, API, "music", more_fields=_root_fields)


def link_torrent_client(ctx, provider):
    """Ensure the managed qBittorrent download client in Lidarr."""
    return link_qbit(ctx, provider, API, "lidarr")


def unlink_torrent_client(ctx, provider):
    """Delete the managed qBittorrent download client from Lidarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_usenet_client(ctx, provider):
    """Ensure the managed SABnzbd download client in Lidarr."""
    return link_sab(ctx, provider, API, "lidarr")


def unlink_usenet_client(ctx, provider):
    """Delete the managed SABnzbd download client from Lidarr."""
    ctx.http.headers["X-Api-Key"] = ctx.secrets.get("api_key").reveal()
    delete_refs(ctx, API, "downloadclient", "downloadclient", ctx.link.managed_refs)


def link_media_server(ctx, provider):
    """Ensure the managed Plex notification in Lidarr (its import flag is ``onReleaseImport``)."""
    return link_plex(ctx, provider, API, import_flag="onReleaseImport")  # Lidarr has no onDownload (smoke-verified)


def unlink_media_server(ctx, provider):
    """Delete the managed Plex notification from Lidarr."""
    unlink_plex(ctx, API)


def verify_credentials(ctx):
    """One login with the stored key and UI password against the running app."""
    return _verify(ctx, API)
