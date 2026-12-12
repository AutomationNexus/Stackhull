"""Homepage hooks: the tiles and widgets, and the socket-proxy server, StackHull writes.

Notes
-----
The files are built in ``links/homepage.py`` (a hook may import only ``lifecycle.hooks`` and ``links.*``)
``docker.yaml`` (the StackHull socket proxy as server ``cs``), ``settings.yaml`` (title and layout) and
``services.yaml`` (one group per StackHull stack, one tile per installed app, a widget per linked provider that has one).
Each starts with the managed header: a file without it is the operator's, and StackHull raises ``SlotConflict`` rather
than overwrite it. ``services.yaml`` holds the widgets' keys, so it is written ``secret=True`` (0640, root:pgid).

``configure`` runs at install and again whenever the installed set changes (``lifecycle/watchers.py``: the
manifest sets ``watches_apps``); Homepage re-reads its configuration per request, so no restart is needed. Each
``link_<cap>`` re-renders with the provider's widget and its ``unlink_<cap>`` re-renders without it.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import ManagedRef
import stackhull.links.homepage as hp


def pre_install(ctx):
    """Before the first start: write the files, so the image never copies its own skeleton over them."""
    hp.render(ctx)


def configure(ctx):
    """Re-render on a redeploy and whenever another app is installed or removed (``watches_apps``)."""
    hp.render(ctx)


def _link(ctx, provider):
    """Re-render with the provider's widget and record it in the link's managed refs."""
    hp.render(ctx, also=provider)
    return [ManagedRef("widget", provider.id, provider.name)]


def _unlink(ctx, provider):
    """Re-render without the provider's widget; the tile stays while the app is installed."""
    hp.render(ctx, without=provider.id)


def link_media_server(ctx, provider):
    """Add the media server's widget (Plex token or Jellyfin key)."""
    return _link(ctx, provider)


def unlink_media_server(ctx, provider):
    """Drop the media server's widget."""
    _unlink(ctx, provider)


def link_arr_tv(ctx, provider):
    """Add the TV arr's widget."""
    return _link(ctx, provider)


def unlink_arr_tv(ctx, provider):
    """Drop the TV arr's widget."""
    _unlink(ctx, provider)


def link_arr_movies(ctx, provider):
    """Add the movie arr's widget (a plain tile for Whisparr, which Homepage has no widget for)."""
    return _link(ctx, provider)


def unlink_arr_movies(ctx, provider):
    """Drop the movie arr's widget."""
    _unlink(ctx, provider)


def link_arr_music(ctx, provider):
    """Add the music arr's widget."""
    return _link(ctx, provider)


def unlink_arr_music(ctx, provider):
    """Drop the music arr's widget."""
    _unlink(ctx, provider)


def link_indexer_manager(ctx, provider):
    """Add the indexer manager's widget."""
    return _link(ctx, provider)


def unlink_indexer_manager(ctx, provider):
    """Drop the indexer manager's widget."""
    _unlink(ctx, provider)


def link_torrent_client(ctx, provider):
    """Add the torrent client's widget (its WebUI login)."""
    return _link(ctx, provider)


def unlink_torrent_client(ctx, provider):
    """Drop the torrent client's widget."""
    _unlink(ctx, provider)


def link_usenet_client(ctx, provider):
    """Add the Usenet client's widget (its API key)."""
    return _link(ctx, provider)


def unlink_usenet_client(ctx, provider):
    """Drop the Usenet client's widget."""
    _unlink(ctx, provider)


def link_metrics_store(ctx, provider):
    """Add the metrics store's widget (Prometheus, no key)."""
    return _link(ctx, provider)


def unlink_metrics_store(ctx, provider):
    """Drop the metrics store's widget."""
    _unlink(ctx, provider)
