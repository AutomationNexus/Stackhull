"""The link capability vocabulary."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING


if TYPE_CHECKING:  # manifest.py imports Capability from here
    from stackhull.apps.manifest import AppManifest, ProvideAuth


class Capability(StrEnum):
    """What an app can provide to, or consume from, another app.

    Member names are Python-safe; values are the wire strings used in manifests.
    """

    TORRENT_CLIENT = "torrent-client"
    USENET_CLIENT = "usenet-client"  # a Usenet downloader (SABnzbd): the arrs send it NZBs, its key is a query param
    ARR_TV = "arr:tv"
    ARR_MOVIES = "arr:movies"
    ARR_ADULT = "arr:adult"
    ARR_MUSIC = "arr:music"
    INDEXER_MANAGER = "indexer-manager"
    MEDIA_SERVER = "media-server"
    CF_SOLVER = "cf-solver"
    MEDIA_STATS = "media-stats"  # a Plex watch-statistics API (Tautulli): its key is the ``apikey`` query parameter
    WEBHOOK_SINK = "webhook-sink"
    MAIL_SERVER = "mail-server"
    METRICS = "metrics"  # a Prometheus text exposition endpoint (port, path, optional auth)
    METRICS_STORE = "metrics-store"  # a Prometheus-compatible query API
    LOG_STORE = "log-store"  # a Loki push and query API
    ALERT_SINK = "alert-sink"  # an HTTP endpoint that takes alert notifications


@dataclass(frozen=True)
class ProvidesEntry:
    """One resolved ``provides`` item: the port defaults to the web port."""

    capability: str
    port: int | None
    path: str | None
    auth: ProvideAuth | None
    container: str | None = None  # the sidecar that serves it, ``None``: main
    scrape_interval: int | None = None  # seconds; a metrics provide's own interval
    webhook: object | None = None  # a webhook-sink provide's payload spec (``ProvideWebhook``)


def alias_of(app_id: str, container: str | None) -> str:
    """Return the name a provide is reached by on the bridge: the app id, or ``<app>-<container>`` for a sidecar."""
    return app_id if container is None else f"{app_id}-{container}"


@dataclass(frozen=True)
class ProviderInfo:
    """What a link hook sees of the provider; ``alias`` is the provider id on the bridge."""

    id: str
    name: str
    alias: str
    port: int | None
    url: str
    auth: ProvideAuth | None
    webhook: object | None = None


def parse_provides(manifest: AppManifest) -> tuple[ProvidesEntry, ...]:
    """Resolve both spellings: bare means web port, no path, ``X-Api-Key``."""
    from stackhull.apps.manifest import ProvideAuth

    default = ProvideAuth(header="X-Api-Key", secret="api_key")
    out = []
    for p in manifest.provides:
        bare = p.port is None and p.path is None and p.auth is None
        out.append(ProvidesEntry(str(p.capability), p.port or manifest.http_port, p.path,
                                 default if bare else p.auth, p.container, p.scrape_interval,
                                 p.webhook))  # fmt: skip
    return tuple(out)


def providers_of(capability: str, installed: Iterable[AppManifest], *,
                 exclude: str | None = None) -> list[ProviderInfo]:  # fmt: skip
    """Return the installed apps providing ``capability``, sorted by id, without ``exclude``."""
    found = []
    for m in sorted(installed, key=lambda x: x.id):
        for e in parse_provides(m):
            if e.capability == str(capability) and m.id != exclude:
                alias = alias_of(m.id, e.container)
                found.append(ProviderInfo(m.id, m.name, alias, e.port, f"http://{alias}:{e.port}", e.auth,
                                          e.webhook))  # fmt: skip
                break
    return found
