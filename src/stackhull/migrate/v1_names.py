"""Where v1 container names map to v2 app ids.

Notes
-----
v1 names containers after the catalog ``display_name`` (CamelCase). Names are matched
case-insensitively. Anything outside the 34 apps plus Traefik is out of set, a leftover or foreign.
"""

from __future__ import annotations

V1_PROJECT = "cognitivesystems"

# Main container name -> v2 app id.
V1_NAMES: dict[str, str] = {
    **{n: n.lower() for n in (
        "Plex", "Tautulli", "Seerr", "Wizarr", "Sonarr", "Radarr", "Prowlarr", "Bazarr",
        "Whisparr", "Profilarr", "Maintainerr", "Jackett", "Stash", "Threadfin", "Qbittorrent",
        "Autobrr", "FlareSolverr", "Byparr", "Trawl", "AdGuard", "Portainer",
        "Heimdall", "Chrome", "Firefox", "Stalwart", "SnappyMail", "Vaultwarden", "SFTPGo",
        "Traefik",
    )},
    "CrossSeed": "crossseed",
    "WG-Easy": "wg-easy",
    "Code-Server": "code-server",
    "BetterDesk_console": "betterdesk",
    "Paperless_webserver": "paperless",
}  # fmt: skip
# Sidecar container name -> the app id it belongs to.
SIDECARS: dict[str, str] = {
    "BetterDesk_server": "betterdesk",
    "Paperless_gotenberg": "paperless",
    "Paperless_tika": "paperless",
}
# Catalog services v2 does not ship (APPS.md): the operator keeps them outside v2.
OUT_OF_SET = frozenset(
    n.lower() for n in (
        "Rarrnomore", "CrontabUI", "MariaDB", "MySQL", "MongoDB", "MQTT-Broker", "Ollama",
        "OpenWebUI",
    )
)  # fmt: skip
# Helper containers v1 left behind that need no migration.
LEFTOVERS = frozenset({"redis", "traefik_cert_dumper"})
# Lower tier = earlier in the cutover order (providers before the apps that link to them).
PROVIDER_RANK: dict[str, int] = {
    **dict.fromkeys(("qbittorrent", "plex", "flaresolverr", "byparr", "stalwart"), 0),
    **dict.fromkeys(("sonarr", "radarr", "whisparr"), 1),
    "prowlarr": 2,
    "crossseed": 3,
}
DEFAULT_RANK = 5

_LOWER = {k.lower(): v for k, v in V1_NAMES.items()}
_SIDE = {k.lower(): v for k, v in SIDECARS.items()}


def classify(name: str, project: str | None) -> tuple[str, str | None]:
    """Classify a container as ``(kind, app_id)``.

    ``kind`` is one of ``app``, ``sidecar``, ``out_of_set``, ``leftover``, ``foreign`` (not in the
    v1 compose project) or ``unknown`` (in the project, but no known name).
    """
    low = name.lstrip("/").lower()
    if project != V1_PROJECT:
        return "foreign", None
    if low in _LOWER:
        return "app", _LOWER[low]
    if low in _SIDE:
        return "sidecar", _SIDE[low]
    if low in OUT_OF_SET:
        return "out_of_set", None
    if low in LEFTOVERS:
        return "leftover", None
    return "unknown", None
