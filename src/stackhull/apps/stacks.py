"""App stacks: the table of stacks an app belongs to; membership is the manifest ``group``."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Stack:
    """One stack of apps that StackHull links to each other.

    ``core`` lists the member ids a stack-level install takes first; an app's stack is its manifest ``group``,
    so membership is never listed here.
    """

    title: str
    blurb: str
    order: int
    core: tuple[str, ...]


STACKS: dict[str, Stack] = {
    "arr": Stack("Arr automation", "Find, grab and organise TV shows and movies.", 1,
                 ("sonarr", "radarr", "prowlarr")),
    "media": Stack("Media servers", "Stream your library and keep an eye on who watches what.", 2, ("plex",)),
    "downloads": Stack("Downloads", "Download clients and the helpers that get past blocked trackers.", 3,
                       ("qbittorrent", "flaresolverr")),
    "mail": Stack("Mail", "Your own mail server and a web mail client.", 4, ("stalwart", "snappymail")),
    "files": Stack("Files and documents", "File sharing and a searchable document archive.", 5, ("sftpgo",)),
    "network": Stack("Network", "DNS filtering, a VPN server and an AI gateway.", 6, ("adguard",)),
    "remote": Stack("Remote access", "Remote desktop servers and browsers you reach from anywhere.", 7, ()),
    "security": Stack("Security", "Keep your passwords in a vault you host.", 8, ("vaultwarden",)),
    "manage": Stack("Management", "A start page, a container manager and a code editor.", 9, ("heimdall",)),
    "observe": Stack("Observe", "See how your apps run: uptime, metrics, logs and alerts.", 10,
                     ("prometheus", "grafana", "loki", "alloy", "ntfy")),
}  # fmt: skip

STACK_IDS: tuple[str, ...] = tuple(sorted(STACKS, key=lambda s: STACKS[s].order))
