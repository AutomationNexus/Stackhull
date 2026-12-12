"""crossseed ``config.js`` helpers: the managed block and the one-time split of a v1 file.

Notes
-----
Everything here is text work: no JavaScript is run or parsed beyond the
string-literal scan of ``split_user``. The managed region is strict JSON between ``/* BEGIN CS MANAGED */`` and
``/* END CS MANAGED */`` and is re-serialised with sorted keys and two-space indent, so a no-op gives the same bytes.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

from stackhull.core import naming
from stackhull.links.harvest import crossseed_candidates
from stackhull.storage import layout
from stackhull.storage.ownership import Chown

BLOCK = re.compile(re.escape(naming.CROSSSEED_BEGIN) + r"(.*?)" + re.escape(naming.CROSSSEED_END), re.S)
ALIASES = frozenset({"qbittorrent", "sonarr", "radarr", "prowlarr"})  # providers crossseed links to; v1 names differ in case
LISTS = ("torrentClients", "sonarr", "radarr", "torznab")
_EXPORT = re.compile(r"\bmodule\.exports\b")
_KEY = re.compile(r"\b(torrentClients|sonarr|radarr|torznab)\s*:\s*")
_TOKEN = re.compile(r"""\s+|,|//[^\n]*|/\*.*?\*/|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`[^`$\\]*`|\]""", re.S)
_API_KEY = re.compile(r"""\bapiKey\s*:\s*(['"])([^'"\\\n]+)\1""")
TORRENT_DIR = "/torrents"  # the read-only BT_backup mount; ``null`` while a client is linked
LINK_DIR = "/homeserver/data/cross-seeds"  # same filesystem as the data; set only with action inject
LINK_SUBDIR = "cross-seeds"  # LINK_DIR on the host: <data_root>/cross-seeds (the app's data mount is /homeserver/data)
SEASON = "seasonFromEpisodes"
_DIR_KEY = re.compile(r"\b(dataDirs|linkDirs)\s*:\s*")
_SEASON = re.compile(r"\bseasonFromEpisodes\b")
CHOWN: Chown | None = None  # a test seam: the chown of a new LINK_DIR (None is os.chown)


def fresh(api_key: str) -> dict[str, Any]:
    """Return the StackHull block of a new install: the daemon only saves until a torrent client is linked.

    ``linkDirs`` stays empty while ``action`` is ``save`` (cross-seed logs an error for both); the
    torrent-client link sets it with ``inject``, and ``useClientTorrents`` with ``torrentDir: null``. The
    block owns ``useClientTorrents`` outright: ``...cs`` wins over ``user``, so a v1 file's own value cannot clash.
    """
    return {"action": "save", "apiKey": api_key, "dataDirs": [], "linkDirs": [],
            "linkType": "hardlink", "outputDir": "/cross-seeds", "radarr": [], "sonarr": [], "torznab": [],
            "torrentClients": [], "torrentDir": TORRENT_DIR, "useClientTorrents": False}  # fmt: skip


def adopted_dirs(text: str) -> dict[str, list[str]]:
    """Return v1's ``dataDirs`` and ``linkDirs`` when each is one plain array of string literals.

    A key that is absent, given twice, or holds anything but literals (a variable, an escape, a ``${}``
    template) is left out, so the block keeps ``fresh()``'s empty list and the dry-run's unparsed-key note
    stands. Nothing is executed.
    """
    seen: dict[str, list[str] | None] = {}
    for m in _DIR_KEY.finditer(text):
        key = m.group(1)
        items = _items(text, m.end() + 1) if text[m.end(): m.end() + 1] == "[" else None
        plain = items is not None and not any("\\" in v for _, _, v in items)
        seen[key] = None if key in seen or not plain else [v for _, _, v in items]
    return {k: v for k, v in seen.items() if v is not None}


def settle(block: dict[str, Any], text: str) -> None:
    """Keep the file startable with no torrent client: shadow a ``user`` ``seasonFromEpisodes`` with ``null``.

    cross-seed 6.x refuses ``seasonFromEpisodes`` with ``torrentDir``/``useClientTorrents`` and no client, and an
    absent key already defaults to ``null``. So while ``torrentClients`` is empty and the ``user`` part (the file
    outside the markers) names the key, the block sets ``null``; once a client is linked the block drops the key
    and the operator's value applies again. A file whose ``user`` part never names it gets no key (a fresh install
    renders byte-identically).
    """
    if block.get("torrentClients"):
        block.pop(SEASON, None)
    elif _SEASON.search(BLOCK.sub("", text)):
        block[SEASON] = None


def ensure_link_dir(data_root: str, uid: int, gid: int) -> str:
    """Make sure ``LINK_DIR`` exists on the host as ``<data_root>/cross-seeds``, ``uid:gid`` 0775 when created.

    A directory that is already there is left as it is. ``data_root`` itself is never created. The owner is
    set only when the daemon runs as root (as ``ctx.files`` does). Returns the host path; raises ``OSError`` or
    ``ValueError`` (a link or a file in the way) when it cannot.
    """
    root = getattr(os, "geteuid", lambda: -1)() == 0
    layout.ensure_data_dir(data_root, LINK_SUBDIR, (uid, gid) if root or CHOWN else None, chown=CHOWN)
    return os.path.join(data_root, LINK_SUBDIR)


def region(block: dict[str, Any]) -> str:
    """Return the text between the markers: the members of the JSON object, one per line."""
    return json.dumps(block, sort_keys=True, indent=2)[1:-1]


def parse(text: str) -> dict[str, Any] | None:
    """Return the managed block of ``text``; ``None`` when the markers are absent or the region is not JSON."""
    m = BLOCK.search(text)
    try:
        data = json.loads("{" + m.group(1) + "}") if m else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def replace(text: str, block: dict[str, Any]) -> str:
    """``text`` with the managed region rewritten."""
    m = BLOCK.search(text)
    return text[: m.start(1)] + region(block) + text[m.end(1):] if m else text


def host(entry: str) -> str:
    """Return the lower-case host of a ``[type:]http://[user:pass@]host[:port]/...`` entry, else ``""``."""
    rest = entry.partition("://")[2]
    return (urlsplit("//" + rest).hostname or "").lower() if rest else ""


def upsert(entries: list[str], alias: str, url: str) -> list[str]:
    """Replace the entries for ``alias`` by ``url`` (in place, once); append it when there was none."""
    out, placed = [], False
    for e in entries:
        if host(e) != alias.lower():
            out.append(e)
        elif not placed:
            out.append(url)
            placed = True
    return out if placed else [*out, url]


def drop(entries: list[str], alias: str) -> list[str]:
    """``entries`` without the ones for ``alias``."""
    return [e for e in entries if host(e) != alias.lower()]


def adopted_key(text: str) -> str | None:
    """v1's ``apiKey`` when it is a string literal of at least 24 characters."""
    m = _API_KEY.search(text)
    return m.group(2) if m and len(m.group(2)) >= 24 else None


def _items(text: str, pos: int) -> list[tuple[int, int, str]] | None:
    """Return the string literals of the array whose ``[`` ends before ``pos``; ``None`` for anything but literals and comments."""
    out = []
    while m := _TOKEN.match(text, pos):
        if m.group() == "]":
            return out
        if m.group()[0] in "'\"`":
            out.append((pos, m.end(), m.group()[1:-1]))
        pos = m.end()
    return None


def _owned(key: str, value: str) -> bool:
    return host(value) in ALIASES and (key != "torrentClients" or bool(crossseed_candidates(value)))


def split_user(text: str) -> str | None:
    """Return the ``user`` declaration of a v1 file, or ``None`` when the layout cannot be split by text alone.

    Needs exactly one ``module.exports = {`` and, for each managed key, a plain array of string literals. Entries
    for the linked apps (case-insensitive, v1 names included) are left out; they come back in the StackHull block.
    """
    if len(_EXPORT.findall(text)) != 1 or not re.search(r"\bmodule\.exports\s*=\s*\{", text):
        return None
    cuts = []
    for m in _KEY.finditer(text):
        if text[m.end(): m.end() + 1] != "[":
            return None
        items = _items(text, m.end() + 1)
        if items is None:
            return None
        for a, b, value in items:
            if _owned(m.group(1), value):
                tail = re.match(r"\s*,?", text[b:])
                cuts.append((a, b + (tail.end() if tail else 0)))
    for a, b in sorted(cuts, reverse=True):
        text = text[:a] + text[b:]
    text = re.sub(r"\bmodule\.exports\s*=", "const user =", text, count=1).rstrip()
    return text if text.endswith(";") else text + ";"
