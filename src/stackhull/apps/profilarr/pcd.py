"""Profilarr's profile-database mirror: option parsing, the link body and the outcome check.

Pure functions on plain data; ``hooks.py`` does the I/O. The mirror is the operator's own private repo, so
nothing about it lives here. The ``/api/v1/databases`` shapes and the on-disk ``data/databases/<uuid>/tweaks/``
path are expected, not verified, until they are run against the real image.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from stackhull.links.markers import is_ours_name, strip_suffix, with_suffix

NAME = with_suffix("Mirror")
UPSTREAM = ("github.com", "/dictionarry-hub/database")
_UUID = re.compile(r"^[0-9A-Za-z-]{8,64}$")


class CheckFailed(Exception):
    """The mirror check failed; the message names the point (1 database, 2 tweaks, 3 profiles, 4 upstream)."""


@dataclass(frozen=True)
class Options:
    """``options.pcd``, validated."""

    repo_url: str
    branch: str
    git_user_name: str
    git_user_email: str
    expected_profiles: tuple[str, ...]
    upstream_names: tuple[str, ...]
    expected_tweaks: int


def norm_url(url: object) -> str:
    """Lower-case scheme and host, no credentials, no ``.git``, no trailing ``/``."""
    sp = urlsplit(str(url).strip())
    path = sp.path.rstrip("/").lower()
    path = path.removesuffix(".git").rstrip("/")
    return f"{sp.scheme.lower()}://{(sp.hostname or '').lower().removeprefix('www.')}{path}"


def _names(raw: object, what: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"pcd.{what} must be a list of names")
    return tuple(raw)


def parse(raw: object) -> Options | None:
    """Return the validated options, ``None`` while unset; ``ValueError`` (never echoing the URL) when invalid."""
    if not isinstance(raw, Mapping) or not raw.get("repo_url"):
        return None
    url = raw["repo_url"]
    sp = urlsplit(url) if isinstance(url, str) else None
    if sp is None or sp.scheme.lower() != "https" or not sp.hostname:
        raise ValueError("pcd.repo_url must be an https URL")
    if sp.username or sp.password or sp.query or sp.fragment:
        raise ValueError("pcd.repo_url must not carry credentials, a query or a fragment")
    norm = norm_url(url)
    if norm.split("://", 1)[1] == UPSTREAM[0] + UPSTREAM[1]:
        raise ValueError("pcd.repo_url names the first-party upstream database; link your own mirror")
    ident = [raw.get(k) for k in ("git_user_name", "git_user_email")]
    if not all(isinstance(x, str) and x.strip() for x in ident):
        raise ValueError("pcd.git_user_name and pcd.git_user_email are required")
    branch, tweaks = raw.get("branch") or "v2", raw.get("expected_tweaks", 0)
    if not isinstance(branch, str) or not isinstance(tweaks, int) or isinstance(tweaks, bool) or tweaks < 0:
        raise ValueError("pcd.branch must be a name and pcd.expected_tweaks a count")
    expected = _names(raw.get("expected_profiles"), "expected_profiles")
    if not expected:
        raise ValueError("pcd.expected_profiles must name at least one profile")
    return Options(url.strip(), branch, ident[0], ident[1], expected, _names(raw.get("upstream_names"), "upstream_names"), tweaks)


def _wanted(o: Options) -> dict[str, object]:
    return {"name": NAME, "repository_url": o.repo_url, "branch": o.branch, "git_user_name": o.git_user_name,
            "git_user_email": o.git_user_email, "conflict_strategy": "override", "auto_pull": True,
            "local_ops_enabled": True}  # fmt: skip


def link_body(o: Options, token: str) -> dict[str, object]:
    """Build the create/patch body; ``token`` is the only secret in it."""
    return {**_wanted(o), "personal_access_token": token}


def find(listed: object, o: Options) -> Mapping | None:
    """Return the database row that points at the mirror, if any."""
    rows = listed if isinstance(listed, list) else []
    return next((d for d in rows if isinstance(d, Mapping) and norm_url(d.get("repository_url", "")) == norm_url(o.repo_url)), None)


def plan(listed: object, o: Options) -> tuple[str, object]:
    """``("post", None)``, ``("patch", id)`` or ``("noop", id)``: compares the fields the reply shows plus ``hasPat``."""
    row = find(listed, o)
    if row is None:
        return "post", None
    same = row.get("hasPat") is True and all(
        _field_same(k, row[k], v) for k, v in _wanted(o).items() if k in row)
    return ("noop" if same else "patch"), row.get("id")


def _field_same(key: str, have: object, want: object) -> bool:
    """Compare one listed field; a mirror name in either of our spellings is the same entry and is never renamed."""
    if key == "name":
        return have == want or (is_ours_name(have) and strip_suffix(str(have)) == strip_suffix(str(want)))
    if key == "repository_url":
        return norm_url(have) == norm_url(want)
    return have == want


def _fail(point: int, what: str) -> None:
    raise CheckFailed(f"point {point}: {what}")


def database_uuid(row: Mapping | None) -> str:
    """Point 1: linked, enabled and synced; return the clone's directory name."""
    if row is None:
        _fail(1, "the mirror is not linked in profilarr")
    if not row.get("enabled"):
        _fail(1, "the mirror is disabled")
    if not row.get("last_synced_at"):
        _fail(1, "the mirror has never synced")
    uuid = str(row.get("uuid") or row.get("id") or "")
    if not _UUID.match(uuid):
        _fail(1, "the mirror reply has no usable id")
    return uuid


def tweaks(names: list[str] | None, o: Options) -> None:
    """Point 2: exactly ``expected_tweaks`` ``*.sql`` files in the clone's ``tweaks/``."""
    count = sum(n.endswith(".sql") for n in names or [])
    if count != o.expected_tweaks:
        _fail(2, f"tweaks/ holds {count} .sql files, expected {o.expected_tweaks}")


def profiles(by_arr: Mapping[str, list], o: Options, recorded: Mapping) -> dict[str, dict[str, int]]:
    """Points 3 and 4 on each linked Arr's profile list; return the ids seen."""
    seen: dict[str, dict[str, int]] = {}
    for arr, plist in by_arr.items():
        index = {p.get("name"): p for p in plist if isinstance(p, Mapping)}
        for name in o.expected_profiles:
            p = index.get(name)
            if p is None:
                _fail(3, f"{arr} has no profile {name!r}")
            old = (recorded.get(arr) or {}).get(name)
            if old is not None and old != p.get("id"):
                _fail(3, f"{arr} profile {name!r} changed id")
            if p.get("upgradeAllowed"):
                _fail(3, f"{arr} profile {name!r} allows upgrades")
            seen.setdefault(arr, {})[name] = p.get("id")
    for arr, plist in by_arr.items():
        for name in o.upstream_names:
            if any(isinstance(p, Mapping) and p.get("name") == name for p in plist):
                _fail(4, f"{arr} still has the upstream profile {name!r}")
    return seen


def scores(by_arr: Mapping[str, list], o: Options) -> dict[str, dict[str, dict[str, int]]]:
    """Each expected profile's ``formatItems`` as ``{arr: {profile: {format name: score}}}`` (snapshot)."""
    seen: dict[str, dict[str, dict[str, int]]] = {}
    for arr, plist in by_arr.items():
        for p in plist:
            if not isinstance(p, Mapping) or p.get("name") not in o.expected_profiles:
                continue
            items = {i["name"]: i["score"] for i in p.get("formatItems") or []
                     if isinstance(i, Mapping) and isinstance(i.get("name"), str) and isinstance(i.get("score"), int)}  # fmt: skip
            if items:
                seen.setdefault(arr, {})[p["name"]] = items
    return seen


def lost(recorded: Mapping, seen: Mapping) -> dict[str, dict[str, dict[str, int]]]:
    """Return the formats that scored non-zero in the snapshot and score 0 now: ``{arr: {profile: {format: old score}}}``.

    Profilarr's sync replaces the whole profile, so this is how a format that only the Arr held shows up.
    A format the mirror itself now scores 0 looks the same; the report names it, it does not undo anything.
    """
    out: dict[str, dict[str, dict[str, int]]] = {}
    for arr, profs in seen.items():
        for prof, now in profs.items():
            before = ((recorded.get(arr) or {}).get(prof)) or {}
            drop = {n: old for n, old in before.items() if old != 0 and now.get(n) == 0}
            if drop:
                out.setdefault(arr, {})[prof] = drop
    return out
