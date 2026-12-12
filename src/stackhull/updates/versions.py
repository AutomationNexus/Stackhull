"""Image tag versions: parse a registry tag, find the newest release, classify a bump.

Pure functions, no I/O. A tag is a release when it matches the app's ``series`` regex and the
scheme's shape, and is not a moving or pre-release tag (``latest``, ``rc``, ``sha-...``, ...).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

Scheme = Literal["semver", "lsio", "calver", "build"]
BumpRule = Literal["semver", "any_minor"]
BumpClass = Literal["patch", "minor", "major"]

SCHEMES: tuple[str, ...] = ("semver", "lsio", "calver", "build")

# letters on both sides would make it a word ("developer"); digits or punctuation are fine ("1.0rc1")
_PRERELEASE_RE = re.compile(
    r"(?<![a-z])(latest|edge|develop|dev|nightly|beta|rc|alpha|testing|preview)(?![a-z])"
)
_PREFIXES = ("sha-", "sha256-", "pr-", "amd64-", "arm64-", "arm64v8-", "arm32v7-", "arm32v6-", "linux-")
_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")
_NUM = r"v?(\d+(?:\.\d+){2,3})"
# a build tag names its release with no separator before `buildN` and ends in lsio's `-lsNNN`
# (`1162.0build1-1xtradeb1.2404.1-ls143`); its version is two or three parts, so a two-part x.0 release reads here
_NUM_BUILD = r"v?(\d+(?:\.\d+){2,3}|\d+(?:\.\d+){1,2}(?=build[1-9]\d*-))"
_SHAPES: dict[str, re.Pattern[str]] = {
    "semver": re.compile(rf"^{_NUM_BUILD}(?:[-+].*|build[1-9]\d*-.+-ls(\d+))?$"),
    "lsio": re.compile(rf"^{_NUM}(?:-.+)?-ls(\d+)$"),
    "calver": re.compile(r"^v?(\d{4}\.\d{1,2}(?:\.\d+)?)$"),
    "build": re.compile(r"^v?(0\.\d+\.\d+)$"),
}
# a bare semver tag is the canonical tag of its release: its tie-break sorts at or above any same-version build tag
# (lsio's counters are in the hundreds), so a bare pin is never "updated" to the build tag of the same release
_BARE_BUILD = 10**9
# a block bound is a bare version; under lsio the ``-lsNNN`` build is optional there
_BOUND_SHAPES = {**_SHAPES, "lsio": re.compile(rf"^{_NUM}(?:-ls(\d+))?$")}


@dataclass(frozen=True)
class Version:
    """A parsed release: numeric ``parts``, the lsio ``build`` tie-breaker and the raw ``tag``."""

    parts: tuple[int, ...]
    build: int
    tag: str

    @property
    def key(self) -> tuple[tuple[int, ...], int]:
        """Sort key: parts padded to four, then the build."""
        return (self.parts + (0,) * (4 - len(self.parts)), self.build)


def _excluded(tag: str) -> bool:
    low = tag.lower()
    return (
        low.startswith(_PREFIXES)
        or "-linux-" in low
        or bool(_HASH_RE.match(low))
        or bool(_PRERELEASE_RE.search(low))
    )


def _version(tag: str, scheme: str, shapes: dict[str, re.Pattern[str]], *,
             bare_build: int = 0) -> Version | None:  # fmt: skip
    shape = shapes.get(scheme)
    match = shape.match(tag) if shape else None
    if match is None:
        return None
    build = int(match.group(2)) if match.lastindex and match.lastindex > 1 and match.group(2) else bare_build
    parts = tuple(int(p) for p in match.group(1).split("."))
    if scheme == "semver" and len(parts) == 2:  # only the build form: `x.ybuildN-...` names x.y.0
        parts = (*parts, 0)
    return Version(parts, build, tag)


def parse(tag: str, scheme: str, series: str) -> Version | None:
    """Return the ``Version`` of ``tag``, or ``None`` outside ``series``, excluded or not a release."""
    if _excluded(tag) or re.fullmatch(series, tag) is None:
        return None
    return _version(tag, scheme, _SHAPES, bare_build=_BARE_BUILD if scheme == "semver" else 0)


def parse_bound(text: str, scheme: str) -> Version | None:
    """Parse a bare version such as a ``blocks[].from_below`` bound (lsio needs no ``-lsNNN``).

    A bound carries no bare-tag tie-break: it is the floor of its release, so the release's build tags count as at it.
    """
    return _version(text, scheme, _BOUND_SHAPES)


_CEILING_RE = re.compile(r"[0-9]+(?:\.[0-9]+){0,3}")


def parse_ceiling(text: str, scheme: str = "semver") -> tuple[int, ...] | None:
    """Parse a tested-ceiling prefix: 1 to 4 dotted numbers, under every scheme; else ``None``."""
    if not isinstance(text, str) or _CEILING_RE.fullmatch(text) is None:
        return None
    return tuple(int(p) for p in text.split("."))


def within_ceiling(version: Version, ceiling: tuple[int, ...]) -> bool:
    """Return True when the first ``len(ceiling)`` numeric parts of ``version`` are at or below ``ceiling``.

    The lsio ``-lsNNN`` build, a suffix and any part past the prefix never count.
    """
    n = len(ceiling)
    return (version.parts + (0,) * n)[:n] <= ceiling


def newest(
    tags: list[str], current: Version | str, scheme: str, series: str
) -> Version | None:
    """Return the highest release in ``tags`` strictly greater than ``current``, else ``None``.

    A tag with fewer numeric parts than ``current`` is a floating tag (``6.13`` for a
    ``6.13.9`` pin) and is skipped. Never returns a lower version.
    """
    cur = current if isinstance(current, Version) else parse(current, scheme, series)
    if cur is None:
        return None
    best: Version | None = None
    for tag in tags:
        cand = parse(tag, scheme, series)
        if cand is None or len(cand.parts) < len(cur.parts) or cand.key <= cur.key:
            continue
        if best is None or cand.key > best.key:
            best = cand
    return best


def bump(current: Version, target: Version, rule: str = "semver") -> BumpClass:
    """Classify ``current`` to ``target``; ``any_minor`` calls every bump a minor (never a major)."""
    if rule == "any_minor":
        return "minor"
    a, b = current.key[0], target.key[0]
    if a[0] != b[0]:
        return "major"
    return "minor" if a[1] != b[1] else "patch"
