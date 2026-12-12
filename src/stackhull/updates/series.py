"""The version check: newer tags inside a container's pinned series, one listing per repo."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from stackhull.apps.manifest import UpdateSpec
from stackhull.core.redaction import redact
from stackhull.docker.registry_client import RegistryError, TagList
from stackhull.updates import versions

log = logging.getLogger(__name__)

MAX_REPOS = 40  # repositories listed per run; the rest wait for the next run
IDENTIFY_HEADS = 5  # HEADs that identify a floating running tag's release, per container and run


@dataclass(frozen=True)
class Candidate:
    """What the check offers: the tag, its numeric version, the bump class and a block it stops short of."""

    tag: str | None = None
    version: str | None = None
    bump: str | None = None
    blocked: str | None = None
    # the newest release above the tested ceiling (and below any block): offered, never automatic
    untested_tag: str | None = None
    untested_version: str | None = None
    untested_bump: str | None = None


@dataclass(frozen=True)
class SeriesInfo:
    """One container's outcome: ``deferred`` leaves the row alone; ``error`` keeps the old values."""

    candidate: Candidate = Candidate()
    error: str | None = None  # a class (``rate_limited``, ``truncated``, ...), informational when a candidate exists
    deferred: bool = False
    failed: bool = False  # nothing was learned: keep the old available_* values
    identified: str | None = None  # the release a floating running tag's digest matched


class TagRun:
    """Per-run state: the listing cache, the repo budget and the rate-limit stop."""

    def __init__(self, client: Any, budget: int = MAX_REPOS) -> None:
        self.client, self.budget, self.cache = client, budget, {}
        self.limited = False

    def listing(self, repo: str) -> TagList | str | None:
        """Return the tags of ``repo``, an error class, or ``None`` when the budget defers it."""
        if repo in self.cache:
            return self.cache[repo]
        if self.limited:
            return "rate_limited"
        if len(self.cache) >= self.budget:
            return None
        try:
            out: TagList | str = self.client.list_tags(repo)
        except RegistryError as exc:
            log.warning("tag listing %s: %s", repo, redact(str(exc)))
            out = exc.error_class
            self.limited = self.limited or out == "rate_limited"
        self.cache[repo] = out
        return out


def pick(tags: list[str], running: list[str], spec: UpdateSpec) -> Candidate | None:
    """Return the newest tag strictly above ``running`` (the highest of them), stopping short of a block.

    Returns ``None`` when no running tag parses inside the series.
    """
    parsed = [v for t in running if (v := versions.parse(t, spec.scheme, spec.series))]
    if not parsed:
        return None
    cur = max(parsed, key=lambda v: v.key)
    cand = versions.newest(tags, cur, spec.scheme, spec.series)
    blocked = None
    usable = tags
    if cand is not None:
        hits = []
        for block in spec.blocks:
            bound = versions.parse_bound(block.from_below, spec.scheme)
            if bound and cur.key < bound.key <= cand.key:
                hits.append((bound, block))
        if hits:
            bound, block = min(hits, key=lambda h: h[0].key)
            blocked = f"{block.from_below}+: {block.reason}"
            usable = [t for t in tags if (v := versions.parse(t, spec.scheme, spec.series)) and v.key < bound.key]
            cand = versions.newest(usable, cur, spec.scheme, spec.series)
    ceiling = ceiling_of(spec)
    untested = None
    if ceiling is not None and cand is not None:  # split the usable tags at the ceiling
        inside, outside = [], []
        for t in usable:
            v = versions.parse(t, spec.scheme, spec.series)
            if v is not None:
                (inside if versions.within_ceiling(v, ceiling) else outside).append(t)
        cand = versions.newest(inside, cur, spec.scheme, spec.series)
        untested = versions.newest(outside, cur, spec.scheme, spec.series)
    return _candidate(cand, cur, spec, blocked, untested)


def ceiling_of(spec: UpdateSpec) -> tuple[int, ...] | None:
    """Return the parsed tested ceiling of ``spec``, or ``None`` (no ceiling: today's behaviour)."""
    return versions.parse_ceiling(spec.ceiling, spec.scheme) if spec.ceiling else None


def _candidate(cand: versions.Version | None, cur: versions.Version, spec: UpdateSpec, blocked: str | None,
               untested: versions.Version | None) -> Candidate:
    """Build the ``Candidate`` of an offer (``cand``) and an untested release above the ceiling."""
    extra: dict[str, str | None] = {}
    if untested is not None:
        extra = {"untested_tag": untested.tag, "untested_version": ".".join(map(str, untested.parts)),
                 "untested_bump": versions.bump(cur, untested, spec.bump)}
    if cand is None:
        return Candidate(blocked=blocked, **extra)
    return Candidate(cand.tag, ".".join(map(str, cand.parts)), versions.bump(cur, cand, spec.bump), blocked, **extra)


def head_order(tags: list[str], pin: versions.Version, spec: UpdateSpec, cap: int = IDENTIFY_HEADS) -> list[versions.Version]:
    """Return the releases whose digest a floating running tag is compared with: newest first, at most ``cap``.

    The pin is always one of them (a match at or below it is what an automatic track needs). The other
    ``cap - 1`` are the newest releases above the pin, then, while room is left, the nearest ones below it.
    Only tags with as many numeric parts as the pin count.
    """
    above: list[versions.Version] = []
    below: list[versions.Version] = []
    for tag in dict.fromkeys(tags):
        v = versions.parse(tag, spec.scheme, spec.series)
        if v is None or len(v.parts) < len(pin.parts) or v.key == pin.key:
            continue
        (above if v.key > pin.key else below).append(v)
    above = sorted(above, key=lambda v: v.key, reverse=True)[:max(cap - 1, 0)]
    below = sorted(below, key=lambda v: v.key, reverse=True)[:max(cap - 1 - len(above), 0)]
    return [*above, pin, *below]


def _track_pick(tags: list[str], pin: versions.Version, found: versions.Version | None,
                spec: UpdateSpec) -> Candidate:  # fmt: skip
    """Offer a floating running tag the newest release at or above the pin (the pin counts), short of a block.

    ``found`` is the release the running digest matched (below the pin), else ``None``. A block counts from
    ``found`` when known, else from the pin. The bump is ``track`` (auto, like a patch) after a digest match,
    ``major`` when that match is a major below the target, and ``track_manual`` when nothing matched.
    """
    cur = found or pin
    pool = [v for t in tags if (v := versions.parse(t, spec.scheme, spec.series))
            and len(v.parts) >= len(pin.parts) and v.key >= pin.key] + [pin]  # fmt: skip
    hits = [(b, block) for block in spec.blocks if (b := versions.parse_bound(block.from_below, spec.scheme))
            and cur.key < b.key <= max(v.key for v in pool)]  # fmt: skip
    blocked = None
    if hits:
        bound, block = min(hits, key=lambda h: h[0].key)
        blocked = f"{block.from_below}+: {block.reason}"
        pool = [v for v in pool if v.key < bound.key]
    ceiling = ceiling_of(spec)
    outside: list[versions.Version] = []
    if ceiling is not None:  # the newest release above the tested ceiling is the untested offer
        outside = [v for v in pool if not versions.within_ceiling(v, ceiling)]
        pool = [v for v in pool if versions.within_ceiling(v, ceiling)]
    extra: dict[str, str | None] = {}
    if outside:
        top = max(outside, key=lambda v: v.key)
        extra = {"untested_tag": top.tag, "untested_version": ".".join(map(str, top.parts)),
                 "untested_bump": _track_kind(found, top, spec)}
    if not pool:
        return Candidate(blocked=blocked, **extra)
    cand = max(pool, key=lambda v: v.key)
    return Candidate(cand.tag, ".".join(map(str, cand.parts)), _track_kind(found, cand, spec), blocked, **extra)


def _track_kind(found: versions.Version | None, cand: versions.Version, spec: UpdateSpec) -> str:
    if found is None:
        return "track_manual"
    return "major" if versions.bump(found, cand, spec.bump) == "major" else "track"


Identify = Callable[[list[versions.Version]], tuple[versions.Version | None, bool]]  # (match, search settled)


def _track(got: TagList, running: list[str], spec: UpdateSpec, pin: str | None,
           identify: Identify | None) -> SeriesInfo:  # fmt: skip
    """Check a running tag outside the series (``latest``, ``14``) against the pin's track, never downward.

    The running digest is first compared with the newest releases (``identify``, a ``HEAD`` each). A match above
    the pin keeps the container as it is (no offer, ``series_mismatch``); a match at the pin is a normal check
    from the pin; a match below the pin offers the track as an automatic update; no match offers it for a
    manual apply only. Any match is the row's ``tag`` (the apply's floor against a downgrade; a redeploy labels
    the container with it, the digest unchanged). A settled search without a match (every ``HEAD`` answered, the
    listing whole) is ``unidentified``; the check then skips the ``HEAD``s until the running digest changes.
    """
    base = versions.parse(pin, spec.scheme, spec.series) if pin else None
    if base is None:
        return SeriesInfo(error="series_mismatch", failed=True)
    found, settled = identify(head_order(got.tags, base, spec)) if identify else (None, False)
    trunc = "truncated" if got.truncated else None
    if found is not None and found.key > base.key:
        log.info("running %s is %s, above the catalog pin %s: kept until the pin catches up",
                 ", ".join(running), found.tag, pin)
        return SeriesInfo(Candidate(), "series_mismatch", identified=found.tag)
    if found is not None and found.key == base.key:
        return SeriesInfo(pick(got.tags, [found.tag], spec) or Candidate(), trunc, identified=found.tag)
    if found is None and settled and trunc is None:
        trunc = "unidentified"  # the cache mark (with the row's current_digest)
    return SeriesInfo(_track_pick(got.tags, base, found, spec), trunc, identified=found.tag if found else None)


def check_series(run: TagRun, repo: str, running: list[str], spec: UpdateSpec, *, pin: str | None = None,
                 identify: Identify | None = None) -> SeriesInfo:  # fmt: skip
    """List ``repo`` (cached for the run) and pick the offer for one container.

    ``pin`` (the catalog's tag) and ``identify`` (digest match of the running image) serve a running tag that
    does not parse in the series (``_track``); without a pin such a tag stays ``series_mismatch``.
    """
    got = run.listing(repo)
    if got is None:
        return SeriesInfo(deferred=True)
    if isinstance(got, str):
        return SeriesInfo(error=got, failed=True)
    # a cut listing must not hide the catalog pin: it is a released, tested tag this build already moved to
    tags = got.tags
    if got.truncated and pin is not None and pin not in tags:
        tags = [*tags, pin]
    cand = pick(tags, running, spec)
    if cand is None:
        return _track(got, running, spec, pin, identify)
    return SeriesInfo(cand, "truncated" if got.truncated else None)
