"""Image cleanup: preview, then apply under every app lock.

Cleanup only ever removes images, one at a time and never forced. When eligibility is unclear the
image is kept. Volumes, networks, containers and build cache are never touched.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable
from typing import Any

from stackhull.core import activity
from stackhull.core.jobs import JobContext, register_kind
from stackhull.docker.controller import DockerError, ImageSummary
from stackhull.docker.images import HELPER_IMAGES
from stackhull.lifecycle import records
from stackhull.updates.apply import protected_image_refs

KIND = "system.cleanup"
PREVIEW_TTL = 600.0
MAX_PREVIEWS = 16
_HUB = ("docker.io/", "index.docker.io/")


class PreviewStore:
    """Short-lived, in-memory previews: id -> image ids. ``clock`` is injected by tests."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._items: dict[str, tuple[float, list[str]]] = {}

    def put(self, image_ids: list[str]) -> str:
        """Store a preview and return its id; the oldest goes when ``MAX_PREVIEWS`` is reached."""
        self._purge()
        while len(self._items) >= MAX_PREVIEWS:
            del self._items[next(iter(self._items))]
        pid = secrets.token_urlsafe(16)
        self._items[pid] = (self.clock() + PREVIEW_TTL, list(image_ids))
        return pid

    def peek(self, pid: str) -> bool:
        """Return True while ``pid`` is known and not expired."""
        self._purge()
        return pid in self._items

    def pop(self, pid: str) -> list[str] | None:
        """Return and forget a preview's image ids, or ``None`` when unknown or expired."""
        self._purge()
        entry = self._items.pop(pid, None)
        return None if entry is None else entry[1]

    def _purge(self) -> None:
        now = self.clock()
        for pid in [p for p, (until, _) in self._items.items() if until <= now]:
            del self._items[pid]


def app_locks(params: dict[str, Any], rt: Any) -> list[str]:
    """Every app's lock, sorted: known apps too, as an install locks before it installs."""
    ids = {m.id for m in rt.registry.all()} | set(records.installed_apps(rt.db))
    return [f"app:{a}" for a in sorted(ids)]


def _split(ref: str) -> tuple[str, str, str]:
    """``(normalised repository, tag, digest)`` of ``repo[:tag][@digest]``; empty parts when absent."""
    named, _, digest = ref.partition("@")
    repo, sep, tag = named.rpartition(":")
    if not sep or "/" in tag:
        repo, tag = named, ""
    repo = repo.lower()
    for prefix in _HUB:
        repo = repo.removeprefix(prefix)
    return repo.removeprefix("library/"), tag, digest


def _refs(img: ImageSummary) -> list[tuple[str, str, str]]:
    return [_split(r) for r in (*img.repo_tags, *img.repo_digests) if not r.startswith("<none>")]


def _managed_repos(rt: Any) -> set[str]:
    repos = {_split(h.ref)[0] for h in HELPER_IMAGES.values()}
    for m in rt.registry.all():
        repos |= {_split(c.image)[0] for c in m.all_containers.values()}
    return repos


def _per_app(rt: Any) -> dict[str, list[str]]:
    """Per app, the digests of its ``active`` deployment and its newest ``superseded`` one."""
    out: dict[str, list[str]] = {}
    seen: set[str] = set()
    rows = rt.db.connection().execute(
        "SELECT app_id, status, image_refs_json FROM deployments WHERE status IN ('active','superseded') "
        "ORDER BY app_id, rev DESC").fetchall()  # fmt: skip
    for r in rows:
        if r["status"] == "superseded":
            if r["app_id"] in seen:
                continue
            seen.add(r["app_id"])
        found = out.setdefault(r["app_id"], [])
        found += [v["digest"] for v in json.loads(r["image_refs_json"]).values()]
    return {a: sorted(set(d)) for a, d in out.items()}


def _kept(rt: Any) -> tuple[set[str], set[str]]:
    """Return the keep set as ``(digests, image ids)``: protected refs, helper pins, per-app digests, containers."""
    refs = protected_image_refs(rt) | {h.ref for h in HELPER_IMAGES.values()}
    digests = {r.partition("@")[2] for r in refs} | {d for ds in _per_app(rt).values() for d in ds}
    ids: set[str] = set()
    for c in rt.docker.list_containers({}, all=True):  # running or stopped, managed or not
        known = c.image_id or getattr(rt.docker.inspect_image(c.image), "id", "")
        ids.add(known)
    digests.discard("")
    ids.discard("")
    return digests, ids


def _classify(rt: Any) -> tuple[dict[str, dict[str, Any]], int]:
    """Return ``({image id: candidate row}, left-alone count)`` from the live daemon."""
    digests, used = _kept(rt)
    managed = _managed_repos(rt)
    candidates: dict[str, dict[str, Any]] = {}
    left_alone = 0
    for img in rt.docker.list_images():
        refs = _refs(img)
        dangling = not refs
        mine = bool(refs) and all(repo in managed for repo, _, _ in refs)
        if not (dangling or mine):
            left_alone += 1
            continue
        if img.id in used or digests & {d for _, _, d in refs}:
            continue  # kept
        repo = (refs[0][0] if refs else "") or "<none>"
        tag = next((t for _, t, _ in refs if t), "")
        digest = next((d for _, _, d in refs if d), img.id)
        candidates[img.id] = {"repo": repo, "tag": tag, "digest": digest, "size": img.size,
                              "reason": "dangling" if dangling else "old image of a StackHull repository"}  # fmt: skip
    return candidates, left_alone


def preview(rt: Any) -> dict[str, Any]:
    """List what a cleanup would remove, what rollback keeps, and how many images are left alone."""
    candidates, left_alone = _classify(rt)
    pid = rt.cleanup_previews.put(list(candidates))
    kept = [{"app": a, "digests": d} for a, d in sorted(_per_app(rt).items())]
    return {"preview_id": pid, "candidates": list(candidates.values()), "kept_rollback": kept,
            "left_alone": left_alone, "expires_in": int(PREVIEW_TTL)}  # fmt: skip


def apply(ctx: JobContext, preview_id: str) -> dict[str, int]:
    """Remove the previewed images that are still candidates, one by one, never forced."""
    rt = ctx.runtime
    ids = rt.cleanup_previews.pop(preview_id)
    if ids is None:
        raise ValueError("the cleanup preview is unknown or expired")
    result = {"deleted": 0, "skipped_conflict": 0, "no_longer_candidate": 0, "left_alone": 0,
              "freed_bytes": 0}  # fmt: skip
    complete = False
    try:
        now, result["left_alone"] = _classify(rt)  # under the locks: an update may have used an image
        for image_id in ids:
            ctx.check_cancel()
            row = now.get(image_id)
            if row is None:
                result["no_longer_candidate"] += 1
                continue
            try:
                rt.docker.remove_image(image_id)
            except DockerError as exc:
                result["skipped_conflict"] += 1
                ctx.log(f"skipped {row['repo']} {row['digest'][:19]}: Docker answered {exc.status}")
                continue
            result["deleted"] += 1
            result["freed_bytes"] += int(row["size"])
            ctx.log(f"removed {row['repo']} {row['digest'][:19]}")
        complete = True
    finally:
        activity.record(rt.db, actor="operator", action=KIND, detail={**result, "cancelled": not complete})
    return result


register_kind(KIND, lambda ctx, p: apply(ctx, p["preview_id"]), locks=app_locks, single_flight=True)
