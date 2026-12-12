"""The disk space one migration run needs (WP-129; MIGRATION section 5, steps 0 and 12).

A run writes three things, and the dry-run, step 0 and finalize all check them with the numbers here:

* the v1 snapshot ``<state>/migration/<run>/v1``, taken at step 0 and kept until finalize. It holds a raw
  copy of the v1 state root, plus a gzip tar of each v1 config mount that honours the manifest's
  ``snapshot.exclude``;
* the pinned ``pre-migration`` backup set, taken at step 0 on the backup target. It holds the manager
  only, because no app is installed yet;
* the pinned ``pre-finalize`` set, taken at finalize while the snapshot is still on disk. It holds the
  manager plus each migrated app's ``<config_root>/<manifest.name>``.

Each size is what the archiver would store, measured by ``archive.measure`` with the same walk
``archive_dir`` does. That is the uncompressed byte count, so it is an upper bound: the archives are gzip.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.backups import archive
from stackhull.backups.run import HEADROOM, manager_excludes
from stackhull.migrate.snapshot import config_jobs

SNAPSHOT_HEADROOM = 0.10
BACKUP_FACTOR = 1.1  # backups.run._preflight's
FIX = ("grow the disk, or set backups.target to a directory on another filesystem, "
       "then run the dry-run again")  # fmt: skip


@dataclass
class Measure:
    """Call ``archive.measure`` under one shared deadline; ``cut`` records that the deadline ended a walk."""

    deadline: float | None = None
    clock: Callable[[], float] = time.monotonic
    cut: bool = False

    def __call__(self, src: Any, excludes: Any = (), glob_base: str = "") -> int:
        """Return the bytes ``archive_dir`` would store from ``src``."""
        n, hit = archive.measure(Path(src), list(excludes), glob_base, deadline=self.deadline, clock=self.clock)
        self.cut = self.cut or hit
        return n


def gb(n: int) -> str:
    """Format a byte count in GB (10^9), one decimal."""
    return f"{n / 1e9:.1f} GB"


def snapshot_bytes(plan: dict[str, Any], registry: Any, m: Measure) -> int:
    """Return the bytes ``take_snapshot`` stores: the v1 state root, then each config mount as it archives it."""
    total = 0
    if state := plan.get("v1_state_path"):
        total += m(Path(state).parent)
    root = (plan.get("settings") or {}).get("config_root")
    for app in plan.get("apps") or []:
        for _key, src, excludes, _sqlite, base in config_jobs(app, root, registry):
            total += m(src, excludes, base)
    for d in (plan.get("edge") or {}).get("cert_output") or []:  # the cert dumper output copy (WP-183)
        total += m(d) if Path(d).is_dir() else 0
    return total


def app_base(config_root: str | None, name: str | None) -> Path | None:
    """Return ``<config_root>/<name>``, or the top dir whose name matches it case-insensitively (v1's spelling)."""
    if not config_root or not name:
        return None
    path = Path(config_root, name)
    if path.is_dir():
        return path
    try:
        return next((c for c in sorted(Path(config_root).iterdir())
                     if c.is_dir() and c.name.casefold() == name.casefold()), None)  # fmt: skip
    except OSError:
        return None


def backup_bytes(root: Path, plan: dict[str, Any], registry: Any, include_db: bool, m: Measure) -> tuple[int, int]:
    """Return the bytes of the ``pre-migration`` set (the manager) and the ``pre-finalize`` set (the manager plus apps)."""
    manager = m(root, manager_excludes(root, include_db)) if Path(root).is_dir() else 0
    apps = 0
    cfg = (plan.get("settings") or {}).get("config_root")
    for app in plan.get("apps") or []:
        try:
            man = registry.get(app["app_id"])
        except Exception:  # no manifest: nothing of it is installed or backed up
            continue
        if (base := app_base(cfg, man.name)) is not None:
            apps += m(base, man.snapshot.exclude)
    return manager, manager + apps


def nearest(path: Any) -> Path:
    """Return ``path`` or its nearest existing parent (what a filesystem query can be made on)."""
    p = Path(os.path.abspath(path))
    while not p.exists() and p != p.parent:
        p = p.parent
    return p


def verdict(snapshot: int, backups: tuple[int, int], *, state_dir: Any, target: Any,
            free: Callable[[str], int], dev: Callable[[str], int], reclaim: int = 0) -> dict[str, Any]:  # fmt: skip
    """Return the breakdown and whether the run fits: one check if the snapshot and backups share a filesystem, else two.

    ``free`` and ``dev`` take a path string. ``reclaim`` is the bytes step 0 removes from the state
    filesystem before writing (older rolled-back snapshots, or this run's own snapshot when step 0 is retried).
    """
    pre, fin = backups
    snap_need = int(snapshot * (1 + SNAPSHOT_HEADROOM))
    backup_need = int((pre + fin) * BACKUP_FACTOR) + HEADROOM
    s, t = nearest(state_dir), nearest(target)
    try:
        same = dev(str(s)) == dev(str(t))
    except (OSError, KeyError):
        same = True  # the stricter reading: one filesystem holds everything
    if same:
        checks = [{"role": "snapshot and pinned backups", "path": str(s), "need_bytes": snap_need + backup_need,
                   "free_bytes": free(str(s)) + reclaim}]  # fmt: skip
    else:
        checks = [{"role": "snapshot", "path": str(s), "need_bytes": snap_need, "free_bytes": free(str(s)) + reclaim},
                  {"role": "pinned backups", "path": str(t), "need_bytes": backup_need, "free_bytes": free(str(t))}]  # fmt: skip
    return {
        "snapshot_bytes": snapshot, "snapshot_need_bytes": snap_need,
        "pre_migration_backup_bytes": pre, "pre_finalize_backup_bytes": fin, "backup_need_bytes": backup_need,
        "headroom": {"snapshot": SNAPSHOT_HEADROOM, "backup_factor": BACKUP_FACTOR, "backup_fixed_bytes": HEADROOM},
        "same_filesystem": same, "backup_target": str(target), "reclaimable_bytes": reclaim, "checks": checks,
        "ok": all(c["free_bytes"] >= c["need_bytes"] for c in checks),
    }  # fmt: skip


def lines(v: dict[str, Any]) -> list[str]:
    """Return the breakdown as report lines."""
    out = [
        f"v1 snapshot: about {gb(v['snapshot_bytes'])} (+10% headroom: {gb(v['snapshot_need_bytes'])})",
        f"pinned backups: pre-migration about {gb(v['pre_migration_backup_bytes'])}, pre-finalize about "
        f"{gb(v['pre_finalize_backup_bytes'])} (x1.1 + 256 MiB: {gb(v['backup_need_bytes'])}) on {v['backup_target']}",
    ]
    if v["reclaimable_bytes"]:
        out.append(f"older rolled-back snapshots step 0 removes first: {gb(v['reclaimable_bytes'])} (counted as free)")
    out += [f"{c['role']}: {gb(c['free_bytes'])} free on the filesystem of {c['path']}, about {gb(c['need_bytes'])} needed"
            for c in v["checks"]]  # fmt: skip
    return out


def explain(v: dict[str, Any]) -> str:
    """Return the short reason a verdict fails (the checks that do not fit)."""
    bad = [c for c in v["checks"] if c["free_bytes"] < c["need_bytes"]]
    return "; ".join(f"{c['role']} need about {gb(c['need_bytes'])} on the filesystem of {c['path']}, "
                     f"{gb(c['free_bytes'])} free" for c in bad)  # fmt: skip
