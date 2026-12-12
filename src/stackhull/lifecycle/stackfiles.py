"""Per-file digests of a deployment's stack (ADR-099): recorded at deploy completion, reported, never fixed."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
from pathlib import Path
from typing import Any

from stackhull.lifecycle import records
from stackhull.render.stack import hook_names

log = logging.getLogger(__name__)

COMPOSE = "compose.yml"
ENV = ".env"
CHUNK = 1 << 20


def _digest(path: Path) -> str:
    """Return the streaming sha256 of a file's bytes (hex, never the contents)."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _file(root: Path, path: Path) -> records.FileRecord | None:
    """Return one baseline row for a regular file, or ``None`` for anything else (never followed)."""
    try:
        st = path.lstat()  # never follow: a planted symlink must not be hashed through
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return records.FileRecord(
        path.relative_to(root).as_posix(), _digest(path), st.st_size, stat.S_IMODE(st.st_mode)
    )


def _paths(stack: Path) -> list[Path]:
    """Return ``compose.yml``, ``.env`` and every entry under ``files/`` (symlinked dirs never descended)."""
    out = [stack / COMPOSE, stack / ENV]
    files = stack / "files"
    if files.is_symlink():
        return out
    if files.is_dir():
        for dirpath, dirnames, filenames in os.walk(files, followlinks=False):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            out.extend(Path(dirpath) / name for name in filenames)
    return out


def harvest(rt: Any, app_id: str, deployment_id: int | None, *, ctx: Any = None) -> int | None:
    """Record the deployment's per-file baseline; return its row count (``None``: nothing to record).

    Never raises: a deploy that succeeded stays succeeded, and the app reads "not checked" until its
    next deploy. Hook-owned paths (``.hook-files``) are never recorded; paths and digests are not logged.
    """
    if deployment_id is None:
        return None
    try:
        stack = rt.paths.stacks / app_id
        hook = {f"files/{n}" for n in hook_names(stack)}
        rows = [r for p in _paths(stack) if (r := _file(stack, p)) is not None and r.path not in hook]
        records.replace_deployment_files(rt.db, deployment_id, rows)
        return len(rows)
    except Exception as exc:  # a baseline is never a reason to fail a deployment
        log.warning("baseline of %s not recorded: %s", app_id, type(exc).__name__)
        if ctx is not None:
            ctx.log(f"{app_id}: its file baseline was not recorded ({type(exc).__name__}); "
                    "drift reads 'not checked'")  # fmt: skip
        return None


def file_drift(rt: Any, app_id: str, dep: records.DeploymentRecord,
               *, skip: frozenset[str] = frozenset()) -> list[str] | None:  # fmt: skip
    """Return the tracked stack paths that differ from ``dep``'s baseline; ``None`` when it has none.

    A tracked path is drift when it is missing, is not a regular file, or differs in size, digest or
    (POSIX) permission bits. An entry under ``files/`` that is neither tracked nor hook-owned is drift;
    a symlinked directory there is drift and is never descended. ``skip`` names paths already reported.
    """
    rows = records.deployment_files(rt.db, dep.id)
    if not rows:
        return None
    stack = rt.paths.stacks / app_id
    hook = {f"files/{n}" for n in hook_names(stack)}
    tracked = {r.path: r for r in rows if r.path not in hook}
    found: set[str] = set()
    for rel, row in tracked.items():
        path = stack / rel
        try:
            st = path.lstat()  # never follow: a symlink where a file was is drift, not a hash
        except FileNotFoundError:
            found.add(rel)
            continue
        if not stat.S_ISREG(st.st_mode):
            found.add(rel)
            continue
        if st.st_size != row.size:
            found.add(rel)
            continue
        try:
            same = _digest(path) == row.sha256
        except OSError:  # cannot read it now: it cannot be shown to match, so report it
            found.add(rel)
            continue
        if not same or (os.name == "posix" and stat.S_IMODE(st.st_mode) != row.mode):
            found.add(rel)
    files = stack / "files"
    if files.is_symlink():
        found.add("files")
    elif files.is_dir():
        for dirpath, dirnames, filenames in os.walk(files, followlinks=False):
            here = Path(dirpath)
            for name in dirnames:
                if (here / name).is_symlink():
                    found.add((here / name).relative_to(stack).as_posix())
            dirnames[:] = [d for d in dirnames if not (here / d).is_symlink()]
            for name in filenames:
                rel = (here / name).relative_to(stack).as_posix()
                if rel not in hook and rel not in tracked:
                    found.add(rel)
    return sorted(found - skip)
