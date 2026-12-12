"""The ownership fix: scan, then apply, never leaving the validated roots.

Notes
-----
These are plain functions; The ``storage.ownership`` job wraps them. The walk is
written against directory file descriptors, so a directory swapped for a symlink mid-walk
cannot redirect a chown outside the root. Modes are never changed.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write

log = logging.getLogger(__name__)

CANCEL_EVERY = 256
CHECKPOINT_EVERY = 1000
PROGRESS_INTERVAL = 0.5
SAMPLE_LIMIT = 20
SQUASH_HINT = (
    "the export squashes root; allow root for this host on the server, "
    "or pre-own the tree as 911:911 there"
)

Progress = Callable[[int, int | None, str], None]
Chown = Callable[..., None]


class PathEscapeError(ValueError):
    """A path would leave its validated root."""


class RootSquashError(OSError):
    """``chown`` returned EPERM: the filesystem does not let root change owners."""

    def __init__(self, path: str) -> None:
        super().__init__(errno.EPERM, f"cannot chown {path}: {SQUASH_HINT}")
        self.path = path


class OwnershipCancelled(Exception):
    """The cancel token fired; the checkpoint was written."""


class CancelToken:
    """A thread-safe cancel flag."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        """Ask the running pass to stop at its next check."""
        self._event.set()

    @property
    def cancelled(self) -> bool:
        """True once ``cancel`` was called."""
        return self._event.is_set()


@dataclass
class Budget:
    """A scan limit: whichever of entries and seconds runs out first."""

    entries: int = 10_000
    seconds: float = 5.0


@dataclass
class RootScan:
    """One root's dry-run numbers."""

    root: str
    entries: int = 0
    wrong: int = 0
    wrong_bytes: int = 0
    samples: list[str] = field(default_factory=list)
    owners: dict[str, int] = field(default_factory=dict)


@dataclass
class ScanReport:
    """The dry run: per-root counts and a short sample of paths."""

    roots: list[RootScan] = field(default_factory=list)
    skipped_mounts: int = 0
    truncated: bool = False

    @property
    def entries(self) -> int:
        """Entries seen across all roots."""
        return sum(r.entries for r in self.roots)

    @property
    def wrong(self) -> int:
        """Entries with the wrong owner across all roots."""
        return sum(r.wrong for r in self.roots)


@dataclass
class ApplyReport:
    """What one ``apply`` pass did; the same shape serves both migration passes."""

    roots: list[str] = field(default_factory=list)
    seen: int = 0
    changed: int = 0
    vanished: int = 0
    skipped_mounts: int = 0


# -- roots --------------------------------------------------------------------------------

_app_dirs_provider: Callable[[], list[str]] = list


def set_app_dirs_provider(fn: Callable[[], list[str]]) -> None:
    """Register the function listing the config dirs of ``puid:pgid`` apps."""
    global _app_dirs_provider
    _app_dirs_provider = fn


def app_dirs() -> list[str]:
    """Return the registered app dir names (empty until a provider is registered)."""
    return list(_app_dirs_provider())


def resolve_roots(settings: Any, dirs: list[str]) -> list[Path]:
    """Return the walk roots: ``data_root`` plus each app dir directly under ``config_root``."""
    roots = [Path(os.path.realpath(settings.paths.data_root))]
    config = os.path.realpath(settings.paths.config_root)
    for name in dirs:
        if not name or name.startswith(".") or "/" in name or "\\" in name or "\0" in name:
            raise PathEscapeError(f"app dir {name!r} must be a plain name under config_root")
        real = os.path.realpath(os.path.join(config, name))
        if os.path.dirname(real) != config:
            raise PathEscapeError(f"app dir {name!r} resolves outside config_root")
        if os.path.isdir(real) and Path(real) not in roots:
            roots.append(Path(real))
    return roots


# -- the walk -----------------------------------------------------------------------------

_OPEN = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


class _Mounts:
    """Counts the mount points the walk pruned."""

    count = 0


def _walk(
    root: str, cross_mounts: bool, after: tuple[str, ...] | None, mounts: _Mounts
) -> Iterator[tuple[int, str, tuple[str, ...], os.stat_result]]:
    """Yield ``(dirfd, name, rel, lstat)`` in pre-order with sorted children.

    The root itself is not yielded. ``after`` skips every path at or before it; a subtree is
    pruned unless its directory is a prefix of ``after``. Symlinks are yielded as links and
    never entered; a directory is re-checked with ``samestat`` after it is opened.
    """
    try:
        fd = os.open(root, _OPEN)
    except FileNotFoundError:
        return  # the root vanished between resolve_roots and the walk
    try:
        yield from _walk_dir(fd, (), os.fstat(fd).st_dev, cross_mounts, after, mounts)
    finally:
        os.close(fd)


def _walk_dir(
    fd: int, rel: tuple[str, ...], dev: int, cross: bool, after: tuple[str, ...] | None,
    mounts: _Mounts,
) -> Iterator[tuple[int, str, tuple[str, ...], os.stat_result]]:  # fmt: skip
    try:
        names = sorted(os.listdir(fd))
    except FileNotFoundError:
        return
    for name in names:
        path = (*rel, name)
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        done = after is not None and path <= after
        if not done:
            yield fd, name, path, st
        if not stat.S_ISDIR(st.st_mode):
            continue
        if done and after[: len(path)] != path:
            continue
        if st.st_dev != dev and not cross:
            if not done:
                mounts.count += 1
            continue
        try:
            child = os.open(name, _OPEN, dir_fd=fd)
        except OSError as exc:  # swapped for a symlink (ELOOP/ENOTDIR) or vanished
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT):
                continue
            raise
        try:
            if os.path.samestat(st, os.fstat(child)):
                yield from _walk_dir(child, path, dev, cross, after, mounts)
        finally:
            os.close(child)


MANAGED_SECRET_MODE = 0o640  # hookctx ``write(..., secret=True)`` on the config root: root:<pgid> 0640


def managed_secret(st: os.stat_result, gid: int) -> bool:
    """Return whether ``st`` is a manager-rendered secret: a regular file ``0:<gid>``, mode ``0640``.

    The render sets that owner on purpose and resets it on every write, so it is neither
    counted nor chowned.
    """
    return (
        stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_gid == gid
        and stat.S_IMODE(st.st_mode) == MANAGED_SECRET_MODE
    )  # fmt: skip


def _wrong(st: os.stat_result, uid: int, gid: int) -> bool:
    return (st.st_uid != uid or st.st_gid != gid) and not managed_secret(st, gid)


def _check_cancel(cancel: CancelToken | None) -> None:
    if cancel is not None and cancel.cancelled:
        raise OwnershipCancelled("ownership pass cancelled")


# -- scan ---------------------------------------------------------------------------------


def scan(
    roots: list[Path], uid: int, gid: int, *, cross_mounts: bool = False,
    cancel: CancelToken | None = None, progress: Progress | None = None,
    budget: Budget | None = None, clock: Callable[[], float] = time.monotonic,
    include_root: bool = False, walk: bool = True,
) -> ScanReport:  # fmt: skip
    """Run the dry run: count entries with the wrong owner per root, sampling 20 paths.

    A hardlinked file is counted once per ``(st_dev, st_ino)``. Stops early, with
    ``truncated`` set, when ``budget`` runs out. ``include_root`` counts each root dir itself,
    as ``apply(include_root=True)`` chowns it; ``walk=False`` counts nothing below it.
    """
    report = ScanReport()
    start, seen_links, total = clock(), set(), 0
    tick = _Throttle(clock)
    for root in roots:
        rs = RootScan(str(root))
        report.roots.append(rs)
        mounts = _Mounts()
        if include_root and (st := _lstat_dir(str(root))) is not None:
            rs.entries += 1
            total += 1
            key = f"{st.st_uid}:{st.st_gid}"
            rs.owners[key] = rs.owners.get(key, 0) + 1
            if _wrong(st, uid, gid):
                rs.wrong += 1
                rs.samples.append(str(root))
        for _fd, _name, rel, st in _walk(str(root), cross_mounts, None, mounts) if walk else ():
            if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
                if (st.st_dev, st.st_ino) in seen_links:
                    continue
                seen_links.add((st.st_dev, st.st_ino))
            rs.entries += 1
            total += 1
            key = f"{st.st_uid}:{st.st_gid}"
            rs.owners[key] = rs.owners.get(key, 0) + 1
            if _wrong(st, uid, gid):
                rs.wrong += 1
                if stat.S_ISREG(st.st_mode):
                    rs.wrong_bytes += st.st_size
                if len(rs.samples) < SAMPLE_LIMIT:
                    rs.samples.append(os.path.join(str(root), *rel))
            if total % CANCEL_EVERY == 0:
                _check_cancel(cancel)
            if tick.due() and progress is not None:
                progress(total, None, str(root))
            if budget is not None and (
                total >= budget.entries or clock() - start >= budget.seconds
            ):
                report.truncated = True
                report.skipped_mounts += mounts.count
                return report
        report.skipped_mounts += mounts.count
    return report


def _lstat_dir(path: str) -> os.stat_result | None:
    """Return ``lstat(path)`` when it is a plain directory (never a symlink), else ``None``."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st if stat.S_ISDIR(st.st_mode) else None


class _Throttle:
    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock, self._last = clock, clock()

    def due(self) -> bool:
        now = self._clock()
        if now - self._last >= PROGRESS_INTERVAL:
            self._last = now
            return True
        return False


# -- apply --------------------------------------------------------------------------------


def _checkpoint_file(checkpoint_dir: Path, root: str) -> Path:
    return checkpoint_dir / f"{hashlib.sha256(root.encode()).hexdigest()[:16]}.json"


def _load_checkpoint(path: Path, root: str, uid: int, gid: int) -> tuple[str, ...] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        last = raw["last"]
        if raw["root"] == root and raw["uid"] == uid and raw["gid"] == gid and last:
            return tuple(str(p) for p in last)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _save_checkpoint(path: Path, root: str, uid: int, gid: int, last: tuple[str, ...]) -> None:
    doc = {"root": root, "uid": uid, "gid": gid, "last": list(last)}
    atomic_write(path, json.dumps(doc).encode("utf-8"), 0o600)


def apply(
    roots: list[Path], uid: int, gid: int, *, cross_mounts: bool = False,
    cancel: CancelToken | None = None, progress: Progress | None = None,
    checkpoint_dir: Path, chown: Chown | None = None, total_estimate: int | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_change: Callable[[str, int, int], None] | None = None, include_root: bool = False, walk: bool = True,
) -> ApplyReport:  # fmt: skip
    """Chown every wrong-owner entry under ``roots`` to ``uid:gid``; modes are untouched.

    ``include_root`` chowns each root dir itself as well (the walk never yields it); a symlinked
    root then raises ``PathEscapeError`` instead of being followed. ``walk=False`` touches nothing
    below a root: with ``include_root`` only the root dir itself (a config top dir).

    Resumable: a checkpoint for the same root and uid:gid skips everything at or before the
    last processed path. A symlink's own owner changes; its target and symlinked
    directories are never touched or entered. A second call chowns only what is still wrong.
    ``on_change(path, old_uid, old_gid)`` is called after each successful chown.

    Raises
    ------
    OwnershipCancelled
        The cancel token fired (checkpoint written).
    RootSquashError
        ``chown`` returned EPERM (checkpoint kept so the pass can resume).
    """
    do_chown = chown if chown is not None else os.chown
    report = ApplyReport()
    checkpoint_dir = Path(checkpoint_dir)
    checkpoint_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    tick = _Throttle(clock)
    for root_path in roots:
        root = str(root_path)
        report.roots.append(root)
        ckpt = _checkpoint_file(checkpoint_dir, root)
        after = _load_checkpoint(ckpt, root, uid, gid)
        mounts, last, since = _Mounts(), None, 0
        if include_root:
            _chown_root(do_chown, root, uid, gid, report, on_change)
        try:
            for fd, name, rel, st in _walk(root, cross_mounts, after, mounts) if walk else ():
                report.seen += 1
                since += 1
                if _wrong(st, uid, gid):
                    _chown_one(do_chown, fd, name, uid, gid, root, rel, report, on_change, st)
                last = rel
                if since % CANCEL_EVERY == 0:
                    _check_cancel(cancel)
                if since % CHECKPOINT_EVERY == 0:
                    _save_checkpoint(ckpt, root, uid, gid, last)
                if tick.due() and progress is not None:
                    progress(report.seen, total_estimate, root)
        except BaseException:
            if last is not None:
                _save_checkpoint(ckpt, root, uid, gid, last)
            raise
        report.skipped_mounts += mounts.count
        ckpt.unlink(missing_ok=True)
    return report


def _chown_root(
    do_chown: Chown, root: str, uid: int, gid: int, report: ApplyReport,
    on_change: Callable[[str, int, int], None] | None,
) -> None:  # fmt: skip
    """Chown ``root`` itself when its owner is wrong, never following a symlink."""
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PathEscapeError(f"{root} is not a plain directory; the pass never follows a symlinked root")
    report.seen += 1
    if not _wrong(st, uid, gid):
        return
    try:
        do_chown(root, uid, gid, follow_symlinks=False)
    except FileNotFoundError:
        report.vanished += 1
        return
    except OSError as exc:
        if exc.errno == errno.EPERM:
            raise RootSquashError(root) from exc
        raise OSError(exc.errno, f"chown failed at {root}: {exc.strerror}") from exc
    report.changed += 1
    if on_change is not None:
        on_change(root, st.st_uid, st.st_gid)


def _chown_one(
    do_chown: Chown, fd: int, name: str, uid: int, gid: int, root: str, rel: tuple[str, ...],
    report: ApplyReport, on_change: Callable[[str, int, int], None] | None = None, st: os.stat_result | None = None,
) -> None:  # fmt: skip
    try:
        do_chown(name, uid, gid, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        report.vanished += 1
        return
    except OSError as exc:
        path = os.path.join(root, *rel)
        if exc.errno == errno.EPERM:
            raise RootSquashError(path) from exc
        raise OSError(exc.errno, f"chown failed at {path}: {exc.strerror}") from exc
    report.changed += 1
    if on_change is not None and st is not None:
        on_change(os.path.join(root, *rel), st.st_uid, st.st_gid)
