"""The shared data tree and per-app config dirs.

Notes
-----
Every directory created here is chmod-ed explicitly: the CLI and the daemon run with umask
0077, so the mode given to ``mkdir`` is not what lands on disk. The setgid bit is never set.
An existing layout directory is never chowned, and its mode changes in one case only: it already has the
``puid:pgid`` owner and its mode is a strict subset of ``0775`` (a v1 tree's ``0755``), so it is raised to
``0775`` through a no-follow descriptor. Every other mismatch is only reported.

A path declared ``required_external`` is never created and nothing is created beneath
it while its mount is absent: both entry points consult the bounded mount table first and refuse
the whole operation. A ``managed`` root keeps the legacy behaviour exactly.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.core.mountinfo import (
    MOUNTINFO,
    MountObservation,
    MountRequirement,
    MountTable,
    observe,
    read_table,
)
from stackhull.storage.ownership import Chown, PathEscapeError

DIR_MODE = 0o775
_SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}")
TOP_DIRS = ("torrents", "media", "cross-seeds")  # what the preflight proves share a device; usenet/ rides along
USENET_DIRS = ("complete", "incomplete")  # usenet/<these>: SABnzbd's finished and in-progress downloads
REQUIRED = "required_external"
MOUNT_KEYS = ("config_root", "data_root", "backup_target")
_MOUNT_ACTION = (
    "mount the declared filesystem there before running this command; StackHull never "
    "creates or mounts it"
)


class MountUnavailableError(RuntimeError):
    """A ``required_external`` path is not mounted, so nothing beneath it may be created."""


@dataclass(frozen=True)
class DeclaredMount:
    """One settings path and the mount requirement declared for it."""

    key: str
    path: str
    requirement: MountRequirement


def declared_mounts(paths: Any) -> tuple[DeclaredMount, ...]:
    """Return every declared mount in a stable order: config, data, then the backup target.

    ``paths`` is a :class:`~stackhull.core.settings.PathsSettings`; a legacy object without
    ``mounts`` (or with an empty mapping) simply declares nothing.
    """
    mounts = getattr(paths, "mounts", None) or {}
    out = []
    for key in MOUNT_KEYS:
        requirement = mounts.get(key)
        value = getattr(paths, key, None)
        if requirement is not None and value is not None:
            out.append(DeclaredMount(key, str(value), requirement))
    return tuple(out)


def mount_problem(declared: DeclaredMount, observation: MountObservation) -> str:
    """Return the operator-facing refusal: the path, what the table shows, and the action to take."""
    return (
        f"{declared.key} {declared.path} is declared "
        f"{declared.requirement.policy} but {observation.detail}; {_MOUNT_ACTION}"
    )


def read_host_mount_table() -> MountTable:
    """Read ``/proc/self/mountinfo`` once through the bounded reader; unreadable is not fatal."""
    try:
        text = Path(MOUNTINFO).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return MountTable(records=(), available=False)
    return read_table(lambda _path: text)


def require_mounted(
    declared: Iterable[DeclaredMount], *, table: MountTable | None = None
) -> None:
    """Raise :class:`MountUnavailableError` for the first ``required_external`` mount not matched.

    The mount table is the only source: the declared path is never stat-ed, realpath-ed
    or read, so an absent or hung external filesystem can never be mistaken for a mounted one.
    """
    required = [d for d in declared if d.requirement.policy == REQUIRED]
    if not required:
        return
    table = read_host_mount_table() if table is None else table
    for declared_mount in required:
        observation = observe(declared_mount.path, declared_mount.requirement, table, resolve=False)
        if not observation.ok:
            raise MountUnavailableError(mount_problem(declared_mount, observation))


def require_mounts(
    settings: Any, keys: Iterable[str] = MOUNT_KEYS, *, table: MountTable | None = None
) -> None:
    """Refuse creation beneath any ``required_external`` path among ``settings``' ``keys``."""
    paths = getattr(settings, "paths", settings)
    wanted = set(keys)
    require_mounted((d for d in declared_mounts(paths) if d.key in wanted), table=table)


def validate_segment(name: str) -> str:
    """Return ``name`` if it is one safe path segment, else raise ``ValueError``.

    Accepts ``[A-Za-z0-9._-]{1,64}`` and rejects ``.``, ``..`` and anything starting with ``.``.
    """
    if not isinstance(name, str) or not _SEGMENT.fullmatch(name):
        raise ValueError(f"{name!r} is not a valid category or library name")
    return name


@dataclass
class LayoutReport:
    """What ``create_layout`` did."""

    created: list[str] = field(default_factory=list)
    existing: list[str] = field(default_factory=list)
    mode_fixed: list[dict[str, Any]] = field(default_factory=list)
    mismatched: list[dict[str, Any]] = field(default_factory=list)
    data_root: dict[str, Any] = field(default_factory=dict)
    config_root: dict[str, Any] = field(default_factory=dict)


def _mkdir(path: str, mode: int, owner: tuple[int, int] | None, chown: Chown | None) -> None:
    os.mkdir(path, mode)
    os.chmod(path, mode)
    if owner is not None:
        (chown or os.chown)(path, owner[0], owner[1], follow_symlinks=False)


def _ensure_root(
    path: str, owner: tuple[int, int] | None, chown: Chown | None, mode: int = DIR_MODE
) -> bool:
    """Create ``path`` (parents ``root:root 0755``, the leaf ``owner`` and ``mode``) if absent."""
    missing = []
    probe = path
    while not os.path.lexists(probe):
        missing.append(probe)
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    for p in reversed(missing):
        leaf = p == path
        _mkdir(p, mode if leaf else 0o755, owner if leaf else None, chown)
    return bool(missing)


def _facts(path: str, created: bool) -> dict[str, Any]:
    st = os.stat(path)
    return {"path": path, "created": created, "uid": st.st_uid, "gid": st.st_gid,
            "mode": stat.S_IMODE(st.st_mode)}  # fmt: skip


def _ensure_child(
    parent: str, name: str, owner: tuple[int, int], chown: Chown | None, report: LayoutReport
) -> str:  # fmt: skip
    path = os.path.join(parent, name)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        _mkdir(path, DIR_MODE, owner, chown)
        report.created.append(path)
        return path
    if not stat.S_ISDIR(st.st_mode):  # a symlink or a file where a directory belongs
        raise PathEscapeError(f"{path} is not a plain directory")
    report.existing.append(path)
    mode = stat.S_IMODE(st.st_mode)
    owned = (st.st_uid, st.st_gid) == owner
    if owned and mode != DIR_MODE and not mode & ~DIR_MODE and _raise_mode(path, st):
        report.mode_fixed.append({"path": path, "mode": mode})
    elif not owned or mode != DIR_MODE:
        report.mismatched.append({"path": path, "uid": st.st_uid, "gid": st.st_gid,
                                  "mode": mode})  # fmt: skip
    return path


def _raise_mode(path: str, st: os.stat_result) -> bool:
    """Set ``DIR_MODE`` on the directory ``st`` describes; ``False`` (left as it is) when unsafe or refused.

    The chmod goes through a no-follow descriptor whose inode must be the one ``lstat`` saw, so a path swapped
    for a link in between is never followed. A refused chmod (an NFS export that squashes root) is not an error:
    the caller reports the directory as before. Windows has no descriptor walk and is never a deploy host.
    """
    if not hasattr(os, "O_NOFOLLOW"):
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            return False
        os.fchmod(fd, DIR_MODE)
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def create_layout(
    settings: Any, *, chown: Chown | None = None, mount_table: MountTable | None = None
) -> LayoutReport:
    """Create the data tree from ``media.categories`` and ``media.libraries``; idempotent.

    ``torrents/<category>/``, ``media/<library>/``, ``cross-seeds/`` and ``usenet/{complete,incomplete}/`` (SABnzbd's
    two folders) are created ``puid:pgid 0775``. ``data_root`` and ``config_root`` are created when absent and
    otherwise left alone. An existing layout directory with the right owner and a mode below ``0775`` is
    raised to ``0775`` and listed in ``mode_fixed``; any other owner or mode is listed in ``mismatched``
    and never changed.

    Raises
    ------
    PathEscapeError
        A layout path exists as a symlink or file.
    MountUnavailableError
        ``config_root`` or ``data_root`` is declared ``required_external`` and its mount is not
        present and identity-matching; nothing is created anywhere.
    """
    media = settings.media
    categories = [validate_segment(c) for c in media.categories]
    libraries = [validate_segment(x) for x in media.libraries]
    require_mounts(settings, ("config_root", "data_root"), table=mount_table)
    owner = (media.puid, media.pgid)
    report = LayoutReport()
    config = os.path.realpath(settings.paths.config_root)
    data = os.path.realpath(settings.paths.data_root)
    report.config_root = _facts(config, _ensure_root(config, None, None, 0o755))
    created_data = _ensure_root(data, owner, chown)
    report.data_root = _facts(data, created_data)
    for top, children in (("torrents", categories), ("media", libraries), ("cross-seeds", []),
                          ("usenet", list(USENET_DIRS))):  # fmt: skip
        parent = _ensure_child(data, top, owner, chown, report)
        for child in children:
            _ensure_child(parent, child, owner, chown, report)
    return report


def ensure_data_dir(
    data_root: str, name: str, owner: tuple[int, int] | None, *, chown: Chown | None = None
) -> bool:  # fmt: skip
    """Create ``data_root/<name>`` ``owner`` 0775 when it is absent; return whether it was created.

    ``owner=None`` leaves the new directory to the caller's own uid (a daemon that is not root).

    ``data_root`` itself is never created (an absent one means its mount is missing), and an
    existing directory is never changed. On POSIX the new directory is made and then chmod-ed and
    chown-ed through a no-follow descriptor, so a path swapped for a link cannot redirect either.

    Raises
    ------
    FileNotFoundError
        ``data_root`` is not a directory.
    PathEscapeError
        A link or a file is where the directory belongs.
    """
    root = os.path.realpath(data_root)
    if not os.path.isdir(root):
        raise FileNotFoundError(2, "the data root is not a directory", data_root)
    name = validate_segment(name)
    path = os.path.join(root, name)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not hasattr(os, "O_NOFOLLOW"):  # Windows: no descriptor walk, and nothing to chown
            _mkdir(path, DIR_MODE, owner, chown)
            return True
        pfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.mkdir(name, DIR_MODE, dir_fd=pfd)
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
        finally:
            os.close(pfd)
        try:
            os.fchmod(fd, DIR_MODE)
            if owner is not None:
                (chown or os.chown)(fd, owner[0], owner[1])
        finally:
            os.close(fd)
        return True
    if not stat.S_ISDIR(st.st_mode):
        raise PathEscapeError(f"{path} is not a plain directory")
    return False


def ensure_app_config_dirs(
    dirs: list[str],
    uid: int,
    gid: int,
    *,
    config_root: str | Path,
    chown: Chown | None = None,
    mounts: Mapping[str, MountRequirement] | None = None,
    mount_table: MountTable | None = None,
) -> list[str]:
    """Create the missing directories from ``config_root`` down to each bind source.

    Managed-only: pass the render result's manager-owned config sources, never an
    ``options.mount_sources`` override. An override is an existing operator-owned path outside
    this tree, which the manager never creates, chmods or chowns.

    Each missing directory is ``uid:gid 0775``; existing ones are never touched. Returns the
    directories created.

    ``mounts`` is the settings' mount declaration mapping. When it declares ``config_root`` as
    ``required_external`` and that mount is not present and identity-matching, nothing is created..
    A caller that passes no ``mounts`` keeps the legacy behaviour.

    Raises
    ------
    PathEscapeError
        A path is not under ``config_root`` or crosses a symlink.
    MountUnavailableError
        ``config_root`` is declared ``required_external`` and its mount is unavailable.
    """
    requirement = (mounts or {}).get("config_root")
    if requirement is not None:
        require_mounted(
            [DeclaredMount("config_root", str(config_root), requirement)], table=mount_table
        )
    real_root = os.path.realpath(config_root)
    _ensure_root(real_root, None, None, 0o755)
    created: list[str] = []
    for raw in dirs:
        path = os.path.normpath(raw)
        if not os.path.isabs(path):
            raise PathEscapeError(f"{raw!r} is not an absolute path")
        for base in (real_root, os.path.normpath(str(config_root))):
            rel = os.path.relpath(path, base) if _within(path, base) else None
            if rel is not None:
                break
        else:
            raise PathEscapeError(f"{raw!r} is outside config_root")
        current = real_root
        for part in Path(rel).parts:
            current = os.path.join(current, part)
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                _mkdir(current, DIR_MODE, (uid, gid), chown)
                created.append(current)
                continue
            if not stat.S_ISDIR(st.st_mode):
                raise PathEscapeError(f"{current} is not a plain directory")
    return created


def nested_bind_stubs(binds: Iterable[tuple[str, str]], managed: Iterable[str]) -> list[str]:
    """Return the mountpoint stubs of binds nested inside another bind.

    ``binds`` are ``(host source, container target)`` pairs of one container. For a bind whose
    target sits inside another bind's target (the closest one), Docker creates the mountpoint
    inside that parent's source as ``root:root 0755``. The stub is
    ``<parent source>/<relative target>``, returned only when the parent source is in
    ``managed``, so ``ensure_app_config_dirs`` pre-creates it as ``uid:gid`` instead.
    """
    pairs = [(posixpath.normpath(s), posixpath.normpath(t)) for s, t in binds]
    owned = {posixpath.normpath(p) for p in managed}
    stubs: list[str] = []
    for _, target in pairs:
        parents = [(t, s) for s, t in pairs if t != target and (t == "/" or target.startswith(t + "/"))]
        if not parents:
            continue
        ptarget, psource = max(parents)
        if psource in owned:
            stubs.append(posixpath.join(psource, posixpath.relpath(target, ptarget)))
    return sorted(set(stubs))


def _within(path: str, base: str) -> bool:
    try:
        return path != base and os.path.commonpath([path, base]) == base
    except ValueError:  # different drives
        return False
