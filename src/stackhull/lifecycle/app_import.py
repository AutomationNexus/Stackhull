"""Seed an app's config dir from a tar before its first start.

The tar sits in ``<state dir>/imports/`` (0700; the CLI copies it there). The file is opened once (``O_NOFOLLOW``, a
regular file) and that one descriptor serves the check pass and the write pass. Every member is checked before one
file is written: regular files and directories only, no absolute or ``..`` name, no control character in a name,
no duplicate, the total size and the member count under a cap, the disk big enough, the target dir empty; GNU long
name and pax headers over 1 MiB are refused before ``tarfile`` allocates them. The same checks run again while the
files are written. Files are written by this module (never by ``tarfile``'s own extraction): created exclusively
with ``O_NOFOLLOW``, owned by the app's runtime user, files masked to ``mode & 0750`` and dirs to 0750 (the owner
execute bit stays, setuid/setgid/sticky never). Member contents and names are never logged: only counts and sizes.
The tar is deleted only once the install deployed and was healthy (``finish``); a failed install removes the
imported files again (``discard``) and keeps the tar.
"""

from __future__ import annotations

import os
import posixpath
import shutil
import stat
import tarfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from stackhull.core import naming
from stackhull.core.paths import ensure_dir
from stackhull.lifecycle import records, switch_paths
from stackhull.lifecycle.ownership import config_owner
from stackhull.lifecycle.redeploy import LifecycleError

SUFFIXES = (".tar.gz", ".tar")
DEFAULT_MAX_BYTES = 20 << 30
MAX_MEMBERS = 200_000
DISK_MARGIN = 64 << 20
MAX_ENV = naming.env("IMPORT_MAX_BYTES")
_CHUNK = 1 << 20
CHOWN: Callable[..., None] = getattr(os, "chown", lambda *a: None)  # tests replace it (no root needed)


@dataclass(frozen=True)
class Summary:
    """What a checked tar holds."""

    files: int
    dirs: int
    bytes: int


def max_bytes() -> int:
    """Return the size cap: ``CS_IMPORT_MAX_BYTES`` when it is a positive integer, else 20 GiB."""
    try:
        v = int(os.environ.get(MAX_ENV, ""))
    except ValueError:
        return DEFAULT_MAX_BYTES
    return v if v > 0 else DEFAULT_MAX_BYTES


def imports_dir(state_root: Path) -> Path:
    """Return ``<state dir>/imports``, created 0700."""
    return ensure_dir(Path(state_root) / "imports")


def resolve_file(state_root: Path, value: str) -> Path:
    """Return the tar ``value`` names (a path, or a bare name) inside the imports dir; ``LifecycleError`` otherwise."""
    base = Path(os.path.realpath(imports_dir(state_root)))
    raw = Path(value)
    path = Path(os.path.realpath(raw if raw.is_absolute() else base / raw))
    if base not in path.parents:
        raise LifecycleError(f"the import file must be inside {base}")
    if not path.is_file():
        raise LifecycleError(f"the import file {path.name} does not exist")
    if not path.name.endswith(SUFFIXES):
        raise LifecycleError("the import file must be a .tar or .tar.gz")
    return path


def target_dir(rt: Any, app_id: str) -> Path:
    """Return the dir the app's first ``config`` mount maps (main container first)."""
    app = records.get_app(rt.db, app_id)
    mounts = switch_paths.config_mounts(rt.registry.get(app_id), rt.settings.paths.config_root,
                                        app.options if app else None)
    if not mounts:
        raise LifecycleError(f"{app_id} has no config mount to import into")
    return mounts[0][2]


def owner_of(rt: Any, app_id: str) -> tuple[int, int]:
    """Return the runtime ``(uid, gid)`` the app's files belong to (as ``redeploy`` creates its dirs)."""
    return config_owner(rt.registry.get(app_id), rt.settings)


def check_target(target: Path) -> None:
    """Refuse a target that is a link, not a dir, or already holds a file (no silent overwrite)."""
    if target.is_symlink():
        raise LifecycleError(f"{target} is a symlink; refusing to import into it")
    if target.exists():
        if not target.is_dir():
            raise LifecycleError(f"{target} is not a directory")
        if any(target.iterdir()):
            raise LifecycleError(f"{target} already holds files; refusing to overwrite them")


HEADER_LIMIT = 1 << 20  # a GNU long name/link or pax header larger than this is refused unread


class _SafeInfo(tarfile.TarInfo):
    """A ``TarInfo`` that refuses an oversized extended header before ``tarfile`` reads (and allocates) it."""

    def _proc_gnulong(self, tarfile):  # the stdlib's own private hook
        self._cap()
        return super()._proc_gnulong(tarfile)

    def _proc_pax(self, tarfile):
        self._cap()
        return super()._proc_pax(tarfile)

    def _cap(self) -> None:
        if self.size > HEADER_LIMIT:
            raise LifecycleError("the archive holds an oversized header")


def _bad(path: Path) -> LifecycleError:
    return LifecycleError(f"{path.name} is not a readable tar archive")


def _opened(path: Path) -> BinaryIO:
    """Open ``path`` once: no symlink, a regular file (checked on the descriptor, not the name)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise _bad(path) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _bad(path)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _tar(path: Path, fobj: BinaryIO) -> tarfile.TarFile:
    """Start a pass over the already open file (``tarfile`` leaves ``fobj`` open)."""
    fobj.seek(0)
    try:
        return tarfile.open(fileobj=fobj, mode="r:gz" if path.name.endswith(".gz") else "r:",
                            tarinfo=_SafeInfo)  # noqa: SIM115 - closed by the caller's with
    except (tarfile.TarError, OSError, EOFError, zlib.error):
        raise _bad(path) from None


def _printable(name: str) -> bool:
    return not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in name)


def _member(m: tarfile.TarInfo) -> str | None:
    """Return the normalised name of a safe member (``None`` for the root dir entry); refuse anything else."""
    name = m.name
    if not name or "\\" in name:
        raise LifecycleError("the archive holds a member with an unusable name")
    if not _printable(name):
        raise LifecycleError(f"the archive holds a member name with a control character: {name!r}")
    if name.startswith("/"):
        raise LifecycleError(f"the archive holds an absolute path: {name!r}")
    if ".." in name.split("/"):
        raise LifecycleError(f"the archive holds a path with '..': {name!r}")
    if m.issparse() or not (m.isreg() or m.isdir()):
        kind = ("a symlink" if m.issym() else "a hardlink" if m.islnk() else "a device" if m.isdev()
                else "a FIFO" if m.isfifo() else "a sparse file" if m.issparse() else "a special entry")  # fmt: skip
        raise LifecycleError(f"the archive holds {kind}: {name!r}; only files and directories are allowed")
    norm = posixpath.normpath(name)
    if norm == ".":
        if m.isdir():
            return None
        raise LifecycleError("the archive holds a file named '.'")
    if norm.startswith("../") or norm.startswith("/"):
        raise LifecycleError(f"the archive holds a path outside the target: {name!r}")
    return norm


class _Walk:
    """The member checks, shared by the check pass and the write pass (so the second read cannot differ)."""

    def __init__(self, cap: int, members: int) -> None:
        self.cap, self.members = cap, members
        self.files: set[str] = set()
        self.dirs: set[str] = set()
        self.total = self.count = 0

    def check(self, m: tarfile.TarInfo) -> str | None:
        self.count += 1
        if self.count > self.members:
            raise LifecycleError(f"the archive holds more than {self.members} members")
        if (norm := _member(m)) is None:
            return None
        for d in [*_parents(norm), *([norm] if m.isdir() else [])]:
            if d in self.files:
                raise LifecycleError(f"the archive holds {d!r} as both a file and a directory")
            self.dirs.add(d)
        if m.isdir():
            return norm
        if norm in self.files:
            raise LifecycleError(f"the archive holds {norm!r} twice")
        if norm in self.dirs:
            raise LifecycleError(f"the archive holds {norm!r} as both a file and a directory")
        self.files.add(norm)
        self.total += m.size
        if self.total > self.cap:
            raise LifecycleError(f"the archive is larger than the cap of {self.cap} bytes ({MAX_ENV})")
        return norm

    def summary(self) -> Summary:
        return Summary(len(self.files), len(self.dirs), self.total)


def _free_space(target: Path) -> int:
    probe = target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return shutil.disk_usage(probe).free


def _validate(path: Path, fobj: BinaryIO, target: Path, cap: int, members: int) -> Summary:
    check_target(target)
    walk = _Walk(cap, members)
    with _tar(path, fobj) as tf:
        try:
            for m in tf:
                walk.check(m)
        except (tarfile.TarError, OSError, EOFError, zlib.error):
            raise _bad(path) from None
    if (free := _free_space(target)) < walk.total + DISK_MARGIN:
        raise LifecycleError(f"not enough free disk space for the import ({walk.total} bytes needed, {free} free)")
    return walk.summary()


def validate(path: Path, target: Path, *, cap: int | None = None, members: int = MAX_MEMBERS) -> Summary:
    """Check the whole archive and the target before anything is written; return what it holds."""
    with _opened(path) as fobj:
        return _validate(path, fobj, target, max_bytes() if cap is None else cap, members)


def _parents(norm: str) -> list[str]:
    parts = norm.split("/")[:-1]
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


def _make_dir(path: Path, owner: tuple[int, int], chown: Callable[..., None]) -> None:
    if not path.exists():
        os.mkdir(path, 0o750)
        chown(path, *owner)


def clear(target: Path) -> None:
    """Remove everything inside ``target`` (it was empty before the import), keeping the dir itself."""
    if not target.is_dir() or target.is_symlink():
        return
    for child in target.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
        else:
            child.unlink(missing_ok=True)


def extract(path: Path, target: Path, owner: tuple[int, int], *, cap: int | None = None,
            chown: Callable[..., None] | None = None, members: int = MAX_MEMBERS) -> Summary:  # fmt: skip
    """Validate, then write the archive into the empty ``target`` (one open file, two passes).

    What was written is removed again when it fails.
    """
    chown = chown or CHOWN
    cap = max_bytes() if cap is None else cap
    with _opened(path) as fobj:
        _validate(path, fobj, target, cap, members)
        target.mkdir(parents=True, exist_ok=True)
        modes: list[tuple[Path, int]] = []
        walk = _Walk(cap, members)
        try:
            with _tar(path, fobj) as tf:
                for m in tf:
                    if (norm := walk.check(m)) is None:
                        continue
                    dest = target.joinpath(*norm.split("/"))
                    for parent in _parents(norm):
                        _make_dir(target.joinpath(*parent.split("/")), owner, chown)
                    if m.isdir():
                        _make_dir(dest, owner, chown)
                        modes.append((dest, 0o750))
                        continue
                    _write_file(tf, m, dest, owner, chown)
            for d, mode in sorted(modes, key=lambda x: len(x[0].parts), reverse=True):
                os.chmod(d, mode)
        except (tarfile.TarError, EOFError, zlib.error):
            clear(target)
            raise _bad(path) from None
        except BaseException:
            clear(target)
            raise
    return walk.summary()


def _write_file(tf: tarfile.TarFile, m: tarfile.TarInfo, dest: Path, owner: tuple[int, int],
                chown: Callable[..., None]) -> None:  # fmt: skip
    src = tf.extractfile(m)
    if src is None:
        raise LifecycleError("the archive could not be read")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(dest, flags, 0o600)
    with os.fdopen(fd, "wb") as out:
        left = m.size
        while left > 0:
            chunk = src.read(min(_CHUNK, left))
            if not chunk:
                raise LifecycleError("the archive ended early")
            out.write(chunk)
            left -= len(chunk)
    chown(dest, *owner)
    os.chmod(dest, stat.S_IMODE(m.mode) & 0o750)  # owner execute stays; setuid, setgid and sticky never


def _layout(rt: Any, app_id: str, owner: tuple[int, int], chown: Callable[..., None]) -> Path:
    """Run the gates a redeploy runs for the config dir, create it as a redeploy would, and return it."""
    from stackhull.lifecycle import redeploy
    from stackhull.storage.layout import MountUnavailableError, ensure_app_config_dirs, require_mounted

    m = rt.registry.get(app_id)
    app = records.get_app(rt.db, app_id)
    options = app.options if app else None
    mounts = switch_paths.config_mounts(m, rt.settings.paths.config_root, options)
    if not mounts:
        raise LifecycleError(f"{app_id} has no config mount to import into")
    key, mount, source = mounts[0]
    if ((options or {}).get("mount_sources") or {}).get(f"{key}:{mount.target}"):
        raise LifecycleError(f"{app_id} keeps this config dir at an operator path (mount_sources); "
                             "import is for the managed config dir only")  # fmt: skip
    paths = rt.settings.paths
    try:
        if binds := redeploy.app_declared_mounts(m, options, paths):
            require_mounted(binds, table=redeploy._mount_table(rt))
        ensure_app_config_dirs([str(source)], *owner, config_root=paths.config_root, chown=chown,
                               mounts=getattr(paths, "mounts", None) or {})  # fmt: skip
    except MountUnavailableError as exc:
        raise LifecycleError(f"{app_id}: {exc}") from None
    return source


def import_into(ctx: Any, app_id: str, path: Path, *, chown: Callable[..., None] | None = None) -> Summary:
    """Run the install step: extract ``path`` into the app's config dir; on failure keep it and name it.

    The tar stays until the install is healthy (``finish``).
    """
    rt = ctx.runtime
    ctx.step("import")
    owner = owner_of(rt, app_id)
    try:
        target = _layout(rt, app_id, owner, chown or CHOWN)
        summary = extract(path, target, owner, chown=chown)
    except Exception as exc:
        raise LifecycleError(f"import failed: {exc}; the import file is kept at {path}") from exc
    ctx.log(f"imported {summary.files} files and {summary.dirs} directories ({summary.bytes} bytes) into the config dir")
    return summary


def discard(rt: Any, app_id: str) -> None:
    """Remove the imported files again (the target was empty before) so a retry starts clean."""
    clear(target_dir(rt, app_id))


def finish(path: Path) -> None:
    """Delete the import tar once the install deployed and was healthy."""
    path.unlink(missing_ok=True)
