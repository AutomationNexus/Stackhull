"""The switch transfer engine: copy a declared file map between config dirs, safely.

A recipe (``switch.from.<source>.files``) names files and dirs under the source app's retained config
dir and where each goes under the target's config dir. Nothing here executes a shell or follows a link:

* every component of ``src`` and ``dst`` is opened with ``O_NOFOLLOW`` relative to a pinned parent dir
  fd (path-based with an explicit lstat on a host without ``dir_fd``); a symlink, a socket or a fifo
  anywhere in either tree is refused, and ``..`` or an absolute path never parses;
* the owner is the target's, never the source's: the target main's explicit ``owner`` when set, else
  ``(0, 0)`` for a ``runs_as: image`` main, else the media ``(puid, pgid)`` (the rule of
  ``redeploy._prepare`` / ``lifecycle.ownership``); the ``rwx`` bits and mtime are copied
  exactly (never setuid/setgid/sticky, as ``core/safecopy.py``);
* every copied file is written under a temp name, then renamed into place, then lstat'd and re-hashed:
  a mismatch with the source raises :class:`TransferError`;
* a missing ``required`` entry raises before anything is written; a missing optional one is reported.

File contents are keys: they are never logged, only paths and sha256 digests.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.core import naming
from stackhull.core.safecopy import low_mode
from stackhull.lifecycle.ownership import owner_rule
from stackhull.lifecycle.redeploy import LifecycleError

_DIRF = getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_RDONLY
_USE_FD = os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and bool(getattr(os, "O_DIRECTORY", 0))
_CHUNK = 1 << 20
_MTIME_SLACK_NS = 2_000_000_000  # FAT rounds mtimes to 2 s; the sha256 is the real check
_DMODE = 0o775  # a dst parent dir this engine creates (the hookctx config-dir mode)
_NAME_MAX = 255  # bytes in one path component


class TransferError(LifecycleError):
    """The recipe cannot be applied safely, or a copied file does not match its source."""


@dataclass(frozen=True)
class TransferReport:
    """What a recipe did: ``carried`` and ``sha256`` are keyed by dst path, ``not_carried`` lists src paths."""

    carried: tuple[str, ...] = ()
    not_carried: tuple[str, ...] = ()
    sha256: dict[str, str] = field(default_factory=dict)


def target_owner(runs_as: str, puid: int, pgid: int, owner: str | None = None) -> tuple[int, int]:
    """Return the owner a target's config files get.

    Its explicit ``owner`` when set, else root for an ``image`` main, else the media ids. The rule of
    :func:`stackhull.lifecycle.ownership.owner_rule`.
    """
    return owner_rule(runs_as, owner, puid, pgid)


def _split(rel: Any) -> list[str]:
    if not isinstance(rel, str) or not rel or "\0" in rel or "\\" in rel or rel.startswith("/"):
        raise TransferError(f"transfer path {rel!r} is not a plain relative path")
    parts = rel.split("/")
    if any(p in ("", ".", "..") or (os.name != "posix" and ":" in p) for p in parts):
        raise TransferError(f"transfer path {rel!r} is not a plain relative path")
    return parts


def _refuse(name: str, exc: OSError) -> TransferError:
    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
        return TransferError(f"{name}: a symbolic link or non-directory is in the path")
    return TransferError(f"{name}: {exc.strerror or exc}")


class _Dir:
    """One directory pinned by fd (or by path where ``dir_fd`` is unsupported), never entered through a link."""

    def __init__(self, path: Path, fd: int | None, rel: tuple[str, ...] = (), journal: _Journal | None = None) -> None:
        self.path, self.fd, self.rel, self.journal = path, fd, rel, journal  # rel: the parts below the root

    @classmethod
    def root(cls, base: Path) -> _Dir:
        real = Path(os.path.realpath(base))  # the roots are the manager's own; only what is below is untrusted
        if not real.is_dir():
            raise TransferError(f"{base.name or base}: not a directory")
        return cls(real, os.open(real, _DIRF) if _USE_FD else None)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> _Dir:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def lstat(self, name: str) -> os.stat_result | None:
        try:
            if self.fd is not None:
                return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            return os.lstat(self.path / name)
        except FileNotFoundError:
            return None

    def names(self) -> list[str]:
        return sorted(os.listdir(self.fd if self.fd is not None else self.path))

    def sub(self, name: str, *, create: bool = False, owner: tuple[int, int] | None = None) -> _Dir:
        st = self.lstat(name)
        if st is None:
            if not create:
                raise FileNotFoundError(name)
            if self.fd is not None:
                os.mkdir(name, 0o700, dir_fd=self.fd)
            else:
                os.mkdir(self.path / name, 0o700)
            if self.journal is not None:
                self.journal.dirs.append((*self.rel, name))  # before anything else can fail on it
            child = self._open_dir(name)
            child.set_attrs(owner=owner, mode=_DMODE)
            return child
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise TransferError(f"{name}: a symbolic link or non-directory is in the path")
        return self._open_dir(name)

    def _open_dir(self, name: str) -> _Dir:
        rel = (*self.rel, name)
        if self.fd is None:
            return _Dir(self.path / name, None, rel, self.journal)
        try:
            return _Dir(self.path / name, os.open(name, _DIRF, dir_fd=self.fd), rel, self.journal)
        except OSError as exc:
            raise _refuse(name, exc) from None

    def set_attrs(self, *, owner: tuple[int, int] | None = None, mode: int | None = None,
                  times: tuple[int, int] | None = None) -> None:  # fmt: skip
        target: Any = self.fd if self.fd is not None else self.path
        if owner is not None:
            _chown(target, owner)
        if mode is not None:
            os.chmod(target, mode)
        if times is not None:
            os.utime(target, ns=times)

    def open_read(self, name: str) -> int:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(name, flags, dir_fd=self.fd) if self.fd is not None else os.open(self.path / name, flags)
        except OSError as exc:
            raise _refuse(name, exc) from None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise TransferError(f"{name}: not a regular file")
        return fd

    def open_new(self, name: str) -> int:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        if self.fd is not None:
            return os.open(name, flags, 0o600, dir_fd=self.fd)
        return os.open(self.path / name, flags, 0o600)

    def replace(self, tmp: str, name: str) -> None:
        if self.fd is not None:
            os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        else:
            os.replace(self.path / tmp, self.path / name)

    def unlink(self, name: str) -> None:
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
        else:
            os.unlink(self.path / name)

    def rmdir(self, name: str) -> None:
        if self.fd is not None:
            os.rmdir(name, dir_fd=self.fd)
        else:
            os.rmdir(self.path / name)

    def keep_aside(self, name: str, aside: str) -> None:
        """Keep the existing file ``name`` under ``aside``: a hard link (``name`` stays), else a rename."""
        try:
            if self.fd is not None:
                os.link(name, aside, src_dir_fd=self.fd, dst_dir_fd=self.fd, follow_symlinks=False)
            else:
                os.link(self.path / name, self.path / aside)
        except (OSError, NotImplementedError):
            self.replace(name, aside)  # no hard links here: the original moves, the journal moves it back


def _short_name() -> str:
    return f".{naming.TAG}-tx-{secrets.token_hex(8)}"


def _temp_name(dname: str) -> str:
    """Return a fresh temp name beside ``dname``; a fixed-length one when the long form would not fit."""
    name = f".{dname}.{naming.TAG}-transfer-{secrets.token_hex(4)}"
    return name if len(name.encode()) <= _NAME_MAX else _short_name()


@dataclass
class _Placed:
    """A dst file this call put in place: ``backup`` holds the original it replaced (None: it was created)."""

    dir: tuple[str, ...]
    name: str
    backup: str | None
    placed: bool = False


def _restore(d: _Dir, e: _Placed) -> None:
    """Put the original back over a placed copy (or into a name a rename-aside left empty)."""
    if e.placed or d.lstat(e.name) is None:
        d.replace(str(e.backup), e.name)


class _Journal:
    """What one recipe run changed in the target, so a failure can put it back through the pinned root fd."""

    def __init__(self) -> None:
        self.dirs: list[tuple[str, ...]] = []  # dirs this call created, in creation order
        self.temps: list[tuple[tuple[str, ...], str]] = []  # temp files this call created, not yet renamed
        self.files: list[_Placed] = []

    def rollback(self, root: _Dir) -> list[str]:
        """Undo everything, newest first, through ``root``; return the relative paths that could not be undone."""
        failed: list[str] = []

        def do(rel: tuple[str, ...], name: str | None, action: Any, *, missing_ok: bool = False) -> None:
            label = "/".join((*rel, *([name] if name else [])))
            try:
                parent = _walk_to(root, list(rel))
            except (OSError, TransferError):
                failed.append(label)
                return
            try:
                action(parent)
            except FileNotFoundError:
                if not missing_ok:
                    failed.append(label)
            except OSError:
                failed.append(label)
            finally:
                if parent is not root:
                    parent.close()

        for rel, name in reversed(self.temps):
            do(rel, name, lambda d, n=name: d.unlink(n), missing_ok=True)
        for e in reversed(self.files):
            if e.backup is not None:
                do(e.dir, e.name, lambda d, e=e: _restore(d, e))
                do(e.dir, e.backup, lambda d, e=e: d.unlink(e.backup), missing_ok=True)  # a hard-linked twin
            elif e.placed:
                do(e.dir, e.name, lambda d, e=e: d.unlink(e.name))
        for rel in reversed(self.dirs):
            do(rel[:-1], rel[-1], lambda d, rel=rel: d.rmdir(rel[-1]))
        return failed

    def commit(self, root: _Dir) -> list[str]:
        """Drop the backups; return the relative paths of any that could not be removed."""
        failed: list[str] = []
        for e in self.files:
            if e.backup is None:
                continue
            try:
                parent = _walk_to(root, list(e.dir))
            except (OSError, TransferError):
                failed.append("/".join((*e.dir, e.backup)))
                continue
            try:
                parent.unlink(e.backup)
            except FileNotFoundError:
                pass
            except OSError:
                failed.append("/".join((*e.dir, e.backup)))
            finally:
                if parent is not root:
                    parent.close()
        return failed


def _chown(target: Any, owner: tuple[int, int]) -> None:
    """Give an fd or path the target's owner; a host without chown (Windows) has nothing to give."""
    if not hasattr(os, "fchown"):
        return
    try:
        if isinstance(target, Path):
            os.chown(target, *owner)
        else:
            os.fchown(target, *owner)
    except OSError as exc:
        raise TransferError(f"cannot give the copy its owner {owner[0]}:{owner[1]}: {exc.strerror or exc}") from None


def _check_owner(st: os.stat_result, owner: tuple[int, int], key: str) -> None:
    if hasattr(os, "fchown") and (st.st_uid, st.st_gid) != owner:
        raise TransferError(f"{key}: the copy's owner is not {owner[0]}:{owner[1]}")


def _hash_fd(fd: int) -> str:
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _walk_to(base: _Dir, parts: list[str], *, create: bool = False, owner: tuple[int, int] | None = None) -> _Dir:
    """Return the pinned dir at ``parts`` below ``base`` (the caller closes it, never ``base``)."""
    cur = base
    try:
        for p in parts:
            nxt = cur.sub(p, create=create, owner=owner)
            if cur is not base:
                cur.close()
            cur = nxt
    except BaseException:
        if cur is not base:
            cur.close()
        raise
    return cur


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return a.st_size == b.st_size and abs(a.st_mtime_ns - b.st_mtime_ns) < _MTIME_SLACK_NS


def hash_files(root: Path, rels: Iterable[str]) -> dict[str, str]:
    """Return ``{rel: sha256}`` for the regular files under ``root``; a file that is absent is left out.

    Links are never followed (a link raises :class:`TransferError`). The switch row records these hashes
    and the post-gate check compares them: a key the target regenerated no longer matches.
    """
    out: dict[str, str] = {}
    with _Dir.root(root) as base:
        for rel in rels:
            parts = _split(rel)
            try:
                parent = _walk_to(base, parts[:-1])
            except FileNotFoundError:
                continue
            try:
                if parent.lstat(parts[-1]) is not None:
                    out[rel] = _hash_fd(parent.open_read(parts[-1]))
            finally:
                if parent is not base:
                    parent.close()
    return out


def _scan_tree(d: _Dir, label: str) -> None:
    """Refuse anything in a source tree that is not a plain file or dir."""
    for name in d.names():
        st = d.lstat(name)
        if st is None:
            continue
        if stat.S_ISDIR(st.st_mode):
            with d.sub(name) as child:
                _scan_tree(child, f"{label}/{name}")
        elif not stat.S_ISREG(st.st_mode):
            raise TransferError(f"{label}/{name}: a symbolic link or special file cannot be carried")


def _scan_dst(base: _Dir, parts: list[str], kind: str) -> None:
    """Read-only look at the dst chain: a link or a wrong-typed entry refuses before any write."""
    cur = base
    try:
        for i, p in enumerate(parts):
            st = cur.lstat(p)
            if st is None:
                return
            last = i == len(parts) - 1
            want_dir = not last or kind == "dir"
            if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode)):
                raise TransferError(f"{'/'.join(parts[: i + 1])}: a symbolic link or wrong type is at the destination")
            if last:
                return
            nxt = cur.sub(p)
            if cur is not base:
                cur.close()
            cur = nxt
    finally:
        if cur is not base:
            cur.close()


def _plan(files: tuple[Any, ...], src: _Dir, dst: _Dir) -> tuple[list[Any], list[str], list[str]]:
    """Validate every entry before anything is written: (present entries, missing optional, missing required)."""
    present: list[Any] = []
    optional: list[str] = []
    required: list[str] = []
    for f in files:
        sparts, dparts = _split(f.src), _split(f.dst)
        _scan_dst(dst, dparts, f.kind)
        st = None
        try:
            parent = _walk_to(src, sparts[:-1])
        except FileNotFoundError:
            parent = None
        if parent is not None:
            try:
                st = parent.lstat(sparts[-1])
                if st is not None:
                    if stat.S_ISLNK(st.st_mode):
                        raise TransferError(f"{f.src}: a symbolic link cannot be carried")
                    if f.kind == "dir":
                        if not stat.S_ISDIR(st.st_mode):
                            raise TransferError(f"{f.src}: expected a directory")
                        with parent.sub(sparts[-1]) as tree:
                            _scan_tree(tree, f.src)
                    elif not stat.S_ISREG(st.st_mode):
                        raise TransferError(f"{f.src}: expected a regular file")
            finally:
                if parent is not src:
                    parent.close()
        if st is not None:
            present.append(f)
        else:
            (required if f.required else optional).append(f.src)
    return present, optional, required


def _open_temp(dd: _Dir, dname: str, jr: _Journal) -> tuple[str, int]:
    """Create a fresh temp file beside ``dname`` (a stale one is left alone) and journal it."""
    for _ in range(16):
        tmp = _temp_name(dname)
        try:
            fout = dd.open_new(tmp)
        except FileExistsError:
            continue  # not ours: never touched, never removed; try another suffix
        jr.temps.append((dd.rel, tmp))
        return tmp, fout
    raise TransferError(f"{'/'.join((*dd.rel, dname))}: no free temp name")


def _copy_file(sd: _Dir, sname: str, dd: _Dir, dname: str, owner: tuple[int, int], jr: _Journal,
               sha: dict[str, str], key: str) -> None:  # fmt: skip
    before = sd.lstat(sname)
    if before is None or not stat.S_ISREG(before.st_mode):
        raise TransferError(f"{key}: the source changed while copying")
    cur = dd.lstat(dname)
    if cur is not None and not stat.S_ISREG(cur.st_mode):
        raise TransferError(f"{key}: a symbolic link or wrong type is at the destination")
    fin = sd.open_read(sname)
    h = hashlib.sha256()
    try:
        tmp, fout = _open_temp(dd, dname, jr)
    except BaseException:
        os.close(fin)
        raise
    try:
        try:
            with os.fdopen(fin, "rb") as r:
                fin = -1
                while chunk := r.read(_CHUNK):
                    h.update(chunk)
                    os.write(fout, chunk)
            _chown(fout, owner)
            by_fd = os.chmod in os.supports_fd and os.utime in os.supports_fd
            handle: Any = fout if by_fd else dd.path / tmp
            os.chmod(handle, low_mode(before.st_mode))
            os.utime(handle, ns=(before.st_atime_ns, before.st_mtime_ns))
            os.fsync(fout)
        finally:
            os.close(fout)
        entry = _Placed(dd.rel, dname, None)
        if cur is not None:  # an existing file: the original is kept aside until the recipe commits
            entry.backup = _short_name()
            dd.keep_aside(dname, entry.backup)
        jr.files.append(entry)
        dd.replace(tmp, dname)
        entry.placed = True
        jr.temps.remove((dd.rel, tmp))
    except BaseException:
        if fin >= 0:
            os.close(fin)
        raise
    after = sd.lstat(sname)
    if after is None or (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
        raise TransferError(f"{key}: the source changed while copying")
    got = dd.lstat(dname)
    if got is None or not stat.S_ISREG(got.st_mode) or low_mode(got.st_mode) != low_mode(before.st_mode):
        raise TransferError(f"{key}: the copy's type or mode does not match the source")
    _check_owner(got, owner, key)
    if not _same_file(before, got) or _hash_fd(dd.open_read(dname)) != h.hexdigest():
        raise TransferError(f"{key}: the copy does not match the source (sha256)")
    sha[key] = h.hexdigest()


def _copy_tree(sd: _Dir, dd: _Dir, owner: tuple[int, int], jr: _Journal, sha: dict[str, str],
               prefix: str) -> None:  # fmt: skip
    for name in sd.names():
        st = sd.lstat(name)
        if st is None:
            continue
        if stat.S_ISDIR(st.st_mode):
            with sd.sub(name) as s2, dd.sub(name, create=True, owner=owner) as d2:
                _copy_tree(s2, d2, owner, jr, sha, f"{prefix}/{name}")
                d2.set_attrs(owner=owner, mode=low_mode(st.st_mode), times=(st.st_atime_ns, st.st_mtime_ns))
        elif stat.S_ISREG(st.st_mode):
            _copy_file(sd, name, dd, name, owner, jr, sha, f"{prefix}/{name}")
        else:
            raise TransferError(f"{prefix}/{name}: a symbolic link or special file cannot be carried")


def _copy_one(f: Any, src: _Dir, dst: _Dir, owner: tuple[int, int], jr: _Journal, sha: dict[str, str]) -> None:
    sparts, dparts = _split(f.src), _split(f.dst)
    sp = _walk_to(src, sparts[:-1])
    try:
        dp = _walk_to(dst, dparts[:-1], create=True, owner=owner)
    except BaseException:
        if sp is not src:
            sp.close()
        raise
    try:
        if f.kind == "file":
            _copy_file(sp, sparts[-1], dp, dparts[-1], owner, jr, sha, f.dst)
        else:
            st = sp.lstat(sparts[-1])
            with sp.sub(sparts[-1]) as s2, dp.sub(dparts[-1], create=True, owner=owner) as d2:
                _copy_tree(s2, d2, owner, jr, sha, f.dst)
                d2.set_attrs(owner=owner, mode=low_mode(st.st_mode), times=(st.st_atime_ns, st.st_mtime_ns))
    finally:
        for d in (sp, dp):
            if d is not src and d is not dst:
                d.close()


def _failure(exc: BaseException) -> TransferError:
    """Return a :class:`TransferError` for whatever stopped the copy (an OS error or a too-deep tree), no contents."""
    if isinstance(exc, TransferError):
        return exc
    if isinstance(exc, RecursionError):
        return TransferError("a source tree is nested too deeply to carry")
    if isinstance(exc, OSError):
        return TransferError(f"transfer failed: {exc.strerror or type(exc).__name__}")
    return TransferError(f"transfer failed: {type(exc).__name__}")


def apply_recipe(ctx: Any, recipe: Any, *, source_root: Path, target_root: Path,
                 owner: tuple[int, int]) -> TransferReport:  # fmt: skip
    """Copy the recipe's files from ``source_root`` into ``target_root`` as ``owner``; return the report.

    ``recipe`` is a ``SwitchFrom`` (or any iterable of ``TransferFile``). The whole recipe is validated
    first: a missing required source, a link, a special file or a wrong-typed destination raises before
    a byte is written. A failure after that rolls back through the pinned target fd: files this call
    created are removed, files it replaced are restored, directories and temp files it created are removed;
    a step that cannot be undone is listed (relative paths only) in the :class:`TransferError`.
    Only paths and digests reach ``ctx.log``.
    """
    files = tuple(getattr(recipe, "files", recipe))
    carried: list[str] = []
    sha: dict[str, str] = {}
    jr = _Journal()
    with _Dir.root(source_root) as src, _Dir.root(target_root) as dst:
        dst.journal = jr
        try:
            present, optional, required = _plan(files, src, dst)
        except (OSError, RecursionError) as exc:
            raise _failure(exc) from None
        if required:
            raise TransferError("required source file(s) missing: " + ", ".join(required))
        try:
            for f in present:
                _copy_one(f, src, dst, owner, jr, sha)
                carried.append(f.dst)
                ctx.log(f"transfer: carried {f.dst}")
        except BaseException as exc:
            dirty = jr.rollback(dst)
            if not isinstance(exc, Exception):  # an interrupt: undone above, but never converted
                raise
            err = _failure(exc)
            if dirty:
                msg = f"{err}; the rollback could not undo: {', '.join(dirty)} (the target may be dirty)"
                raise TransferError(msg) from None
            if err is exc:
                raise
            raise err from None
        for rel in jr.commit(dst):
            ctx.log(f"transfer: could not remove the backup {rel}")
    for rel in optional:
        ctx.log(f"transfer: {rel} not present; not carried")
    return TransferReport(tuple(carried), tuple(optional), sha)
