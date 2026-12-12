"""The archiver (ARCH section 16): one directory to a gzip tar, shared with WP-25 and WP-40.

Symlinks are stored and never followed, also on the read side: on Linux every file is opened
``O_NOFOLLOW`` through dir fds opened the same way, and must still be the inode the walk saw (else it
is skipped and reported in ``refused``). Devices, FIFOs and sockets are skipped; entries on another
filesystem and anything under ``skip_roots`` (``data_root``) are left out and reported. SQLite files
are copied with the online backup API while the app runs (on Linux checked against the walk through
the same dir fds; a database that fails that check is archived with the app stopped instead), or
archived while the app is stopped.
Every archive goes through the ``_open_sink``/``_open_source`` seam: ``encrypt`` is explicit, so
backup sets can follow ``backups.encrypt`` while update snapshots pass ``False`` (ADR-014).
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import struct
import subprocess  # nosec B404 - the online copy's own interpreter, fixed argv
import sys
import tarfile
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from stackhull.core.mountinfo import MountTable, find_mount, parse_mountinfo, read_table

CHUNK = 1 << 20  # 1 MiB of plaintext per encrypted chunk
MAGIC = b"CSBK1\n"
SQLITE_HEADER = b"SQLite format 3\x00"
SIDE_SUFFIXES = ("-wal", "-shm", "-journal")
REMOTE_FS = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse", "fuseblk")
Stop = Callable[[], AbstractContextManager[None]]
# The read side never follows a link where the OS can promise it (Linux); elsewhere it opens by path.
SAFE_OPEN = hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_SWAPPED = {errno.ELOOP, errno.ENOTDIR, errno.ENXIO, errno.ESTALE}  # a link, a non-dir, a socket, another dir


class ArchiveError(Exception):
    """The archive could not be written; the message is short and holds no file content."""


class DecryptError(ArchiveError):
    """A chunk failed authentication: wrong key, reordering, truncation or tampering."""


class _Swapped(Exception):
    """A declared database (or its dir, or a side file) is not the file the walk saw."""


@dataclass(frozen=True)
class ArchiveResult:
    """What was written; ``methods`` maps each SQLite file to ``online``/``stop``/``plain``/``unsafe-copy``."""

    path: Path
    sha256: str
    size: int
    uncompressed: int
    files: int
    methods: dict[str, str] = field(default_factory=dict)
    quick_checks: dict[str, str] = field(default_factory=dict)
    skipped_mounts: tuple[str, ...] = ()
    stopped: bool = False
    refused: tuple[str, ...] = ()  # entries that became a link or another file after the walk
    skipped_links: tuple[str, ...] = ()  # symlinks left out: restore's filter refuses them (absolute or outside)


# -- the sink seam ----------------------------------------------------------------------------


class _HashFile(io.RawIOBase):
    """The file on disk, hashing and counting what is written (the sha256 is of the stored bytes)."""

    def __init__(self, path: Path) -> None:
        self._f = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0),
                                    0o600), "wb")  # fmt: skip
        self.hash, self.size = hashlib.sha256(), 0

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:  # type: ignore[override]
        self.hash.update(b)
        self._f.write(b)
        self.size += len(b)
        return len(b)

    def sync(self) -> None:
        self._f.flush()
        os.fsync(self._f.fileno())

    def close(self) -> None:
        if not self.closed:
            self._f.close()
        super().close()


def _frame_aad(index: int, last: bool) -> bytes:
    return struct.pack(">QB", index, 1 if last else 0)


class _EncWriter(io.RawIOBase):
    """AES-256-GCM in 1 MiB chunks; the chunk index and a last-chunk flag are the associated data."""

    def __init__(self, out: _HashFile, key: bytes) -> None:
        self._out, self._aes, self._buf, self._i = out, AESGCM(key), bytearray(), 0
        self._prefix = os.urandom(8)
        out.write(MAGIC + self._prefix)

    def writable(self) -> bool:
        return True

    def _chunk(self, data: bytes, last: bool) -> None:
        nonce = self._prefix + struct.pack(">I", self._i)
        ct = self._aes.encrypt(nonce, data, _frame_aad(self._i, last))
        self._out.write(struct.pack(">I", len(ct)) + ct)
        self._i += 1

    def write(self, b) -> int:  # type: ignore[override]
        self._buf += b
        while len(self._buf) > CHUNK:  # keep the tail: the last chunk is only known at close
            self._chunk(bytes(self._buf[:CHUNK]), False)
            del self._buf[:CHUNK]
        return len(b)

    def close(self) -> None:
        if not self.closed:
            self._chunk(bytes(self._buf), True)
            self._buf.clear()
        super().close()


class _DecReader(io.RawIOBase):
    """Read back what ``_EncWriter`` wrote; any change to the stream raises ``DecryptError``."""

    def __init__(self, f: BinaryIO, key: bytes) -> None:
        self._f, self._aes, self._i, self._done = f, AESGCM(key), 0, False
        self._buf, self._pos = memoryview(b""), 0  # the current chunk and how much of it was served
        head = f.read(len(MAGIC) + 8)
        if len(head) != len(MAGIC) + 8 or not head.startswith(MAGIC):
            raise DecryptError("not an encrypted backup archive")
        self._prefix = head[len(MAGIC):]

    def readable(self) -> bool:
        return True

    def _next(self) -> bytes:
        head = self._f.read(4)
        if len(head) != 4:
            raise DecryptError("archive is truncated")
        ct = self._f.read(struct.unpack(">I", head)[0])
        last = self._at_eof()
        nonce = self._prefix + struct.pack(">I", self._i)
        try:
            data = self._aes.decrypt(nonce, ct, _frame_aad(self._i, last))
        except InvalidTag:
            raise DecryptError("decryption failed: wrong key, or the archive was changed") from None
        self._i += 1
        self._done = last
        return data

    def _at_eof(self) -> bool:
        pos = self._f.tell()
        eof = not self._f.read(1)
        self._f.seek(pos)
        return eof

    def readinto(self, b) -> int:  # type: ignore[override]
        while self._pos == len(self._buf) and not self._done:
            self._buf, self._pos = memoryview(self._next()), 0
        n = min(len(b), len(self._buf) - self._pos)
        b[:n] = self._buf[self._pos:self._pos + n]
        self._pos += n
        return n

    def close(self) -> None:
        self._f.close()
        super().close()


class _Sink(io.RawIOBase):
    """What ``_open_sink`` returns: write the tar here, then ``finish()`` for sha256 and size."""

    def __init__(self, path: Path, encrypt: bool, key: bytes | None) -> None:
        self._raw = _HashFile(path)
        self._top: io.RawIOBase = self._raw
        if encrypt:
            if key is None or len(key) != 32:
                self._raw.close()
                raise ArchiveError("encryption needs a 32-byte key")
            self._top = _EncWriter(self._raw, key)

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:  # type: ignore[override]
        return self._top.write(b)

    def finish(self) -> tuple[str, int]:
        """Flush the last chunk, fsync and close; return the sha256 and size of the stored bytes."""
        if self._top is not self._raw:
            self._top.close()
        self._raw.sync()
        self._raw.close()
        super().close()
        return self._raw.hash.hexdigest(), self._raw.size

    def close(self) -> None:
        if not self.closed:
            self._raw.close()
        super().close()


def _open_sink(path: Path, *, encrypt: bool, key: bytes | None = None) -> _Sink:
    """Open ``path`` (0600) for writing; ``encrypt`` is explicit, the key is 32 bytes."""
    return _Sink(path, encrypt, key)


def _open_source(path: Path, *, encrypt: bool, key: bytes | None = None) -> BinaryIO:
    """Open an archive for reading (``tarfile`` mode ``r|gz``); the pair of ``_open_sink``."""
    f = open(path, "rb")  # noqa: SIM115 - the caller owns it
    if not encrypt:
        return f
    if key is None or len(key) != 32:
        f.close()
        raise ArchiveError("encryption needs a 32-byte key")
    return io.BufferedReader(_DecReader(f, key))  # type: ignore[return-value]


# -- globs and the walk -----------------------------------------------------------------------


def glob_re(pattern: str) -> re.Pattern[str]:
    """Compile an anchored glob: ``*`` within one segment, ``**`` across segments, ``x/**`` also ``x``."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == len(pattern):
            out.append("(?:/.*)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def _matches(regexes: Sequence[re.Pattern[str]], rel: str) -> bool:
    return any(r.fullmatch(rel) for r in regexes)


def _device(st: os.stat_result) -> int:
    return st.st_dev


def _mountinfo_text(path: str = "/proc/self/mountinfo") -> str | None:
    """Read the mount table for :func:`on_remote_fs`; bad bytes are replaced, absent answers None."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def on_remote_fs(path: Path, mountinfo: str | None = None) -> bool:
    """Return whether ``path`` lies on NFS, CIFS or FUSE (file locks are unreliable there).

    Parsing and the path-boundary match live in ``core.mountinfo`` (WP-64); the remote-type policy
    stays here because it is this caller's contract.
    """
    if mountinfo is None:
        table = read_table(_mountinfo_text)
    else:
        table = MountTable(records=parse_mountinfo(mountinfo))
    record = find_mount(table.records, Path(os.path.realpath(path)).as_posix())
    if record is None:
        return False
    return record.fstype in REMOTE_FS or record.fstype.startswith("fuse.")


@dataclass
class _Entry:
    rel: str
    abs: str
    st: os.stat_result


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _base(glob_base: str) -> str:
    """Return ``glob_base`` as a prefix for the globs (``""`` or ``"a/b/"``)."""
    b = glob_base.replace("\\", "/").strip("/")
    return f"{b}/" if b else ""


def base_excluded(excludes: Sequence[str], glob_base: str) -> bool:
    """Return whether ``glob_base`` itself, or a dir above it, is excluded: then nothing under it is stored."""
    rx = [glob_re(g) for g in excludes]
    parts = [p for p in glob_base.replace("\\", "/").split("/") if p]
    return any(_matches(rx, "/".join(parts[: i + 1])) for i in range(len(parts)))


def _entries(src: Path, rx: Sequence[re.Pattern[str]], roots: Sequence[str], base: str,
             skipped: list[str], specials: list[int]) -> Iterator[_Entry]:  # fmt: skip
    """Yield what ``archive_dir`` stores under ``src`` (dirs before their content); globs match ``base + rel``."""
    top = os.lstat(src)

    def visit(directory: str, rel_dir: str) -> Iterator[_Entry]:
        try:
            with os.scandir(directory) as it:
                children = sorted(it, key=lambda e: e.name)
        except FileNotFoundError:  # a running app removed it after its parent was listed
            return
        for e in children:
            rel = f"{rel_dir}{e.name}"
            if _matches(rx, base + rel):
                continue
            try:
                st = os.lstat(e.path)  # DirEntry.stat() has no st_dev on Windows
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(st.st_mode):
                if _device(st) != _device(top) or any(_under(os.path.realpath(e.path), r) for r in roots):
                    skipped.append(rel)
                    continue
                yield _Entry(rel, e.path, st)
                yield from visit(e.path, rel + "/")
            elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                yield _Entry(rel, e.path, st)
            else:
                specials[0] += 1

    yield from visit(str(src), "")


def _walk(src: Path, excludes: Sequence[str], skip_roots: Sequence[Path], glob_base: str = "",
          ) -> tuple[list[_Entry], list[str], int]:  # fmt: skip
    """Return the entries to archive (dirs before their content), skipped mounts and a skip count.

    ``glob_base`` is ``src``'s path below the root the globs are written against (WP-129: the v1 snapshot
    archives ``<App>/library`` with globs relative to ``<App>``); ``""`` means ``src`` is that root.
    """
    rx = [glob_re(g) for g in excludes]
    roots = [os.path.realpath(r) for r in skip_roots]
    skipped: list[str] = []
    specials = [0]
    if base_excluded(excludes, glob_base):
        return [], skipped, 0
    entries = list(_entries(Path(src), rx, roots, _base(glob_base), skipped, specials))
    return entries, skipped, specials[0]


def _links_inside(src: Path, entries: list[_Entry],
                  say: Callable[[str], None]) -> tuple[list[_Entry], list[str]]:  # fmt: skip
    """Drop symlinks a restore would refuse: an absolute target, or one that resolves outside ``src``.

    ``tarfile``'s extract filter rejects both, so a stored one fails the whole restore at the moment
    it is needed. Leaving it out of the archive keeps the set restorable; each is reported.
    """
    root = os.path.realpath(src)
    kept: list[_Entry] = []
    skipped: list[str] = []
    for e in entries:
        link_out = False
        if stat.S_ISLNK(e.st.st_mode):
            try:
                link = os.readlink(e.abs)
            except OSError:  # no longer a link since the walk: `_write` stores or refuses it
                kept.append(e)
                continue
            link_out = os.path.isabs(link) or not _under(
                os.path.realpath(os.path.join(os.path.dirname(e.abs), link)), root)
        if link_out:
            say(f"warning: {e.rel} is a link a restore would refuse; left out of the archive")
            skipped.append(e.rel)
            continue
        kept.append(e)
    return kept, skipped


def estimate(src: Path, excludes: Sequence[str] = (), glob_base: str = "") -> int:
    """Return the uncompressed size of what ``archive_dir`` would store (an upper bound)."""
    entries, _, _ = _walk(Path(src), excludes, (), glob_base)
    return sum(e.st.st_size for e in entries if stat.S_ISREG(e.st.st_mode))


def measure(src: Path, excludes: Sequence[str] = (), glob_base: str = "", *, deadline: float | None = None,
            clock: Callable[[], float] | None = None) -> tuple[int, bool]:  # fmt: skip
    """Return ``(bytes, cut)``: ``estimate`` without holding the entry list, stopped at ``deadline``.

    ``cut`` is True when the deadline (on ``clock``) ended the walk, so the bytes are a lower bound.
    A missing ``src`` measures 0.
    """
    if not os.path.isdir(src) or base_excluded(excludes, glob_base):
        return 0, False
    rx = [glob_re(g) for g in excludes]
    total = 0
    for i, e in enumerate(_entries(Path(src), rx, (), _base(glob_base), [], [0])):
        if stat.S_ISREG(e.st.st_mode):
            total += e.st.st_size
        if deadline is not None and clock is not None and i % 256 == 0 and clock() >= deadline:
            return total, True
    return total, False


# -- SQLite -----------------------------------------------------------------------------------


def _is_sqlite(path: str, size: int) -> bool:
    if size < 512:
        return False
    try:  # a file swapped for a link or a FIFO since the walk is neither followed nor waited on
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            return f.read(16) == SQLITE_HEADER
    except OSError:
        return False


def online_copy(source: str, dest: str) -> bool:
    """Copy a database with the online backup API and run ``quick_check`` on the copy.

    Returns False when the source stays busy or the copy fails the check (the caller then stops
    the app). The source is opened ``query_only`` with a 10 s busy timeout.
    """
    try:
        src = sqlite3.connect(source, timeout=10)
        try:
            src.execute("PRAGMA query_only=1")
            dst = sqlite3.connect(dest)
            try:
                src.backup(dst, pages=-1)
                ok = dst.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            finally:
                dst.close()
        finally:
            src.close()
    except sqlite3.Error:
        return False
    return ok


def _guard_side_files(db_path: str, log: Callable[[str], None], dir_fd: int | None = None) -> None:
    """Make sure -wal/-shm/-journal created by our read belong to the database file's owner.

    With ``dir_fd`` (Linux) ``db_path`` is a name in that checked dir and no link is followed.
    """
    if not hasattr(os, "lchown"):
        return
    def look(p: str) -> os.stat_result:
        return os.lstat(p) if dir_fd is None else os.stat(p, dir_fd=dir_fd, follow_symlinks=False)
    try:
        st = look(db_path)
    except FileNotFoundError:
        return
    for suffix in SIDE_SUFFIXES:
        side = db_path + suffix
        try:
            s = look(side)
        except OSError:
            continue
        if (s.st_uid, s.st_gid) != (st.st_uid, st.st_gid):
            if dir_fd is None:
                os.lchown(side, st.st_uid, st.st_gid)
            else:
                os.chown(side, st.st_uid, st.st_gid, dir_fd=dir_fd, follow_symlinks=False)
            log(f"warning: {os.path.basename(side)} was created with another owner; restored")


# The Linux online copy runs in a fresh interpreter (``-I``, stdlib only) that holds no fd but the
# pinned dir's, so every regular file it has open while the source is open is one SQLite opened for
# this copy (WP-106 N-5, N-6). argv: dir fd, name, stage dest, URI, dev, ino. Prints one JSON line.
_CHILD = r"""
import json, os, sqlite3, stat, sys

PFD, NAME, DEST, URI = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
WANT = (int(sys.argv[5]), int(sys.argv[6]))
NAMES = [NAME] + [NAME + s for s in ("-wal", "-shm", "-journal")]
STAGE = os.path.realpath(os.path.dirname(DEST)) + os.sep


def pinned():
    out = {}
    for n in NAMES:
        try:
            st = os.stat(n, dir_fd=PFD, follow_symlinks=False)
        except FileNotFoundError:
            continue
        out[n] = (st.st_dev, st.st_ino) if stat.S_ISREG(st.st_mode) else None
    return out


def files():
    out = []
    for n in os.listdir("/proc/self/fd"):
        try:
            p, st = os.readlink("/proc/self/fd/" + n), os.stat("/proc/self/fd/" + n)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            out.append((p, (st.st_dev, st.st_ino)))
    return out


def same(first):
    now = pinned()
    ours = {i for i in (*first.values(), *now.values()) if i is not None}
    ids = [i for p, i in files() if not p.startswith(STAGE)]
    return now.get(NAME) == WANT and WANT in ids and all(i in ours for i in ids)


def main():
    first = pinned()
    if first.get(NAME) != WANT:
        return {"result": "swapped"}
    try:
        src = sqlite3.connect(URI, timeout=10, uri=True)
        try:
            src.execute("PRAGMA query_only=1")
            dst = sqlite3.connect(DEST)
            try:
                src.backup(dst, pages=-1)
                if not same(first):
                    return {"result": "swapped"}
                return {"result": "ok", "quick_check": dst.execute("PRAGMA quick_check").fetchone()[0]}
            finally:
                dst.close()
        finally:
            src.close()
    except sqlite3.Error:
        return {"result": "failed"}
"""
_CHILD_HOOK = ""  # tests only: code run in the child before main(); set in-process, never from config or env


def _child_timeout(size: int) -> float:
    """Allow the 10 s busy timeout, a minute of margin and a second per 16 MiB; past it the app is stopped."""
    return 70 + size / (16 << 20)


def _spawn_copy(pfd: int, name: str, dest: str, want: tuple[int, int], size: int) -> dict[str, str]:
    """Run ``_CHILD`` with only ``pfd`` inherited; a timeout, a crash or bad output is ``failed``."""
    script = f"{_CHILD}\n{_CHILD_HOOK}\nprint(json.dumps(main()))\n"
    uri = f"file:/proc/self/fd/{pfd}/{quote(name)}?mode=ro"
    argv = [sys.executable, "-I", "-c", script, str(pfd), name, dest, uri, str(want[0]), str(want[1])]
    try:
        out = subprocess.run(argv, pass_fds=(pfd,), stdin=subprocess.DEVNULL, capture_output=True,  # noqa: S603 # nosec B603
                             text=True, timeout=_child_timeout(size), check=False)  # fmt: skip
        res = json.loads(out.stdout.strip().rpartition("\n")[2])
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return {"result": "failed"}
    return res if isinstance(res, dict) else {"result": "failed"}


def _pinned_copy(dirs: _Dirs, e: _Entry, dest: str, say: Callable[[str], None]) -> bool:
    """Copy a database online on Linux in a spawned child, checked through the walk-checked dir fd.

    SQLite opens by path: it resolves ``/proc/self/fd/N`` to the dir's current path and ignores a
    ``nofollow`` URI parameter, so the path only narrows the race. The check is by inode only, as the
    app can rename and hard-link its own files: the database must be the walked inode before and
    after the copy and, while the child's source is open, every regular file the child has open
    outside the stage must be an inode the pinned dir held under the database's or a side file's
    name before or after the copy, the walked inode among them. A host file can never pass, and the
    child inherits no other fd (SQLite cannot reuse one; another thread's files are not seen).
    Raises ``_Swapped`` otherwise; False (copy failed: the caller stops the app) when the database
    is gone, the copy fails ``quick_check`` or the child fails or times out.
    """
    parent, _, name = e.rel.rpartition("/")
    want = (e.st.st_dev, e.st.st_ino)
    try:
        pfd = dirs.fd(parent)
    except FileNotFoundError:
        return False
    except OSError as err:
        if err.errno not in _SWAPPED:
            raise
        raise _Swapped(e.rel) from None

    def ident() -> tuple[int, int] | None:
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        return (st.st_dev, st.st_ino) if stat.S_ISREG(st.st_mode) else (-1, -1)

    first = ident()
    if first is None:
        return False
    if first != want:
        raise _Swapped(e.rel)
    try:
        res = _spawn_copy(pfd, name, dest, want, e.st.st_size)
    finally:
        _guard_side_files(name, say, pfd)
    if res.get("result") == "swapped" or ident() != want:
        raise _Swapped(e.rel)
    return res.get("result") == "ok" and res.get("quick_check") == "ok"


class _Exact(io.RawIOBase):
    """Read exactly ``size`` bytes: a file that shrank after ``fstat`` is padded with NULs.

    A live config dir changes while it is archived (a log rotates); ``tarfile`` would abort the
    whole archive on a short read, so the entry is padded instead (as GNU tar does) and reported.
    """

    def __init__(self, f: BinaryIO, size: int) -> None:
        self._f, self._left, self.padded = f, size, 0

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:  # type: ignore[override]
        n = self._left if n < 0 else min(n, self._left)
        data = self._f.read(n)
        if len(data) < n:
            self.padded += n - len(data)
            data += bytes(n - len(data))
        self._left -= n
        return data


# -- the archive ------------------------------------------------------------------------------


def archive_dir(
    src: Path, dest: Path, *, excludes: Sequence[str] = (), sqlite_globs: Sequence[str] = (),
    stop: Stop | None = None, force_stop: bool = False, encrypt: bool = False,
    key: bytes | None = None, skip_roots: Sequence[Path] = (), label: str = "",
    log: Callable[[str], None] | None = None, mountinfo: str | None = None,
    staging: Path | None = None, glob_base: str = "",
) -> ArchiveResult:  # fmt: skip
    """Write ``src`` to the gzip tar ``dest``; return its sha256, size and the SQLite methods.

    ``stop`` is a callable returning a context manager that brings the app down for the
    ``with`` body and back up afterwards (health gate included); without it nothing is stopped:
    declared databases use the online copy or a plain copy, undeclared ones are flagged
    ``unsafe-copy``. ``force_stop`` is ``snapshot.stop``. The archive is built in ``<dest>.tmp`` and
    renamed, so a crash leaves only the ``.tmp``. ``staging`` is a 0700 dir for online copies.
    ``glob_base`` is ``src``'s path below the root ``excludes`` and ``sqlite_globs`` are written against.
    """
    src, dest = Path(src), Path(dest)
    say = log or (lambda _m: None)
    if any(_under(os.path.realpath(src), os.path.realpath(r)) for r in skip_roots):
        raise ArchiveError("refusing to archive a directory under the media root")
    top = os.lstat(src)
    if SAFE_OPEN and stat.S_ISLNK(top.st_mode):
        raise ArchiveError("refusing to archive a symlinked directory")
    entries, skipped, _ = _walk(src, excludes, skip_roots, glob_base)
    entries, skipped_links = _links_inside(src, entries, say)
    seen = {"": top} | {e.rel: e.st for e in entries if stat.S_ISDIR(e.st.st_mode)}
    rx, pre = [glob_re(g) for g in sqlite_globs], _base(glob_base)
    declared = {e.rel for e in entries if stat.S_ISREG(e.st.st_mode) and _matches(rx, pre + e.rel)}
    undeclared = {e.rel for e in entries if stat.S_ISREG(e.st.st_mode) and e.rel not in declared
                  and not e.rel.endswith(SIDE_SUFFIXES) and _is_sqlite(e.abs, e.st.st_size)}  # fmt: skip
    for rel in sorted(undeclared):
        say(f"warning: undeclared SQLite file {rel}; declare it in snapshot.sqlite")
    need_stop = force_stop or bool(undeclared) or on_remote_fs(src, mountinfo)
    methods: dict[str, str] = {}
    checks: dict[str, str] = {}
    copies: dict[str, str] = {}  # rel -> online copy
    stage = Path(tempfile.mkdtemp(prefix=".cs-stage-", dir=staging or dest.parent))
    os.chmod(stage, 0o700)
    stopped = False
    dirs: _Dirs | None = None
    try:
        if declared and not need_stop:
            byrel = {e.rel: e for e in entries}
            dirs = _Dirs(src, seen) if SAFE_OPEN else None
            for rel in sorted(declared):
                tmp = str(stage / f"{len(copies)}.db")
                abs_ = os.path.join(src, *rel.split("/"))
                try:
                    if dirs is not None:
                        ok = _pinned_copy(dirs, byrel[rel], tmp, say)
                    else:
                        ok = online_copy(abs_, tmp)
                        _guard_side_files(abs_, say)
                except _Swapped:  # the stop path reads it through the checked dir fds, or refuses it
                    say(f"warning: {rel} is not the file the walk saw; stopping the app instead")
                    need_stop = True
                    Path(tmp).unlink(missing_ok=True)
                    break
                if ok:
                    copies[rel], methods[rel], checks[rel] = tmp, "online", "ok"
                else:
                    say(f"warning: online copy of {rel} failed; stopping the app instead")
                    need_stop = True
                    Path(tmp).unlink(missing_ok=True)
                    break
            if need_stop:
                copies.clear()
        ctx: AbstractContextManager[None] = contextlib.nullcontext()
        if need_stop and stop is not None:
            ctx, stopped = stop(), True
        for rel in declared - copies.keys():
            methods[rel] = "stop" if stopped else "plain"
            checks[rel] = "skipped"
        for rel in undeclared:
            methods[rel], checks[rel] = ("stop" if stopped else "unsafe-copy"), "skipped"
        with ctx:
            sha, size, raw, count, refused = _write(src, dest, entries, copies, encrypt, key, say, seen)
        for rel in sorted(methods):
            say(f"sqlite {label} {rel}: method={methods[rel]} quick_check={checks[rel]}")
    finally:
        if dirs is not None:
            dirs.close()
        shutil.rmtree(stage, ignore_errors=True)
    return ArchiveResult(dest, sha, size, raw, count, methods, checks, tuple(skipped), stopped, tuple(refused),
                         tuple(skipped_links))  # fmt: skip


class _Dirs:
    """Dir fds from the archive root down; each component is opened ``O_NOFOLLOW`` and checked."""

    def __init__(self, src: Path, seen: dict[str, os.stat_result]) -> None:
        """Open the root ``O_NOFOLLOW``; a link or another dir than ``seen[""]`` is an ``ArchiveError``."""
        self._seen = seen
        try:
            fd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
        except OSError as err:
            if err.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ArchiveError("refusing to archive a symlinked directory") from None
            raise
        st, want = os.fstat(fd), seen.get("")
        if want is not None and (st.st_dev, st.st_ino) != (want.st_dev, want.st_ino):
            os.close(fd)
            raise ArchiveError("the directory to archive was replaced while archiving")
        self._stack = [("", fd)]

    def fd(self, rel_dir: str) -> int:
        """Return the fd of ``rel_dir``; raise ``OSError`` when a component was swapped."""
        while self._stack[-1][0] and not f"{rel_dir}/".startswith(f"{self._stack[-1][0]}/"):
            os.close(self._stack.pop()[1])
        rest = rel_dir[len(self._stack[-1][0]):].lstrip("/")
        for name in rest.split("/") if rest else ():
            top = self._stack[-1][0]
            rel = f"{top}/{name}" if top else name
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW, dir_fd=self._stack[-1][1])
            st, want = os.fstat(fd), self._seen.get(rel)
            if want is None or (st.st_dev, st.st_ino) != (want.st_dev, want.st_ino):
                os.close(fd)
                raise OSError(errno.ESTALE, "not the walked dir", rel)
            self._stack.append((rel, fd))
        return self._stack[-1][1]

    def close(self) -> None:
        while self._stack:
            os.close(self._stack.pop()[1])


def _open_entry(tf: tarfile.TarFile, dirs: _Dirs, e: _Entry,
                ) -> tuple[BinaryIO | None, tarfile.TarInfo | None]:  # fmt: skip
    """Open a walked entry without following a link; ``(None, None)`` when it is not what the walk saw.

    A regular file is opened ``O_NOFOLLOW | O_NONBLOCK`` (a FIFO never blocks) relative to its
    parent's fd and must be the walked inode. A dir or a symlink is read by path once its parents
    check out and must keep its type; only its metadata or link text is read.
    """
    parent, _, name = e.rel.rpartition("/")
    try:
        pfd = dirs.fd(parent)
        if not stat.S_ISREG(e.st.st_mode):
            info = tf.gettarinfo(e.abs, arcname=e.rel)
            same = info.isdir() == stat.S_ISDIR(e.st.st_mode) and info.issym() == stat.S_ISLNK(e.st.st_mode)
            return None, (info if same else None)
        fd = os.open(name, os.O_RDONLY | _NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK, dir_fd=pfd)
    except OSError as err:
        if isinstance(err, FileNotFoundError) or err.errno not in _SWAPPED:
            raise
        return None, None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (e.st.st_dev, e.st.st_ino):
        os.close(fd)
        return None, None
    os.set_blocking(fd, True)
    f = open(fd, "rb")  # noqa: SIM115 - the caller closes it
    info = tf.gettarinfo(arcname=e.rel, fileobj=f)  # fstat: the same fields the lstat gave
    if not info.isreg():  # a hard link to an entry already stored
        f.close()
        return None, info
    return f, info


def _write(src: Path, dest: Path, entries: list[_Entry], copies: dict[str, str],
           encrypt: bool, key: bytes | None, say: Callable[[str], None],
           seen: dict[str, os.stat_result] | None = None,
           ) -> tuple[str, int, int, int, list[str]]:  # fmt: skip
    """Build ``<dest>.tmp`` from the entries, fsync it and rename it to ``dest``.

    An entry that vanished since the walk is skipped and one that shrank is padded; one that became
    a link or another file is skipped and returned. All are reported, so a live app that rotates a
    log never fails its backup.
    """
    tmp = dest.with_name(dest.name + ".tmp")
    sink = _open_sink(tmp, encrypt=encrypt, key=key)
    raw = count = 0
    refused: list[str] = []
    side = {f"{rel}{s}" for rel in copies for s in SIDE_SUFFIXES}  # the live files stay out
    dirs: _Dirs | None = None
    try:
        if SAFE_OPEN:
            dirs = _Dirs(src, seen or {e.rel: e.st for e in entries if stat.S_ISDIR(e.st.st_mode)})
        with tarfile.open(fileobj=sink, mode="w|gz", format=tarfile.PAX_FORMAT, compresslevel=6) as tf:
            for e in entries:
                if e.rel in side:
                    continue
                path = copies.get(e.rel, e.abs)
                try:
                    if dirs is not None and e.rel not in copies:  # an online copy is our own staged file
                        f, info = _open_entry(tf, dirs, e)
                    else:
                        info = tf.gettarinfo(path, arcname=e.rel)
                        f = open(path, "rb") if info.isreg() else None  # noqa: SIM115 - closed below
                except FileNotFoundError:
                    say(f"warning: {e.rel} was removed while archiving; skipped")
                    continue
                if info is None:
                    refused.append(e.rel)
                    say(f"warning: {e.rel} became a link or another file while archiving; skipped")
                    continue
                info.uid, info.gid, info.uname, info.gname = e.st.st_uid, e.st.st_gid, "", ""
                info.mode = stat.S_IMODE(e.st.st_mode)
                if f is not None:
                    with f:
                        info.size = os.fstat(f.fileno()).st_size
                        body = _Exact(f, info.size)
                        tf.addfile(info, body)
                    if body.padded:
                        say(f"warning: {e.rel} shrank by {body.padded} bytes while archiving; padded")
                    raw += info.size
                    count += 1
                else:
                    tf.addfile(info)
                    count += not info.isdir()
        sha, size = sink.finish()
    except BaseException:
        sink.close()
        raise
    finally:
        if dirs is not None:
            dirs.close()
    os.replace(tmp, dest)
    return sha, size, raw, count, refused

