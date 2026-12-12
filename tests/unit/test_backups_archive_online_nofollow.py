"""The online SQLite copy never follows a link swapped in after the walk.

The race is simulated at seams, never by timing: ``archive._walk`` is wrapped so the tree changes
after the walk and before the copy, ``archive._spawn_copy`` so it changes after the copy's own
pre-check, and code run in the copy's child process (``archive._CHILD_HOOK``, a module constant only
these tests set, in-process) wraps the child's ``sqlite3.connect`` so the tree changes while SQLite
opens the database, or replaces the child's view of its open files. A database the online copy
refuses is archived with the app stopped instead, through the same checked dir fds (refused there
too while it is still swapped).
"""

from __future__ import annotations

import contextlib
import gzip
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import textwrap
from pathlib import Path

import pytest

from stackhull.backups import archive
from stackhull.backups.archive import ArchiveError, archive_dir

SECRET = "host-secret-row-must-not-be-archived"
STOP = "warning: app.db is not the file the walk saw; stopping the app instead"


def wal_db(path: Path, marker: str, rows: int = 40) -> sqlite3.Connection:
    """Create a WAL database whose rows all stay in the -wal (no checkpoint); the caller closes it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("CREATE TABLE t (v TEXT)")
    c.executemany("INSERT INTO t VALUES (?)", [(f"{marker}-{i}",) for i in range(rows)])
    return c


def all_bytes(path: Path) -> bytes:
    return gzip.decompress(path.read_bytes())


def members(path: Path) -> set[str]:
    with tarfile.open(path) as tf:
        return {m.name for m in tf.getmembers()}


class Stopper:
    def __init__(self) -> None:
        self.events: list[str] = []

    def __call__(self):
        @contextlib.contextmanager
        def ctx():
            self.events.append("stop")
            yield

        return ctx()


def after_walk(monkeypatch, change) -> None:
    real = archive._walk

    def walk_then_change(*a, **kw):
        out = real(*a, **kw)
        change()
        return out

    monkeypatch.setattr(archive, "_walk", walk_then_change)


def in_child(monkeypatch, code: str, **values) -> None:
    """Run ``code`` in the copy's child just before its ``main()``; ``values`` are bound as literals."""
    head = "".join(f"{k} = {v!r}\n" for k, v in values.items())
    monkeypatch.setattr(archive, "_CHILD_HOOK", head + textwrap.dedent(code))


FLIP = """
_real_connect = sqlite3.connect
_done = []
def _flip(database, *a, **kw):  # app.db is a link to TARGET only while SQLite opens the source
    if _done or database == DEST:
        return _real_connect(database, *a, **kw)
    _done.append(1)
    os.rename(SRC + "/app.db", SRC + "/app.db.orig")
    os.symlink(TARGET, SRC + "/app.db")
    try:
        return _real_connect(database, *a, **kw)
    finally:
        os.unlink(SRC + "/app.db")
        os.rename(SRC + "/app.db.orig", SRC + "/app.db")
        open(MARK, "w").close()
sqlite3.connect = _flip
"""


def flip_while_sqlite_opens(monkeypatch, src: Path, target: Path, mark: Path) -> None:
    in_child(monkeypatch, FLIP, SRC=str(src), TARGET=str(target), MARK=str(mark))


AFTER_OPEN = """
_real_connect = sqlite3.connect
def _after(database, *a, **kw):  # ACTION runs once SQLite opened the source
    con = _real_connect(database, *a, **kw)
    if database != DEST and not os.path.exists(MARK):
        open(MARK, "w").close()
        exec(ACTION)
    return con
sqlite3.connect = _after
"""


@pytest.fixture
def host(tmp_path):
    """A host database outside the app dir (think ``cs.db``), named like the app's own."""
    c = wal_db(tmp_path / "host" / "app.db", SECRET)
    yield tmp_path / "host"
    c.close()


def run(src: Path, dest: Path, globs: list[str]):
    lines: list[str] = []
    stopper = Stopper()
    res = archive_dir(src, dest, sqlite_globs=globs, stop=stopper, label="x", log=lines.append)
    return res, stopper, lines


def stopped(res, stopper) -> bool:
    return stopper.events == ["stop"] and res.methods == {"app.db": "stop"}  # fell back to the stop path


def online(res, stopper) -> bool:
    return stopper.events == [] and res.methods == {"app.db": "online"} and res.quick_checks == {"app.db": "ok"}


def parent_files() -> dict[str, tuple[str, tuple[int, int]]]:
    out = {}
    for n in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            st = os.stat(f"/proc/self/fd/{n}")
            if stat.S_ISREG(st.st_mode):
                out[n] = (os.readlink(f"/proc/self/fd/{n}"), (st.st_dev, st.st_ino))
    return out


@pytest.mark.linux
def test_a_declared_db_swapped_for_a_symlink_after_the_walk_is_not_copied(tmp_path, monkeypatch, host):
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    (src / "keep").write_bytes(b"k")

    def swap():
        (src / "app.db").unlink()
        os.symlink(host / "app.db", src / "app.db")

    after_walk(monkeypatch, swap)
    res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert SECRET.encode() not in all_bytes(res.path)
    assert res.refused == ("app.db",) and members(res.path) == {"keep"}  # the stop path refuses it too
    assert stopped(res, stopper) and STOP in lines
    assert "warning: app.db became a link or another file while archiving; skipped" in lines


@pytest.mark.linux
def test_a_declared_db_whose_parent_dir_is_swapped_is_refused(tmp_path, monkeypatch, host):
    src = tmp_path / "src"
    wal_db(src / "data" / "app.db", "app").close()

    def swap():
        shutil.move(src / "data", tmp_path / "moved")
        os.symlink(host, src / "data")

    after_walk(monkeypatch, swap)
    res, stopper, _ = run(src, tmp_path / "a.tar.gz", ["data/*.db"])
    assert SECRET.encode() not in all_bytes(res.path)
    assert "data/app.db" in res.refused and "data/app.db" not in members(res.path)
    assert stopper.events == ["stop"]


@pytest.mark.linux
def test_a_db_swapped_after_the_pre_check_is_caught_by_the_open_file_check(tmp_path, monkeypatch, host):
    """SQLite resolves the path itself: the walked inode must be the one it actually opened."""
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    real = archive._spawn_copy

    def swap_then_copy(*a):
        (src / "app.db").unlink()
        os.symlink(host / "app.db", src / "app.db")
        return real(*a)

    monkeypatch.setattr(archive, "_spawn_copy", swap_then_copy)
    res, stopper, _ = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert SECRET.encode() not in all_bytes(res.path)
    assert res.refused == ("app.db",) and stopped(res, stopper)


@pytest.mark.linux
def test_a_db_flipped_to_a_link_only_while_sqlite_opens_it_is_archived_stopped(tmp_path, monkeypatch):
    """Both path checks pass; the open-file check sees another inode, so the app is stopped instead.

    The link is gone again by then, so the stop path archives the app's own database.
    """
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    other = wal_db(tmp_path / "host" / "other.db", SECRET)
    flip_while_sqlite_opens(monkeypatch, src, tmp_path / "host" / "other.db", tmp_path / "mark")
    try:
        res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    finally:
        other.close()
    data = all_bytes(res.path)
    assert (tmp_path / "mark").exists() and STOP in lines
    assert SECRET.encode() not in data and b"app-0" in data
    assert res.refused == () and "app.db" in members(res.path) and stopped(res, stopper)


@pytest.mark.linux
def test_a_hard_link_of_the_db_at_its_wal_name_does_not_pass_a_flipped_open(tmp_path, monkeypatch):
    """N-1, end to end: the flip plus a hard link of the database at its ``-wal`` name is refused.

    SQLite resolves the link here and opens the host's own side files; the next test covers the
    narrower window where it opens the link after resolving the plain name.
    """
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    os.link(src / "app.db", src / "app.db-wal")
    other = wal_db(tmp_path / "host" / "other.db", SECRET)
    flip_while_sqlite_opens(monkeypatch, src, tmp_path / "host" / "other.db", tmp_path / "mark")
    try:
        res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    finally:
        other.close()
    assert (tmp_path / "mark").exists() and STOP in lines
    assert SECRET.encode() not in all_bytes(res.path) and stopped(res, stopper)


@pytest.mark.linux
def test_a_host_main_file_beside_the_walked_inode_as_its_wal_is_refused(tmp_path, monkeypatch, host):
    """N-1: SQLite resolved ``app.db`` while it was plain, then opened it as a link to a host file.

    Its side names then come from the plain name, so the app's hard link of its own database at
    ``app.db-wal`` puts the walked inode among the open files while the main fd is the host's. That
    window is inside ``sqlite3_open_v2``, so the child's open-file table it leaves is injected. Any
    name-based rule is gamed by the app renaming or linking its own files; only inodes count.
    """
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    os.link(src / "app.db", src / "app.db-wal")
    h = os.stat(host / "app.db")
    code = """
    _real_files = files
    def files():
        open(MARK, "w").close()
        return [((HOST, HOST_ID) if p == MAIN else (p, i)) for p, i in _real_files()]
    """
    in_child(monkeypatch, code, MAIN=str(src / "app.db"), HOST=str(host / "cs.db"),
             HOST_ID=(h.st_dev, h.st_ino), MARK=str(tmp_path / "mark"))  # fmt: skip
    res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert (tmp_path / "mark").exists() and STOP in lines and stopped(res, stopper)


@pytest.mark.linux
def test_a_db_the_app_replaces_during_the_copy_is_refused_and_still_refused_stopped(tmp_path, monkeypatch):
    """The database must still be the walked inode after the copy; the stop path then refuses it too.

    (The set it lands in is ``partial``: see ``test_backups``.)
    """
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    (src / "new.bin").write_bytes(b"replacement")  # not a database: no forced stop
    action = f"os.replace({str(src / 'new.bin')!r}, {str(src / 'app.db')!r})"
    in_child(monkeypatch, AFTER_OPEN, MARK=str(tmp_path / "mark"), ACTION=action)
    res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert (tmp_path / "mark").exists() and STOP in lines
    assert res.refused == ("app.db",) and "app.db" not in members(res.path) and stopped(res, stopper)


@pytest.mark.linux
def test_an_open_of_another_pinned_file_instead_of_the_db_is_refused(tmp_path, monkeypatch):
    """The walked inode itself must be open: SQLite reading the app's ``-journal`` as the db is refused."""
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    j = sqlite3.connect(src / "app.db-journal")  # a rollback-mode database: SQLite opens no side file
    j.execute("CREATE TABLE t (v TEXT)")
    j.execute("INSERT INTO t VALUES ('journal')")
    j.commit()
    j.close()
    flip_while_sqlite_opens(monkeypatch, src, src / "app.db-journal", tmp_path / "mark")
    res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert (tmp_path / "mark").exists() and STOP in lines
    assert res.refused == () and "app.db" in members(res.path) and stopped(res, stopper)


@pytest.mark.linux
def test_a_dir_swapped_between_the_db_open_and_the_wal_open_is_refused(tmp_path, monkeypatch, host):
    """The right database with another dir's -wal/-shm would read that dir's pages; it is refused."""
    src = tmp_path / "src"
    wal_db(src / "data" / "app.db", "app").close()
    action = f"import shutil; shutil.move({str(src / 'data')!r}, {str(tmp_path / 'moved')!r}); " \
             f"os.symlink({str(host)!r}, {str(src / 'data')!r})"  # fmt: skip
    in_child(monkeypatch, AFTER_OPEN, MARK=str(tmp_path / "mark"), ACTION=action)
    res, stopper, _ = run(src, tmp_path / "a.tar.gz", ["data/*.db"])
    assert (tmp_path / "moved").is_dir() and SECRET.encode() not in all_bytes(res.path)
    assert "data/app.db" in res.refused and stopper.events == ["stop"]


@pytest.mark.linux
def test_the_child_inherits_no_parent_fd_so_a_parent_host_connection_cannot_count(tmp_path, monkeypatch, host):
    """N-5: SQLite may reuse an fd its process already holds for an inode; the child holds none.

    The parent keeps a connection to the host database open (as the runtime keeps ``cs.db``); the
    child's whole open-file table, taken while its source is open, has none of the parent's files.
    """
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    held = sqlite3.connect(host / "app.db")
    held.execute("SELECT count(*) FROM t").fetchone()
    code = """
    _real_same = same
    def same(first):
        got = files()
        with open(DUMP, "w") as f:
            json.dump(got, f)
        return _real_same(first)
    """
    in_child(monkeypatch, code, DUMP=str(tmp_path / "dump.json"))
    try:
        theirs = parent_files()
        res, stopper, _ = run(src, tmp_path / "a.tar.gz", ["app.db"])
    finally:
        held.close()
    h = os.stat(host / "app.db")
    assert any(i == (h.st_dev, h.st_ino) for _, i in theirs.values())  # the parent did hold the host db
    child = [(p, tuple(i)) for p, i in json.loads((tmp_path / "dump.json").read_text())]
    assert child and all(p.startswith((str(src) + "/", str(tmp_path / ".cs-stage-"))) for p, _ in child)
    assert not {i for _, i in child} & {i for _, i in theirs.values()}
    assert online(res, stopper) and res.refused == ()


@pytest.mark.linux
def test_a_file_the_parent_opens_during_the_copy_does_not_stop_the_app(tmp_path, monkeypatch):
    """N-6: another thread's files are not in the child's table, so they no longer stop the app."""
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    (tmp_path / "unrelated").write_bytes(b"u")
    real = archive._spawn_copy
    held: list = []

    def open_unrelated(*a):
        held.append(open(tmp_path / "unrelated", "rb"))  # noqa: SIM115 - closed below
        return real(*a)

    monkeypatch.setattr(archive, "_spawn_copy", open_unrelated)
    try:
        res, stopper, _ = run(src, tmp_path / "a.tar.gz", ["app.db"])
    finally:
        for f in held:
            f.close()
    assert held and online(res, stopper) and res.refused == ()


@pytest.mark.linux
def test_a_child_that_times_out_falls_back_to_the_stop_path(tmp_path, monkeypatch):
    src = tmp_path / "src"
    wal_db(src / "app.db", "app").close()
    monkeypatch.setattr(archive, "_child_timeout", lambda size: 1)
    in_child(monkeypatch, "import time\ntime.sleep(30)\n")
    res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    assert "warning: online copy of app.db failed; stopping the app instead" in lines
    assert res.refused == () and "app.db" in members(res.path) and stopped(res, stopper)


def test_the_child_hook_is_empty_and_set_nowhere_but_its_definition():
    """The test hook is a module constant: no config, env var or argv reaches it (the child runs ``-I``)."""
    assert archive._CHILD_HOOK == ""
    root = Path(archive.__file__).resolve().parents[1]
    uses = [p for p in root.rglob("*.py") if "_CHILD_HOOK" in p.read_text(encoding="utf-8")]
    assert uses == [Path(archive.__file__).resolve()]
    text = Path(archive.__file__).read_text(encoding="utf-8")
    assert text.count("_CHILD_HOOK") == 2  # the definition and its one read in _spawn_copy


WRITER = """
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None)
c.execute("PRAGMA journal_mode=WAL")
c.execute("PRAGMA wal_autocheckpoint=0")
c.execute("CREATE TABLE t (v TEXT)")
c.executemany("INSERT INTO t VALUES (?)", [(f"row-{i}",) for i in range(60)])
c.execute("BEGIN")
c.execute("INSERT INTO t VALUES ('uncommitted')")
print("ready", flush=True)
time.sleep(120)
"""


@pytest.mark.linux
def test_a_declared_db_with_a_live_wal_writer_in_another_process_copies_online(tmp_path):
    """``mode=ro`` reads a WAL database another process holds open, mid-transaction."""
    src = tmp_path / "src"
    src.mkdir()
    w = subprocess.Popen([sys.executable, "-c", WRITER, str(src / "app.db")], stdout=subprocess.PIPE, text=True)
    try:
        assert w.stdout.readline().strip() == "ready"
        res, stopper, lines = run(src, tmp_path / "a.tar.gz", ["app.db"])
    finally:
        w.kill()
        w.wait()
    assert online(res, stopper) and res.refused == ()
    assert "sqlite x app.db: method=online quick_check=ok" in lines
    assert members(res.path) == {"app.db"}
    with tarfile.open(res.path) as tf:
        tf.extractall(tmp_path / "out", filter="data")
    c = sqlite3.connect(tmp_path / "out" / "app.db")
    assert c.execute("SELECT count(*) FROM t").fetchone()[0] == 60  # committed rows only
    c.close()


@pytest.mark.linux
def test_the_archive_root_as_a_symlink_raises(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    (real / "a").write_bytes(b"1")
    os.symlink(real, tmp_path / "link")
    with pytest.raises(ArchiveError, match="symlinked"):
        archive_dir(tmp_path / "link", tmp_path / "a.tar.gz")
    src = tmp_path / "src"  # swapped for a link after the walk: the root's dir fd refuses it
    src.mkdir()
    (src / "a").write_bytes(b"1")
    after_walk(monkeypatch, lambda: (src.rename(tmp_path / "gone"), os.symlink(real, src)))
    with pytest.raises(ArchiveError, match="symlinked"):
        archive_dir(src, tmp_path / "b.tar.gz")


@pytest.mark.linux
def test_the_side_file_guard_never_follows_a_link(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir()
    (d / "app.db").write_bytes(b"x")
    os.symlink(tmp_path / "elsewhere", d / "app.db-wal")
    calls: list[tuple] = []
    real = os.stat

    def spy(p, *a, **kw):
        calls.append((p, kw.get("dir_fd"), kw.get("follow_symlinks", True)))
        return real(p, *a, **kw)

    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(archive.os, "stat", spy)
        archive._guard_side_files("app.db", lambda _m: None, fd)
    finally:
        os.close(fd)
    assert calls and all(c[1] == fd and c[2] is False for c in calls)
