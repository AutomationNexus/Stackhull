"""The archiver: excludes, links, mounts, SQLite methods, the sink seam."""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import stat
import tarfile
import threading
from pathlib import Path

import pytest

from stackhull.backups import archive, restore, verify
from stackhull.backups.archive import ArchiveError, DecryptError, archive_dir, estimate

KEY = bytes(range(32))
BIG = b"x" * 600


def names(path: Path) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(path) as tf:
        return {m.name: m for m in tf.getmembers()}


def tree(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def make_db(path: Path, rows: int = 50) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    c.executemany("INSERT INTO t(v) VALUES (?)", [(f"row{i}" * 20,) for i in range(rows)])
    c.commit()
    c.close()


class Stopper:
    """A ``stop`` callable recording the order of events."""

    def __init__(self) -> None:
        self.events: list[str] = []

    def __call__(self):
        @contextlib.contextmanager
        def ctx():
            self.events.append("stop")
            try:
                yield
            finally:
                self.events.append("start")

        return ctx()


def test_excludes_are_anchored_at_the_top(tmp_path):
    src = tree(tmp_path / "src", {"cache/blob": b"a", "sub/cache/blob": b"b", "keep": b"c"})
    one = archive_dir(src, tmp_path / "one.tar.gz", excludes=["cache/**"])
    assert set(names(one.path)) == {"sub", "sub/cache", "sub/cache/blob", "keep"}
    two = archive_dir(src, tmp_path / "two.tar.gz", excludes=["**/cache/**"])
    assert set(names(two.path)) == {"sub", "keep"}  # an excluded dir is left out whole
    three = archive_dir(src, tmp_path / "three.tar.gz", excludes=["*.log", "sub/*/blob"])
    assert "sub/cache/blob" not in names(three.path) and "keep" in names(three.path)


def test_a_sibling_transcode_dir_is_excluded_at_the_app_base(tmp_path):
    """Plex's `transcode/**` names a sibling of the library mount at the app base the
    archive walks; it must not match only <base>/library/transcode (the old re-keying)."""
    src = tree(tmp_path / "src", {
        "library/Library/Application Support/Plex Media Server/Preferences.xml": b"<Preferences/>",
        "library/transcode/old/session.ts": b"sibling-of-library-mount",
        "transcode/session.ts": b"same-device-scratch",
    })  # fmt: skip
    got = names(archive_dir(src, tmp_path / "a.tar.gz", excludes=["library/**", "transcode/**"]).path)
    assert "library/Library/Application Support/Plex Media Server/Preferences.xml" not in got
    assert not [n for n in got if n.startswith("transcode/")]
    assert "transcode" not in got


def test_a_relative_symlink_inside_the_tree_is_stored_not_followed(tmp_path):
    src = tree(tmp_path / "src", {"a": b"1", "dir/f": b"2"})
    try:
        os.symlink("dir/f", src / "filelink")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    members = names(archive_dir(src, tmp_path / "a.tar.gz").path)
    assert members["filelink"].issym() and members["filelink"].linkname == "dir/f"


def test_a_link_a_restore_would_refuse_is_left_out_and_reported(tmp_path):
    outside = tree(tmp_path / "outside", {"secret.txt": b"outside-content"})
    src = tree(tmp_path / "src", {"a": b"1"})
    try:
        os.symlink(outside, src / "dirlink")
        os.symlink(outside / "secret.txt", src / "filelink")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", log=lines.append)
    got = names(res.path)
    assert "dirlink" not in got and "filelink" not in got and "a" in got
    assert res.skipped_links == ("dirlink", "filelink")
    assert sum("restore would refuse" in line for line in lines) == 2


def test_a_set_with_an_absolute_link_passes_the_drill_and_restores(tmp_path):
    """What a restore's filter refuses never enters the archive, so the set stays restorable."""
    src = tmp_path / "src"
    (src / "profile").mkdir(parents=True)
    (src / "config.txt").write_text("x", encoding="utf-8")
    try:  # what a running Chromium leaves in its profile dir
        os.symlink("/tmp/.org.chromium.Chromium.AbCdEf/SingletonSocket", src / "profile" / "SingletonSocket")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert res.skipped_links == ("profile/SingletonSocket",)
    files, _ = verify._walk(res.path, None)  # the restore drill passes
    assert files == 1
    dest = tmp_path / "out"
    assert restore.extract(res.path, dest) == 2  # the profile dir and config.txt, and nothing else
    assert (dest / "config.txt").read_text(encoding="utf-8") == "x"
    assert not (dest / "profile" / "SingletonSocket").exists()


def test_other_device_subdir_is_skipped_and_reported(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"a": b"1", "mnt/inside": b"2", "b/c": b"3"})
    real = archive._device
    monkeypatch.setattr(archive, "_device", lambda st: -1 if stat.S_ISDIR(st.st_mode) and st.st_ino == (src / "mnt").stat().st_ino else real(st))
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert res.skipped_mounts == ("mnt",)
    assert "mnt/inside" not in names(res.path) and "b/c" in names(res.path)


def test_data_root_is_never_archived(tmp_path):
    data = tree(tmp_path / "data", {"movie.mkv": b"media" * 100, "sub/x": b"y"})
    src = tree(tmp_path / "src", {"a": b"1"})
    try:
        os.symlink(data, src / "to-data")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available")
    (src / "media").mkdir()
    (src / "media" / "link").symlink_to(data / "sub")
    res = archive_dir(src, tmp_path / "a.tar.gz", skip_roots=[data])
    assert not any("movie.mkv" in n or n.startswith("to-data/") for n in names(res.path))
    # a real directory that resolves into the media root (a bind mount) is skipped and reported
    inside = tree(data / "cfg", {"f": b"z"})
    res = archive_dir(inside, tmp_path / "b.tar.gz", skip_roots=[tmp_path / "other"])
    assert "f" in names(res.path)
    with pytest.raises(ArchiveError):
        archive_dir(inside, tmp_path / "c.tar.gz", skip_roots=[data])


def test_directory_resolving_into_data_root_is_skipped(tmp_path, monkeypatch):
    data = tree(tmp_path / "data", {"movie.mkv": b"m"})
    src = tree(tmp_path / "src", {"keep": b"1", "bound/f": b"2"})
    real = os.path.realpath
    monkeypatch.setattr(archive.os.path, "realpath",
                        lambda p: str(data) if str(p).endswith("bound") else real(p))  # fmt: skip
    res = archive_dir(src, tmp_path / "a.tar.gz", skip_roots=[data])
    assert res.skipped_mounts == ("bound",) and "bound/f" not in names(res.path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_fifos_are_skipped(tmp_path):
    src = tree(tmp_path / "src", {"a": b"1"})
    os.mkfifo(src / "pipe")
    members = names(archive_dir(src, tmp_path / "a.tar.gz").path)
    assert "pipe" not in members and "a" in members


def test_declared_wal_database_copied_while_a_writer_commits(tmp_path):
    src = tmp_path / "src"
    make_db(src / "app.db", rows=100)
    keep = sqlite3.connect(src / "app.db")  # a reader keeps the -wal/-shm files alive
    keep.execute("SELECT count(*) FROM t").fetchone()
    stop = threading.Event()

    def writer() -> None:
        c = sqlite3.connect(src / "app.db", timeout=10)
        while not stop.is_set():
            c.execute("INSERT INTO t(v) VALUES ('more')")
            c.commit()
        c.close()

    t = threading.Thread(target=writer)
    t.start()
    lines: list[str] = []
    try:
        res = archive_dir(src, tmp_path / "a.tar.gz", sqlite_globs=["app.db"], label="tls-echo", log=lines.append)
    finally:
        stop.set()
        t.join()
        keep.close()
    assert res.methods == {"app.db": "online"} and res.quick_checks == {"app.db": "ok"}
    assert "sqlite tls-echo app.db: method=online quick_check=ok" in lines
    members = names(res.path)
    assert "app.db" in members and not any(n.endswith(("-wal", "-shm")) for n in members)
    out = tmp_path / "out"
    with tarfile.open(res.path) as tf:
        tf.extractall(out, filter="data")
    c = sqlite3.connect(out / "app.db")
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert c.execute("SELECT count(*) FROM t").fetchone()[0] >= 100
    c.close()


def test_undeclared_sqlite_file_takes_the_stop_path(tmp_path):
    src = tmp_path / "src"
    make_db(src / "hidden.db")
    stopper, lines = Stopper(), []
    res = archive_dir(src, tmp_path / "a.tar.gz", stop=stopper, label="demo", log=lines.append)
    assert stopper.events == ["stop", "start"] and res.stopped
    assert any(line.startswith("warning: undeclared SQLite file hidden.db") for line in lines)
    assert "sqlite demo hidden.db: method=stop quick_check=skipped" in lines


def test_declared_database_with_stop_flag_or_remote_fs_is_stopped(tmp_path):
    src = tmp_path / "src"
    make_db(src / "app.db")
    stopper = Stopper()
    res = archive_dir(src, tmp_path / "a.tar.gz", sqlite_globs=["app.db"], stop=stopper, force_stop=True)
    assert stopper.events == ["stop", "start"] and res.methods == {"app.db": "stop"}
    info = f"36 1 0:30 / {src.parent.as_posix()} rw - nfs4 server:/export rw\n"
    other = Stopper()
    res = archive_dir(src, tmp_path / "b.tar.gz", sqlite_globs=["app.db"], stop=other, mountinfo=info)
    assert other.events == ["stop", "start"] and res.methods == {"app.db": "stop"}
    local = f"36 1 0:30 / {src.parent.as_posix()} rw - ext4 /dev/sda1 rw\n"
    assert not archive.on_remote_fs(src, local)
    assert archive.on_remote_fs(src, f"1 1 0:1 / {src.parent.as_posix()} rw - fuse.sshfs x rw\n")


def test_online_failure_falls_back_to_the_stop_path(tmp_path, monkeypatch):
    src = tmp_path / "src"
    make_db(src / "app.db")
    monkeypatch.setattr(archive, "online_copy", lambda s, d: False)
    monkeypatch.setattr(archive, "_spawn_copy", lambda *a: {"result": "failed"})  # the Linux child
    stopper, lines = Stopper(), []
    res = archive_dir(src, tmp_path / "a.tar.gz", sqlite_globs=["app.db"], stop=stopper, label="x", log=lines.append)
    assert stopper.events == ["stop", "start"] and res.methods == {"app.db": "stop"}
    assert lines[0].startswith("warning: online copy of app.db failed")
    assert lines[-1] == "sqlite x app.db: method=stop quick_check=skipped"


def test_without_stop_an_undeclared_database_is_flagged_unsafe(tmp_path):
    src = tmp_path / "src"
    make_db(src / "hidden.db")
    res = archive_dir(src, tmp_path / "a.tar.gz", stop=None)
    assert res.methods == {"hidden.db": "unsafe-copy"} and not res.stopped


def test_stop_restarts_even_when_the_archive_fails(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"a": b"1"})
    stopper = Stopper()

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(archive, "_write", boom)
    with pytest.raises(OSError):
        archive_dir(src, tmp_path / "a.tar.gz", force_stop=True, stop=stopper)
    assert stopper.events == ["stop", "start"]


def test_result_sha256_and_size_match_the_file(tmp_path):
    src = tree(tmp_path / "src", {"a": BIG, "d/b": BIG * 3})
    res = archive_dir(src, tmp_path / "a.tar.gz")
    data = res.path.read_bytes()
    assert res.sha256 == hashlib.sha256(data).hexdigest() and res.size == len(data)
    assert res.uncompressed == len(BIG) * 4 and res.files == 2
    assert estimate(src) == len(BIG) * 4 and estimate(src, ["d/**"]) == len(BIG)


def test_a_crash_mid_write_leaves_only_the_tmp(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"a": BIG, "b": BIG})
    real = tarfile.TarFile.addfile
    calls = []

    def flaky(self, info, fileobj=None):
        calls.append(info.name)
        if len(calls) == 2:
            raise RuntimeError("crash")
        return real(self, info, fileobj)

    monkeypatch.setattr(tarfile.TarFile, "addfile", flaky)
    dest = tmp_path / "a.tar.gz"
    with pytest.raises(RuntimeError):
        archive_dir(src, dest)
    assert not dest.exists() and sorted(p.name for p in tmp_path.iterdir() if p.is_file()) == ["a.tar.gz.tmp"]


@pytest.mark.linux
def test_archive_is_0600_and_side_files_keep_the_database_owner(tmp_path):
    src = tmp_path / "src"
    make_db(src / "app.db")
    for s in ("-wal", "-shm"):
        (src / f"app.db{s}").unlink(missing_ok=True)  # the app is stopped: the side files are new
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", sqlite_globs=["app.db"], log=lines.append)
    assert stat.S_IMODE(res.path.stat().st_mode) == 0o600
    db = (src / "app.db").stat()
    for s in ("-wal", "-shm"):
        side = src / f"app.db{s}"
        if side.exists():
            assert (side.stat().st_uid, side.stat().st_gid) == (db.st_uid, db.st_gid)


def test_guard_chowns_a_side_file_back(tmp_path, monkeypatch):
    db = tmp_path / "app.db"
    db.write_bytes(b"x")
    (tmp_path / "app.db-wal").write_bytes(b"y")
    calls, lines = [], []
    real = os.lstat

    class St:
        def __init__(self, uid):
            self.st_uid, self.st_gid = uid, 0

    monkeypatch.setattr(archive.os, "lstat", lambda p: St(0) if str(p).endswith("app.db") else St(7))
    monkeypatch.setattr(archive.os, "lchown", lambda p, u, g: calls.append((Path(p).name, u, g)), raising=False)
    archive._guard_side_files(str(db), lines.append)
    monkeypatch.setattr(archive.os, "lstat", real)
    assert calls == [(f"app.db{s}", 0, 0) for s in archive.SIDE_SUFFIXES]  # wal, shm and journal
    assert "another owner" in lines[0]


def test_encrypted_archive_round_trips_and_hides_content(tmp_path):
    src = tree(tmp_path / "src", {"a": b"plaintext-marker" * 50})
    res = archive_dir(src, tmp_path / "a.tar.gz", encrypt=True, key=KEY)
    raw = res.path.read_bytes()
    assert raw.startswith(archive.MAGIC) and b"plaintext-marker" not in raw and KEY not in raw
    assert res.sha256 == hashlib.sha256(raw).hexdigest()
    with archive._open_source(res.path, encrypt=True, key=KEY) as f, tarfile.open(fileobj=f, mode="r|gz") as tf:
        got = {m.name: tf.extractfile(m).read() for m in tf if m.isreg()}
    assert got == {"a": b"plaintext-marker" * 50}
    with pytest.raises(DecryptError), archive._open_source(res.path, encrypt=True, key=b"k" * 32) as f:
        f.read()
    with pytest.raises(ArchiveError):
        archive_dir(src, tmp_path / "b.tar.gz", encrypt=True, key=None)


def test_encrypted_chunks_cannot_be_truncated_or_reordered(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "CHUNK", 64)
    sink = archive._open_sink(tmp_path / "x.bin", encrypt=True, key=KEY)
    sink.write(os.urandom(300))
    sink.finish()
    raw = (tmp_path / "x.bin").read_bytes()
    head, body = raw[:14], raw[14:]
    frames, pos = [], 0
    while pos < len(body):
        n = int.from_bytes(body[pos:pos + 4], "big")
        frames.append(body[pos:pos + 4 + n])
        pos += 4 + n
    assert len(frames) > 3
    variants = {"truncated": frames[:-1], "reordered": [frames[1], frames[0], *frames[2:]]}
    for name, fs in variants.items():
        (tmp_path / f"{name}.bin").write_bytes(head + b"".join(fs))
        with pytest.raises(DecryptError), archive._open_source(tmp_path / f"{name}.bin", encrypt=True, key=KEY) as f:
            f.read()
    with archive._open_source(tmp_path / "x.bin", encrypt=True, key=KEY) as f:
        assert len(f.read()) == 300


def test_a_file_removed_after_the_walk_is_skipped(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"keep": b"k", "gone.log": b"g"})
    real = archive._walk

    def walk_then_remove(*a, **kw):
        out = real(*a, **kw)
        (src / "gone.log").unlink()
        return out

    monkeypatch.setattr(archive, "_walk", walk_then_remove)
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", log=lines.append)
    assert set(names(res.path)) == {"keep"}
    assert any("gone.log was removed" in line for line in lines)


def test_a_file_that_shrinks_while_archiving_is_padded(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"app.log": b"L" * 4096})
    real_open = open

    def shrinking_open(path, mode="r", *a, **kw):
        f = real_open(path, mode, *a, **kw)
        if (isinstance(path, int) or str(path).endswith("app.log")) and "b" in mode:  # by fd on Linux
            real_read = f.read
            f = _Short(f, real_read, 100)
        return f

    monkeypatch.setattr(archive, "open", shrinking_open, raising=False)
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", log=lines.append)
    with tarfile.open(res.path) as tf:
        data = tf.extractfile("app.log").read()
    assert len(data) == 4096 and data[:100] == b"L" * 100 and data[100:] == bytes(3996)
    assert any("app.log shrank by 3996 bytes" in line for line in lines)


class _Short:
    """A file object whose reads stop after ``limit`` bytes (the file was truncated mid-archive)."""

    def __init__(self, f, read, limit):
        self._f, self._read, self._left = f, read, limit
        self.name = f.name  # tarfile.gettarinfo(fileobj=...) reads it

    def read(self, n=-1):
        data = self._read(self._left if n < 0 else min(n, self._left))
        self._left -= len(data)
        return data

    def fileno(self):
        return self._f.fileno()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._f.close()


def test_small_reads_cross_chunk_boundaries(tmp_path):
    key = bytes(range(32))
    data = os.urandom(archive.CHUNK * 2 + 777)
    sink = archive._open_sink(tmp_path / "x.bin", encrypt=True, key=key)
    sink.write(data)
    sink.finish()
    got = bytearray()
    with archive._open_source(tmp_path / "x.bin", encrypt=True, key=key) as src:
        while part := src.read(4093):  # never aligned with a chunk
            got += part
    assert bytes(got) == data
