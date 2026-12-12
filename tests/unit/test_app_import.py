"""The tar import is refused before any file is written, and a good tar extracts with the right owner."""

from __future__ import annotations

import io
import os
import tarfile
from pathlib import Path

import pytest

from stackhull.lifecycle import app_import
from stackhull.lifecycle.redeploy import LifecycleError


def make_tar(path: Path, entries, mode="w") -> Path:
    """Write ``entries`` (name, type, payload/linkname, mode) as a tar."""
    with tarfile.open(path, mode) as tf:
        for name, kind, extra, perm in entries:
            ti = tarfile.TarInfo(name)
            ti.mode = perm
            if kind == "file":
                ti.size = len(extra)
                tf.addfile(ti, io.BytesIO(extra))
                continue
            ti.type = {"dir": tarfile.DIRTYPE, "sym": tarfile.SYMTYPE, "hard": tarfile.LNKTYPE,
                       "chr": tarfile.CHRTYPE, "fifo": tarfile.FIFOTYPE}[kind]
            ti.linkname = extra if kind in ("sym", "hard") else ""
            tf.addfile(ti)
    return path


@pytest.fixture
def target(tmp_path):
    return tmp_path / "cfg" / "App"


@pytest.fixture
def owners(monkeypatch):
    seen = []
    monkeypatch.setattr(app_import, "CHOWN", lambda p, uid, gid: seen.append((Path(p).name, uid, gid)))
    return seen


BAD = {
    "symlink": [("a", "sym", "/etc/passwd", 0o777)],
    "hardlink": [("a", "file", b"x", 0o644), ("b", "hard", "a", 0o644)],
    "absolute": [("/etc/x", "file", b"x", 0o644)],
    "dotdot": [("a/../../x", "file", b"x", 0o644)],
    "device": [("dev", "chr", "", 0o644)],
    "fifo": [("f", "fifo", "", 0o644)],
    "duplicate": [("a", "file", b"1", 0o644), ("a", "file", b"2", 0o644)],
    "file_and_dir": [("a", "file", b"1", 0o644), ("a/b", "file", b"2", 0o644)],
    "newline": [("a\nb", "file", b"x", 0o644)],
    "del_char": [("a\x7fb", "file", b"x", 0o644)],
    "c1_char": [("a\x85b", "file", b"x", 0o644)],
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_an_unsafe_member_is_refused_before_anything_is_written(tmp_path, target, owners, case):
    tar = make_tar(tmp_path / "x.tar", BAD[case])
    with pytest.raises(LifecycleError):
        app_import.extract(tar, target, (1, 2))
    assert not target.exists() and owners == []


def test_the_size_cap_and_the_member_cap_refuse(tmp_path, target):
    tar = make_tar(tmp_path / "x.tar", [("a", "file", b"x" * 100, 0o644)])
    with pytest.raises(LifecycleError, match="cap"):
        app_import.validate(tar, target, cap=50)
    many = make_tar(tmp_path / "m.tar", [(f"d{i}", "dir", "", 0o755) for i in range(5)])
    with pytest.raises(LifecycleError, match="more than 3"):
        app_import.validate(many, target, members=3)
    assert not target.exists()


def test_the_size_cap_is_configurable(monkeypatch):
    monkeypatch.setenv(app_import.MAX_ENV, "1234")
    assert app_import.max_bytes() == 1234
    monkeypatch.setenv(app_import.MAX_ENV, "junk")
    assert app_import.max_bytes() == app_import.DEFAULT_MAX_BYTES


def test_a_target_with_files_is_refused(tmp_path, target):
    target.mkdir(parents=True)
    (target / "keep").write_text("mine")
    tar = make_tar(tmp_path / "x.tar", [("a", "file", b"x", 0o644)])
    with pytest.raises(LifecycleError, match="already holds files"):
        app_import.extract(tar, target, (1, 2))
    assert [p.name for p in target.iterdir()] == ["keep"]


def test_not_a_tar_is_refused(tmp_path, target):
    bad = tmp_path / "x.tar"
    bad.write_bytes(b"not a tar at all" * 100)
    with pytest.raises(LifecycleError, match="not a readable tar"):
        app_import.validate(bad, target)


@pytest.mark.parametrize(("suffix", "mode"), [(".tar", "w"), (".tar.gz", "w:gz")])
def test_a_good_tar_extracts_owned_and_masked(tmp_path, target, owners, suffix, mode):
    tar = make_tar(tmp_path / f"x{suffix}", [
        ("./", "dir", "", 0o755), ("conf", "dir", "", 0o777), ("conf/a.ini", "file", b"k=v", 0o666),
        ("deep/er/b.db", "file", b"db", 0o600), ("run.sh", "file", b"#!/bin/sh", 0o755),
    ], mode)  # fmt: skip
    got = app_import.extract(tar, target, (1001, 1002))
    assert (got.files, got.bytes) == (3, 3 + 2 + 9)
    assert (target / "conf" / "a.ini").read_bytes() == b"k=v"
    assert (target / "deep" / "er" / "b.db").read_bytes() == b"db"
    assert {n for n, *_ in owners} >= {"conf", "a.ini", "er", "b.db", "run.sh"}
    assert all(o[1:] == (1001, 1002) for o in owners)
    if os.name == "posix":
        mode_of = lambda p: (target / p).stat().st_mode & 0o7777  # noqa: E731
        assert mode_of("conf") == 0o750 and mode_of("conf/a.ini") == 0o640
        assert mode_of("deep/er/b.db") == 0o600 and mode_of("run.sh") == 0o750


def test_a_failed_write_removes_what_it_wrote(tmp_path, target, monkeypatch):
    tar = make_tar(tmp_path / "x.tar", [("a/b", "file", b"x", 0o644), ("c", "file", b"y", 0o644)])

    def boom(path, uid, gid):
        if Path(path).name == "c":
            raise OSError("no")

    monkeypatch.setattr(app_import, "CHOWN", boom)
    with pytest.raises(OSError, match="no"):
        app_import.extract(tar, target, (1, 2))
    assert list(target.iterdir()) == []


def test_the_import_file_must_sit_in_the_imports_dir(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    inside = app_import.imports_dir(state) / "a.tar"
    inside.write_bytes(b"x")
    outside = tmp_path / "b.tar"
    outside.write_bytes(b"x")
    assert app_import.resolve_file(state, "a.tar") == Path(os.path.realpath(inside))
    for bad in (str(outside), "../b.tar", "missing.tar"):
        with pytest.raises(LifecycleError):
            app_import.resolve_file(state, bad)
    (inside.parent / "c.zip").write_bytes(b"x")
    with pytest.raises(LifecycleError, match="tar"):
        app_import.resolve_file(state, "c.zip")


def test_a_bad_member_name_is_shown_with_repr(tmp_path, target):
    tar = make_tar(tmp_path / "x.tar", [("a\x1b[31mb", "file", b"x", 0o644)])
    with pytest.raises(LifecycleError) as err:
        app_import.validate(tar, target)
    assert "\x1b" not in str(err.value) and "\\x1b" in str(err.value)


def test_an_oversized_extended_header_is_refused_before_it_is_read(tmp_path, target):
    import gzip
    import tracemalloc

    head = tarfile.TarInfo("././@LongLink")
    head.type, head.size = tarfile.GNUTYPE_LONGNAME, 300 << 20
    tar = tmp_path / "x.tar.gz"
    with gzip.open(tar, "wb") as gz:
        gz.write(head.tobuf(tarfile.GNU_FORMAT) + b"\0" * 1024)
    assert tar.stat().st_size < 4096
    tracemalloc.start()
    try:
        with pytest.raises(LifecycleError, match="oversized header"):
            app_import.validate(tar, target)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 50 << 20


def test_the_archive_is_opened_once_for_both_passes(tmp_path, target, owners, monkeypatch):
    tar = make_tar(tmp_path / "x.tar", [("a", "file", b"x", 0o644)])
    opened = []
    real = os.open
    monkeypatch.setattr(app_import.os, "open", lambda p, *a, **k: (opened.append(Path(p)), real(p, *a, **k))[1])
    app_import.extract(tar, target, (1, 2))
    assert opened.count(tar) == 1


def test_a_directory_is_not_an_archive(tmp_path, target):
    d = tmp_path / "x.tar"
    d.mkdir()
    with pytest.raises(LifecycleError, match="not a readable tar"):
        app_import.validate(d, target)


def test_the_write_pass_enforces_the_checks_again(tmp_path, target, owners, monkeypatch):
    tar = make_tar(tmp_path / "x.tar", [("a", "file", b"1", 0o644), ("a", "file", b"2", 0o644)])
    monkeypatch.setattr(app_import, "_validate", lambda *a, **k: None)  # as if the first pass had been fooled
    with pytest.raises(LifecycleError, match="twice"):
        app_import.extract(tar, target, (1, 2))
    assert list(target.iterdir()) == []
