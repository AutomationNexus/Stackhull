"""The archiver's read side never follows a link swapped in after the walk.

The race is simulated by wrapping ``archive._walk``: the tree is changed after the walk has listed
it and before ``_write`` opens anything, so no timing is involved.
"""

from __future__ import annotations

import gzip
import os
import shutil
import tarfile
from pathlib import Path

import pytest

from stackhull.backups import archive, run
from stackhull.backups.archive import ArchiveResult, archive_dir

SECRET = b"host-secret-must-not-be-archived"


def tree(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return root


def contents(path: Path) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(path) as tf:
        return {m.name: m for m in tf.getmembers()}


def all_bytes(path: Path) -> bytes:
    return gzip.decompress(path.read_bytes())


def after_walk(monkeypatch, change) -> None:
    real = archive._walk

    def walk_then_change(*a, **kw):
        out = real(*a, **kw)
        change()
        return out

    monkeypatch.setattr(archive, "_walk", walk_then_change)


@pytest.fixture
def outside(tmp_path):
    return tree(tmp_path / "outside", {"cfg.txt": SECRET, "secret.txt": SECRET})


@pytest.mark.linux
def test_a_file_swapped_for_a_symlink_after_the_walk_is_not_followed(tmp_path, monkeypatch, outside):
    src = tree(tmp_path / "src", {"cfg.txt": b"app-config", "keep": b"k"})

    def swap():
        (src / "cfg.txt").unlink()
        os.symlink(outside / "secret.txt", src / "cfg.txt")

    after_walk(monkeypatch, swap)
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", log=lines.append)
    assert SECRET not in all_bytes(res.path)
    assert set(contents(res.path)) == {"keep"} and res.refused == ("cfg.txt",) and res.files == 1
    assert any("cfg.txt became a link or another file" in line for line in lines)


@pytest.mark.linux
def test_a_parent_dir_swapped_for_a_symlink_is_refused(tmp_path, monkeypatch, outside):
    src = tree(tmp_path / "src", {"sub/cfg.txt": b"app-config", "keep": b"k"})

    def swap():
        shutil.move(src / "sub", tmp_path / "moved")
        os.symlink(outside, src / "sub")

    after_walk(monkeypatch, swap)
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert SECRET not in all_bytes(res.path)
    assert set(contents(res.path)) == {"keep"} and res.refused == ("sub", "sub/cfg.txt")


@pytest.mark.linux
def test_a_parent_dir_replaced_by_another_dir_is_refused(tmp_path, monkeypatch, outside):
    """A real dir renamed into place passes ``O_NOFOLLOW``; the dev/ino check against the walk refuses it."""
    src = tree(tmp_path / "src", {"sub/cfg.txt": b"app-config", "keep": b"k"})

    def swap():
        shutil.move(src / "sub", tmp_path / "moved")
        shutil.move(outside, src / "sub")

    after_walk(monkeypatch, swap)
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert SECRET not in all_bytes(res.path)
    assert "sub/cfg.txt" in res.refused and "sub/cfg.txt" not in contents(res.path)


@pytest.mark.linux
def test_a_file_replaced_by_another_inode_is_refused(tmp_path, monkeypatch, outside):
    src = tree(tmp_path / "src", {"cfg.txt": b"app-config", "keep": b"k"})

    def swap():  # a hard link to a file the walk never saw, renamed over the walked one
        os.link(outside / "secret.txt", src / "cfg.new")
        os.replace(src / "cfg.new", src / "cfg.txt")

    after_walk(monkeypatch, swap)
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert SECRET not in all_bytes(res.path) and res.refused == ("cfg.txt",)


@pytest.mark.linux
def test_the_sqlite_sniff_never_follows_a_link_or_waits_on_a_fifo(tmp_path, outside):
    os.symlink(outside / "secret.txt", tmp_path / "link.db")
    os.mkfifo(tmp_path / "pipe.db")
    assert not archive._is_sqlite(str(tmp_path / "link.db"), 4096)
    assert not archive._is_sqlite(str(tmp_path / "pipe.db"), 4096)


@pytest.mark.linux
def test_a_file_swapped_for_a_fifo_is_refused_without_blocking(tmp_path, monkeypatch):
    src = tree(tmp_path / "src", {"cfg.txt": b"app-config", "keep": b"k"})

    def swap():
        (src / "cfg.txt").unlink()
        os.mkfifo(src / "cfg.txt")

    after_walk(monkeypatch, swap)
    res = archive_dir(src, tmp_path / "a.tar.gz")
    assert res.refused == ("cfg.txt",) and set(contents(res.path)) == {"keep"}


@pytest.mark.linux
def test_the_nofollow_path_writes_the_same_tar_as_the_path_fallback(tmp_path, monkeypatch):
    """Normal files, nested dirs, stored symlinks and hard links: the format is unchanged."""
    src = tree(tmp_path / "src", {"a/b/c.txt": b"c" * 700, "a/d.txt": b"d", "e/f": b"", "top": b"t" * 3000})
    os.symlink("a/d.txt", src / "rel-link")
    os.symlink("/etc/hostname", src / "a/abs-link")  # left out: a restore's filter refuses it
    os.link(src / "a/b/c.txt", src / "e/hard")
    assert archive.SAFE_OPEN
    safe = archive_dir(src, tmp_path / "safe.tar.gz")
    monkeypatch.setattr(archive, "SAFE_OPEN", False)
    plain = archive_dir(src, tmp_path / "plain.tar.gz")
    assert all_bytes(safe.path) == all_bytes(plain.path)
    assert (safe.files, safe.uncompressed, safe.refused) == (plain.files, plain.uncompressed, ())
    assert safe.skipped_links == plain.skipped_links == ("a/abs-link",)
    members = contents(safe.path)
    assert members["rel-link"].issym() and "a/abs-link" not in members
    assert members["e/hard"].islnk() and members["e/hard"].linkname == "a/b/c.txt"


def test_refused_entries_are_recorded_in_the_set_index_only_when_present(tmp_path):
    res = ArchiveResult(tmp_path / "x.tar.gz", "0" * 64, 1, 1, 1)
    assert "refused" not in run._entry(res, "apps/x.tar.gz", [])  # a normal set's index is unchanged
    assert "skipped_links" not in run._entry(res, "apps/x.tar.gz", [])
    hit = ArchiveResult(tmp_path / "x.tar.gz", "0" * 64, 1, 1, 1, refused=("cfg.txt",))
    assert run._entry(hit, "apps/x.tar.gz", [])["refused"] == ["cfg.txt"]
    links = ArchiveResult(tmp_path / "x.tar.gz", "0" * 64, 1, 1, 1, skipped_links=("profile/S",))
    assert run._entry(links, "apps/x.tar.gz", [])["skipped_links"] == ["profile/S"]
