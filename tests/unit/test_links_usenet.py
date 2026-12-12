"""``links/usenet.ensure_dirs`` — SABnzbd's two data folders on a host whose tree predates it."""

from __future__ import annotations

import os

import pytest

from stackhull.links import usenet
from stackhull.storage.ownership import PathEscapeError


class FakeChown:
    """Stand in for the chown of a new directory, in the form ``ensure_data_dir`` uses on this platform.

    Where the OS has an ``O_NOFOLLOW`` walk (Linux) the seam is handed the new directory's open descriptor, and a
    descriptor cannot be redirected at a link, so no flag is passed; where it has none (Windows) the call is by
    path and must say ``follow_symlinks=False``. Either way the owner is set. The descriptor's directory is read
    back from ``/proc/self/fd`` (Linux, the only OS that takes that branch here) so a test can name the paths
    touched.
    """

    def __init__(self):
        self.calls = []

    def __call__(self, target, uid, gid, **kw):
        if isinstance(target, int):  # a descriptor: nothing to follow
            assert kw == {}
            target = os.readlink(f"/proc/self/fd/{target}")
        else:  # a path: the call itself must say no-follow
            assert kw == {"follow_symlinks": False}
        self.calls.append((os.fspath(target), uid, gid))


@pytest.fixture
def chown(monkeypatch):
    fake = FakeChown()
    monkeypatch.setattr(usenet, "CHOWN", fake)
    return fake


def made(data):
    return sorted(os.path.relpath(p, data).replace(os.sep, "/") for p in usenet.ensure_dirs(str(data), 911, 911))


def test_makes_usenet_complete_and_incomplete_with_the_owner(tmp_path, chown):
    data = tmp_path / "data"
    data.mkdir()
    assert made(data) == ["usenet", "usenet/complete", "usenet/incomplete"]
    assert (data / "usenet" / "complete").is_dir() and (data / "usenet" / "incomplete").is_dir()
    assert [c[1:] for c in chown.calls] == [(911, 911)] * 3


def test_only_the_missing_dirs_are_made_and_existing_ones_are_not_touched(tmp_path, chown):
    data = tmp_path / "data"
    (data / "usenet" / "complete").mkdir(parents=True)
    before = os.stat(data / "usenet" / "complete")
    assert made(data) == ["usenet/incomplete"]
    assert [os.path.relpath(c[0], data).replace(os.sep, "/") for c in chown.calls] == ["usenet/incomplete"]
    after = os.stat(data / "usenet" / "complete")
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_a_file_where_the_dir_belongs_raises(tmp_path, chown):
    data = tmp_path / "data"
    data.mkdir()
    (data / "usenet").write_text("not a dir", encoding="utf-8")
    with pytest.raises(PathEscapeError):
        usenet.ensure_dirs(str(data), 911, 911)
    assert not (data / "usenet" / "complete").exists()


def test_a_symlink_where_the_dir_belongs_raises(tmp_path, chown):
    data, outside = tmp_path / "data", tmp_path / "outside"
    data.mkdir()
    outside.mkdir()
    try:
        os.symlink(outside, data / "usenet", target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks here")
    with pytest.raises(PathEscapeError):
        usenet.ensure_dirs(str(data), 911, 911)
    assert list(outside.iterdir()) == []


def test_the_data_root_is_never_created(tmp_path, chown):
    data = tmp_path / "data"
    with pytest.raises(FileNotFoundError):
        usenet.ensure_dirs(str(data), 911, 911)
    assert not data.exists() and chown.calls == []


def test_no_owner_without_root_or_the_seam(tmp_path, monkeypatch):
    """A daemon that is not root cannot chown: the dirs are still made, then left to its own uid."""
    monkeypatch.setattr(usenet, "CHOWN", None)
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)

    def refuse(path, uid, gid, **kw):  # a chown here would be caught, not silently ignored
        raise AssertionError("no chown without root")

    monkeypatch.setattr(os, "chown", refuse, raising=False)
    data = tmp_path / "data"
    data.mkdir()
    assert made(data) == ["usenet", "usenet/complete", "usenet/incomplete"]
