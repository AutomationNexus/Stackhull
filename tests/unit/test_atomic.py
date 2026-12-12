import os

import pytest

from stackhull.core.atomic import atomic_write


def _tmps(d):
    return [p.name for p in d.iterdir() if ".tmp-" in p.name]


def test_write_and_overwrite(tmp_path):
    f = tmp_path / "a"
    atomic_write(f, b"one")
    atomic_write(f, b"two")
    assert f.read_bytes() == b"two"
    assert _tmps(tmp_path) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_mode_is_applied(tmp_path):
    f = tmp_path / "a"
    atomic_write(f, b"x")
    assert (f.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("target", ["replace", "write"])
def test_failure_leaves_target_untouched(tmp_path, monkeypatch, target):
    f = tmp_path / "a"
    atomic_write(f, b"old")

    def boom(*a, **k):
        raise OSError("boom")

    monkeypatch.setattr(os, target, boom)
    with pytest.raises(OSError, match="boom"):
        atomic_write(f, b"new")
    monkeypatch.undo()
    assert f.read_bytes() == b"old"
    assert _tmps(tmp_path) == []


def test_no_temp_files_left(tmp_path, monkeypatch):
    f = tmp_path / "a"
    atomic_write(f, b"x")
    assert _tmps(tmp_path) == []

    def boom(*a, **k):
        raise OSError("boom")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="boom"):
        atomic_write(f, b"y")
    assert _tmps(tmp_path) == []


def test_a_failing_cleanup_keeps_the_original_error(tmp_path, monkeypatch):
    f = tmp_path / "a"
    atomic_write(f, b"old")

    def boom(*a, **k):
        raise OSError("write")

    def stubborn(*a, **k):
        raise OSError("cleanup")

    monkeypatch.setattr(os, "write", boom)
    monkeypatch.setattr(os, "unlink", stubborn)
    with pytest.raises(OSError, match="write"):
        atomic_write(f, b"new")
    monkeypatch.undo()
    assert f.read_bytes() == b"old"
