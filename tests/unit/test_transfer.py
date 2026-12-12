"""The switch transfer engine: path safety, owner, mode, hashes."""

from __future__ import annotations

import hashlib
import os
import stat
from types import SimpleNamespace

import pytest

from stackhull.apps.manifest import TransferFile
from stackhull.lifecycle import transfer
from stackhull.lifecycle.transfer import TransferError, apply_recipe, hash_files, target_owner

posix = pytest.mark.skipif(os.name == "nt", reason="modes and owners need POSIX")
OWNER = (911, 912)


class Ctx:
    def __init__(self):
        self.lines = []

    def log(self, line):
        self.lines.append(line)


@pytest.fixture
def dirs(tmp_path):
    src, dst = tmp_path / "old", tmp_path / "new"
    src.mkdir()
    dst.mkdir()
    return src, dst


@pytest.fixture
def chowns(monkeypatch):
    """Record every chown and, on Linux CI as root, still apply none (the ids are fake)."""
    seen = []

    def fake(target, owner):
        seen.append(owner)

    monkeypatch.setattr(transfer, "_chown", fake)
    monkeypatch.setattr(transfer, "_check_owner", lambda *a: None)
    return seen


def tf(src, dst, **kw):
    return TransferFile(src=src, dst=dst, **kw)


def run(dirs, *files, owner=OWNER):
    src, dst = dirs
    ctx = Ctx()
    return apply_recipe(ctx, list(files), source_root=src, target_root=dst, owner=owner), ctx


def test_carries_a_file_with_hash_and_logs_no_content(dirs, chowns):
    src, dst = dirs
    (src / "server").mkdir()
    (src / "server" / "id_ed25519").write_bytes(b"SECRET-KEY-BYTES")
    rep, ctx = run(dirs, tf("server/id_ed25519", "data/id_ed25519"))
    assert (dst / "data" / "id_ed25519").read_bytes() == b"SECRET-KEY-BYTES"
    assert rep.carried == ("data/id_ed25519",) and rep.not_carried == ()
    assert rep.sha256 == {"data/id_ed25519": hashlib.sha256(b"SECRET-KEY-BYTES").hexdigest()}
    assert "SECRET" not in " ".join(ctx.lines)
    assert chowns and set(chowns) == {OWNER}


def test_missing_optional_is_reported_and_required_raises_before_any_write(dirs, chowns):
    src, dst = dirs
    (src / "a").write_bytes(b"1")
    rep, _ = run(dirs, tf("a", "a"), tf("db", "db", required=False))
    assert rep.carried == ("a",) and rep.not_carried == ("db",)
    (dst / "a").unlink()
    with pytest.raises(TransferError, match="missing: gone"):
        run(dirs, tf("a", "a"), tf("gone", "gone"))
    assert not (dst / "a").exists()  # nothing was written


def test_dir_kind_copies_a_tree(dirs, chowns):
    src, dst = dirs
    (src / "d" / "sub").mkdir(parents=True)
    (src / "d" / "x").write_bytes(b"x")
    (src / "d" / "sub" / "y").write_bytes(b"y")
    rep, _ = run(dirs, tf("d", "out/d", kind="dir"))
    assert (dst / "out" / "d" / "sub" / "y").read_bytes() == b"y"
    assert sorted(rep.sha256) == ["out/d/sub/y", "out/d/x"]


@pytest.mark.parametrize("bad", ["../x", "a/../x", "/etc/passwd", "a\\b", "", "a//b", "a\0b"])
def test_dotdot_and_absolute_never_parse(dirs, bad):
    with pytest.raises(TransferError, match="plain relative path"):
        run(dirs, SimpleNamespace(src=bad, dst="x", kind="file", required=True))
    with pytest.raises(TransferError, match="plain relative path"):
        run(dirs, SimpleNamespace(src="x", dst=bad, kind="file", required=True))


def _link(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")


def test_symlink_as_source_file_refused(dirs, chowns, tmp_path):
    src, dst = dirs
    (tmp_path / "outside").write_bytes(b"x")
    _link(tmp_path / "outside", src / "key")
    with pytest.raises(TransferError, match="symbolic link"):
        run(dirs, tf("key", "key"))
    assert not (dst / "key").exists()


def test_symlinked_source_dir_component_refused(dirs, chowns, tmp_path):
    src, _ = dirs
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "key").write_bytes(b"x")
    _link(tmp_path / "elsewhere", src / "server")
    with pytest.raises(TransferError):
        run(dirs, tf("server/key", "key"))


def test_symlink_inside_a_source_tree_refused_before_any_write(dirs, chowns, tmp_path):
    src, dst = dirs
    (src / "d").mkdir()
    (src / "d" / "ok").write_bytes(b"1")
    (tmp_path / "outside").write_bytes(b"x")
    _link(tmp_path / "outside", src / "d" / "evil")
    with pytest.raises(TransferError, match="symbolic link"):
        run(dirs, tf("d", "d", kind="dir"))
    assert not (dst / "d").exists()


def test_symlink_in_destination_refused(dirs, chowns, tmp_path):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    (tmp_path / "victim").write_bytes(b"keep")
    _link(tmp_path / "victim", dst / "k")
    with pytest.raises(TransferError, match="symbolic link"):
        run(dirs, tf("k", "k"))
    assert (tmp_path / "victim").read_bytes() == b"keep"


def test_symlinked_destination_dir_refused(dirs, chowns, tmp_path):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    (tmp_path / "escape").mkdir()
    _link(tmp_path / "escape", dst / "data")
    with pytest.raises(TransferError):
        run(dirs, tf("k", "data/k"))
    assert not (tmp_path / "escape" / "k").exists()


def test_a_dir_where_a_file_goes_is_refused(dirs, chowns):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    (dst / "k").mkdir()
    with pytest.raises(TransferError, match="wrong type"):
        run(dirs, tf("k", "k"))


@posix
def test_mode_kept_exactly(dirs, chowns):
    src, dst = dirs
    (src / "key").write_bytes(b"k")
    (src / "key").chmod(0o600)
    (src / "pub").write_bytes(b"p")
    (src / "pub").chmod(0o644)
    run(dirs, tf("key", "key"), tf("pub", "pub"))
    assert stat.S_IMODE((dst / "key").stat().st_mode) == 0o600
    assert stat.S_IMODE((dst / "pub").stat().st_mode) == 0o644


@posix
def test_mtime_is_preserved(dirs, chowns):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    os.utime(src / "k", ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
    run(dirs, tf("k", "k"))
    assert (dst / "k").stat().st_mtime_ns == 1_600_000_000_000_000_000


@pytest.mark.parametrize(("runs_as", "want"), [("image", (0, 0)), ("uid", (1000, 1001))])
def test_owner_comes_from_the_target(runs_as, want):
    assert target_owner(runs_as, 1000, 1001) == want


def test_the_targets_explicit_owner_wins():
    """A manifest that sets ``owner`` (a non-root image, e.g. Stalwart g1) copies files as that id."""
    assert target_owner("image", 1000, 1001, owner="2000:2000") == (2000, 2000)
    assert target_owner("uid", 1000, 1001, owner="2000:2000") == (2000, 2000)


def test_the_owner_passed_is_the_one_applied(dirs, chowns):
    src, _ = dirs
    (src / "k").write_bytes(b"1")
    run(dirs, tf("k", "p/k"), owner=(0, 0))
    assert set(chowns) == {(0, 0)}  # the parent dir and the file


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root and POSIX")
def test_real_chown_on_linux_ci(dirs):
    src, dst = dirs
    (src / "d").mkdir()
    (src / "d" / "k").write_bytes(b"1")
    run(dirs, tf("d", "d", kind="dir"), tf("d/k", "top", required=True), owner=(4242, 4243))
    for rel in ("d", "d/k", "top"):
        st = (dst / rel).stat()
        assert (st.st_uid, st.st_gid) == (4242, 4243)


def test_a_hash_mismatch_raises_and_cleans_up(dirs, chowns, monkeypatch):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    monkeypatch.setattr(transfer, "_hash_fd", lambda fd: (os.close(fd), "0" * 64)[1])
    with pytest.raises(TransferError, match="sha256"):
        run(dirs, tf("k", "k"))
    assert not (dst / "k").exists()
    assert not [p for p in dst.iterdir() if ".cs-transfer" in p.name]


def test_hash_files(dirs):
    src, _ = dirs
    (src / "s").mkdir()
    (src / "s" / "k").write_bytes(b"abc")
    got = hash_files(src, ["s/k", "s/none", "nodir/x"])
    assert got == {"s/k": hashlib.sha256(b"abc").hexdigest()}
    with pytest.raises(TransferError):
        hash_files(src, ["../x"])


def test_hash_files_refuses_a_link(dirs, tmp_path):
    src, _ = dirs
    (tmp_path / "o").write_bytes(b"x")
    _link(tmp_path / "o", src / "k")
    with pytest.raises(TransferError):
        hash_files(src, ["k"])


# --- review fixes: rollback, temp names, fd hygiene, depth -------------------------------------


def fail_second_hash(monkeypatch):
    """Make the copy of the second file fail its sha256 re-check (the first one passes)."""
    real, calls = transfer._hash_fd, []

    def flaky(fd):
        calls.append(1)
        if len(calls) == 2:
            os.close(fd)
            return "0" * 64
        return real(fd)

    monkeypatch.setattr(transfer, "_hash_fd", flaky)


def listing(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


@pytest.mark.parametrize("hardlinks", [True, False])
def test_a_failure_restores_replaced_files_and_removes_only_what_it_created(dirs, chowns, monkeypatch, hardlinks):
    src, dst = dirs
    (src / "a").write_bytes(b"new-a")
    (src / "b").write_bytes(b"new-b")
    (dst / "a").write_bytes(b"old-a")  # exists before: the copy replaces it
    (dst / "keep").write_bytes(b"mine")
    if not hardlinks:
        monkeypatch.setattr(os, "link", lambda *a, **k: (_ for _ in ()).throw(OSError("no links")))
    fail_second_hash(monkeypatch)
    with pytest.raises(TransferError, match="sha256"):
        run(dirs, tf("a", "a"), tf("b", "made/deep/b"))
    assert (dst / "a").read_bytes() == b"old-a"
    assert (dst / "keep").read_bytes() == b"mine"
    assert listing(dst) == ["a", "keep"]  # no backup, no temp, the dirs it created are gone


def test_success_drops_the_backups(dirs, chowns):
    src, dst = dirs
    (src / "a").write_bytes(b"new")
    (dst / "a").write_bytes(b"old")
    run(dirs, tf("a", "a"))
    assert (dst / "a").read_bytes() == b"new"
    assert listing(dst) == ["a"]


def test_a_dir_tree_over_existing_files_rolls_back(dirs, chowns, monkeypatch):
    src, dst = dirs
    (src / "t").mkdir()
    (src / "t" / "x").write_bytes(b"1")
    (src / "t" / "y").write_bytes(b"2")
    (dst / "t").mkdir()
    (dst / "t" / "x").write_bytes(b"old-x")
    fail_second_hash(monkeypatch)
    with pytest.raises(TransferError, match="sha256"):
        run(dirs, tf("t", "t", kind="dir"))
    assert listing(dst) == ["t", str(os.path.join("t", "x"))]
    assert (dst / "t" / "x").read_bytes() == b"old-x"


def test_cleanup_failures_are_reported_as_paths_only(dirs, chowns, monkeypatch):
    src, dst = dirs
    (src / "k").write_bytes(b"SECRET-CONTENT")
    monkeypatch.setattr(transfer, "_hash_fd", lambda fd: (os.close(fd), "0" * 64)[1])

    def refuse(self, name):
        raise PermissionError("denied")

    monkeypatch.setattr(transfer._Dir, "unlink", refuse)
    with pytest.raises(TransferError) as ei:
        run(dirs, tf("k", "sub/k"))
    msg = str(ei.value)
    assert "sha256" in msg and "could not undo" in msg and "may be dirty" in msg
    assert "k" in msg and "SECRET-CONTENT" not in msg and str(dst) not in msg


@pytest.mark.skipif(not transfer._USE_FD, reason="needs dir_fd")
def test_rollback_goes_through_the_pinned_fd_not_the_path(dirs, chowns, monkeypatch, tmp_path):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    moved = tmp_path / "moved"

    def swap_then_fail(fd):  # the target path now points at another dir; the pinned fd is the old one
        os.close(fd)
        os.rename(dst, moved)
        dst.mkdir()
        (dst / "k").write_bytes(b"decoy")
        return "0" * 64

    monkeypatch.setattr(transfer, "_hash_fd", swap_then_fail)
    with pytest.raises(TransferError, match="sha256"):
        run(dirs, tf("k", "k"))
    assert (dst / "k").read_bytes() == b"decoy"  # never unlinked through the path
    assert listing(moved) == []


def test_a_stale_temp_is_never_touched_and_never_deleted(dirs, chowns, monkeypatch):
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    stale = dst / ".k.cs-transfer-stale"
    stale.write_bytes(b"not ours")
    names = iter([".k.cs-transfer-stale", ".k.cs-transfer-fresh"])
    monkeypatch.setattr(transfer, "_temp_name", lambda d: next(names))
    run(dirs, tf("k", "k"))
    assert stale.read_bytes() == b"not ours" and (dst / "k").read_bytes() == b"1"
    assert listing(dst) == [".k.cs-transfer-stale", "k"]
    # and a failure afterwards still leaves it alone
    (dst / "k").unlink()
    names2 = iter([".k.cs-transfer-stale", ".k.cs-transfer-fresh"])
    monkeypatch.setattr(transfer, "_temp_name", lambda d: next(names2))
    monkeypatch.setattr(transfer, "_hash_fd", lambda fd: (os.close(fd), "0" * 64)[1])
    with pytest.raises(TransferError):
        run(dirs, tf("k", "k"))
    assert stale.read_bytes() == b"not ours" and listing(dst) == [".k.cs-transfer-stale"]


def test_a_long_name_gets_a_short_fixed_temp_name(dirs, chowns, monkeypatch):
    name = "n" * 250
    tmp = transfer._temp_name(name)
    assert len(tmp.encode()) <= 255 and tmp.startswith(".cs-tx-") and name not in tmp
    assert transfer._temp_name("short").startswith(".short.cs-transfer-")
    src, dst = dirs
    (src / "k").write_bytes(b"1")
    monkeypatch.setattr(transfer, "_NAME_MAX", 20)
    run(dirs, tf("k", "m" * 30))
    assert (dst / ("m" * 30)).read_bytes() == b"1" and len(listing(dst)) == 1


def test_an_os_error_is_a_transfer_error(dirs, chowns):
    src, _ = dirs
    (src / "k").write_bytes(b"1")
    with pytest.raises(TransferError):
        run(dirs, tf("k", "x" * 300))


def test_the_source_walk_is_closed_when_the_destination_walk_raises(dirs, chowns, monkeypatch):
    src, _ = dirs
    (src / "d").mkdir()
    (src / "d" / "k").write_bytes(b"1")
    real_walk, real_close, closed, walked = transfer._walk_to, transfer._Dir.close, [], []

    def walk(base, parts, **kw):
        if kw.get("create"):
            raise OSError("boom")
        d = real_walk(base, parts, **kw)
        walked.append(d)
        return d

    monkeypatch.setattr(transfer, "_walk_to", walk)
    monkeypatch.setattr(transfer._Dir, "close", lambda self: (closed.append(self), real_close(self))[1])
    with pytest.raises(TransferError):
        run(dirs, tf("d/k", "k"))
    sp = [d for d in walked if d.rel == ("d",)]
    assert sp and sp[0] in closed


def test_a_too_deep_tree_is_a_transfer_error_not_a_recursion_error(dirs, chowns):
    import inspect
    import sys

    src, dst = dirs
    deep = src / "t"
    deep.mkdir()
    cur = deep
    for _ in range(40):
        cur = cur / "d"
        cur.mkdir()
    (cur / "f").write_bytes(b"1")
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(len(inspect.stack()) + 25)
    try:
        with pytest.raises(TransferError, match="too deeply"):
            run(dirs, tf("t", "t", kind="dir"))
    finally:
        sys.setrecursionlimit(old)
    assert listing(dst) == []
