"""The ownership scan and apply (ownership.py)."""

import errno
import os
import shutil
import stat
import sys
from types import SimpleNamespace

import pytest

from stackhull.storage import ownership as own
from stackhull.storage.ownership import (
    Budget,
    CancelToken,
    OwnershipCancelled,
    PathEscapeError,
    RootSquashError,
    apply,
    resolve_roots,
    scan,
)

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd")
is_root = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root")
UID, GID = 4242, 4243


class Fake:
    """A stateful chown: records absolute paths and remembers what it 'fixed'."""

    def __init__(self, fail_at=None, on_call=None):
        self.calls, self.fixed, self.fail_at, self.on_call = [], set(), fail_at, on_call

    def __call__(self, name, uid, gid, *, dir_fd, follow_symlinks):
        assert follow_symlinks is False
        if self.fail_at is not None and len(self.calls) == self.fail_at:
            raise PermissionError(errno.EPERM, "squashed")
        path = os.path.join(os.readlink(f"/proc/self/fd/{dir_fd}"), name)
        self.calls.append(path)
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        self.fixed.add((st.st_dev, st.st_ino))
        if self.on_call:
            self.on_call(path)

    def wrong(self, st, uid, gid):
        return (st.st_dev, st.st_ino) not in self.fixed


@pytest.fixture
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setattr(own, "_wrong", f.wrong)
    return f


def run(root, chown, tmp_path, **kw):
    return apply([root], UID, GID, checkpoint_dir=tmp_path / "ckpt", chown=chown, **kw)


def tree(base, n=3):
    root = base / "root"
    (root / "d1" / "d2").mkdir(parents=True)
    for i in range(n):
        (root / f"f{i}").write_text("x")
        (root / "d1" / f"g{i}").write_text("y")
    (root / "d1" / "d2" / "h").write_text("z")
    return root


def flat(base, n):
    root = base / "root"
    root.mkdir()
    for i in range(n):
        (root / f"f{i:03d}").write_text("x")
    return root


def make_settings(tmp_path):
    paths = SimpleNamespace(config_root=str(tmp_path / "cfg"), data_root=str(tmp_path / "data"))
    return SimpleNamespace(paths=paths)


def test_resolve_roots(tmp_path):
    (tmp_path / "cfg" / "Heimdall").mkdir(parents=True)
    (tmp_path / "data").mkdir()
    roots = resolve_roots(make_settings(tmp_path), ["Heimdall"])
    assert roots == [tmp_path.joinpath("data").resolve(), tmp_path.joinpath("cfg", "Heimdall").resolve()]
    for bad in ("../etc", "a/b", ".x", "", "a\\b"):
        with pytest.raises(PathEscapeError):
            resolve_roots(make_settings(tmp_path), [bad])


def test_resolve_roots_rejects_symlinked_app_dir(tmp_path):
    (tmp_path / "cfg").mkdir()
    (tmp_path / "elsewhere").mkdir()
    try:
        os.symlink(tmp_path / "elsewhere", tmp_path / "cfg" / "App", target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks here")
    with pytest.raises(PathEscapeError):
        resolve_roots(make_settings(tmp_path), ["App"])


@linux
def test_never_follows_symlinks(tmp_path, fake):
    root = tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("s")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    (root / "filelink").symlink_to(outside / "secret")
    (root / "up").symlink_to("..", target_is_directory=True)
    before = os.stat(outside / "secret")
    run(root, fake, tmp_path)
    assert str(root / "dirlink") in fake.calls and str(root / "filelink") in fake.calls
    assert str(root / "up") in fake.calls
    assert not any(c.startswith((str(outside), str(root / "up") + os.sep)) for c in fake.calls)
    after = os.stat(outside / "secret")
    assert (before.st_uid, before.st_gid, before.st_mode) == (after.st_uid, after.st_gid, after.st_mode)


@linux
@is_root
def test_never_follows_symlinks_real_chown(tmp_path):
    root = tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("s")
    (root / "dirlink").symlink_to(outside, target_is_directory=True)
    modes = {p: stat.S_IMODE(os.lstat(p).st_mode) for p in root.rglob("*")}
    apply([root], UID, GID, checkpoint_dir=tmp_path / "ckpt")
    assert os.lstat(root / "dirlink").st_uid == UID
    assert os.stat(outside / "secret").st_uid == 0 and os.stat(outside).st_uid == 0
    assert os.lstat(root / "d1" / "d2" / "h").st_gid == GID
    assert modes == {p: stat.S_IMODE(os.lstat(p).st_mode) for p in modes}


@linux
def test_never_leaves_roots(tmp_path, fake, monkeypatch):
    root = tree(tmp_path)
    (root / "mnt").mkdir()
    (root / "mnt" / "inner").write_text("i")
    (root / "..x").write_text("dots")
    (root / "esc").symlink_to("../outside")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "f").write_text("o")
    real_stat = os.stat

    def other_device(path, *a, **kw):
        st = real_stat(path, *a, **kw)
        if path == "mnt" and kw.get("dir_fd") is not None:
            fields = list(st)
            fields[2] += 1  # st_dev
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(own.os, "stat", other_device)
    report = run(root, fake, tmp_path)
    assert report.skipped_mounts == 1
    assert fake.calls and all(c.startswith(str(root) + os.sep) for c in fake.calls)
    assert not any("inner" in c for c in fake.calls)


@linux
def test_swapped_dir_is_not_followed(tmp_path, fake, monkeypatch):
    root = tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("o")
    real_open = os.open
    swapped = []

    def swap_then_open(path, flags, *a, **kw):
        if path == "d1" and kw.get("dir_fd") is not None and not swapped:
            shutil.rmtree(root / "d1")
            (root / "d1").symlink_to(outside, target_is_directory=True)
            swapped.append(1)
        return real_open(path, flags, *a, **kw)

    monkeypatch.setattr(own.os, "open", swap_then_open)
    run(root, fake, tmp_path)
    assert swapped and not any(c.startswith(str(outside)) for c in fake.calls)


@linux
def test_only_wrong_entries_and_second_pass_is_empty(tmp_path, fake):
    root = tree(tmp_path)
    st = os.stat(root / "f0")
    fake.fixed.add((st.st_dev, st.st_ino))  # f0 already has the right owner
    first = run(root, fake, tmp_path)
    assert str(root / "f0") not in fake.calls and first.changed == len(fake.calls) == 8
    second = run(root, fake, tmp_path)
    assert second.changed == 0 and len(fake.calls) == 8 and second.seen == 9


@linux
def test_order_is_lexicographic_preorder(tmp_path, fake):
    root = tree(tmp_path)
    run(root, fake, tmp_path)
    rel = [tuple(os.path.relpath(c, root).split(os.sep)) for c in fake.calls]
    assert rel == sorted(rel)


@linux
def test_cancel_writes_checkpoint_and_resume(tmp_path, monkeypatch):
    monkeypatch.setattr(own, "CANCEL_EVERY", 50)
    root = flat(tmp_path, 300)
    token = CancelToken()
    first = Fake(on_call=lambda p: token.cancel() if p.endswith("f119") else None)
    monkeypatch.setattr(own, "_wrong", first.wrong)
    with pytest.raises(OwnershipCancelled):
        run(root, first, tmp_path, cancel=token)
    ckpt = list((tmp_path / "ckpt").glob("*.json"))
    assert len(ckpt) == 1
    assert stat.S_IMODE(ckpt[0].stat().st_mode) == 0o600
    second = Fake()
    monkeypatch.setattr(own, "_wrong", second.wrong)
    run(root, second, tmp_path)
    names = sorted(os.path.basename(c) for c in second.calls)
    assert names == [f"f{i:03d}" for i in range(150, 300)]  # cancel fired at entry 150
    assert not list((tmp_path / "ckpt").glob("*.json"))


@linux
def test_checkpoint_for_other_owner_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(own, "CANCEL_EVERY", 10)
    root = flat(tmp_path, 30)
    token = CancelToken()
    token.cancel()
    f1 = Fake()
    monkeypatch.setattr(own, "_wrong", f1.wrong)
    with pytest.raises(OwnershipCancelled):
        run(root, f1, tmp_path, cancel=token)
    f2 = Fake()
    monkeypatch.setattr(own, "_wrong", f2.wrong)
    apply([root], UID + 1, GID, checkpoint_dir=tmp_path / "ckpt", chown=f2)
    assert len(f2.calls) == 30


@linux
def test_eperm_raises_root_squash_and_keeps_checkpoint(tmp_path, monkeypatch):
    root = tree(tmp_path)
    f = Fake(fail_at=3)
    monkeypatch.setattr(own, "_wrong", f.wrong)
    with pytest.raises(RootSquashError) as exc:
        run(root, f, tmp_path)
    assert "squashes root" in str(exc.value) and exc.value.path.startswith(str(root))
    assert len(list((tmp_path / "ckpt").glob("*.json"))) == 1


@linux
def test_other_oserror_stops_with_path(tmp_path, fake):
    root = tree(tmp_path)

    def boom(name, uid, gid, **kw):
        raise OSError(errno.EIO, "disk")

    with pytest.raises(OSError, match="chown failed at"):
        run(root, boom, tmp_path)


@linux
def test_vanished_entry_is_counted(tmp_path, fake):
    root = tree(tmp_path)

    def gone(name, uid, gid, **kw):
        raise FileNotFoundError(errno.ENOENT, "gone")

    report = run(root, gone, tmp_path)
    assert report.vanished == 9 and report.changed == 0


@linux
def test_scan_counts_hardlinks_once(tmp_path):
    root = tmp_path / "root"
    (root / "d").mkdir(parents=True)
    (root / "a").write_text("12345")
    os.link(root / "a", root / "b")
    (root / "c").write_text("1")
    r = scan([root], os.getuid() + 1, os.getgid()).roots[0]
    assert r.entries == 3 and r.wrong == 3 and r.wrong_bytes == 6 and len(r.samples) == 3
    assert scan([root], os.getuid(), os.getgid()).wrong == 0


def _st(mode, uid, gid):
    return os.stat_result((mode, 1, 1, 1, uid, gid, 0, 0, 0, 0))


def test_managed_secret_rule():
    """Exactly a regular file 0:<pgid> mode 0640 is a manager-rendered secret."""
    reg = stat.S_IFREG
    assert own.managed_secret(_st(reg | 0o640, 0, GID), GID)
    assert not own.managed_secret(_st(reg | 0o640, 0, GID + 1), GID)  # another group
    assert not own.managed_secret(_st(reg | 0o640, 1234, GID), GID)  # not root-owned
    assert not own.managed_secret(_st(reg | 0o600, 0, GID), GID)  # another mode
    assert not own.managed_secret(_st(stat.S_IFDIR | 0o640, 0, GID), GID)  # not a file
    assert not own._wrong(_st(reg | 0o640, 0, GID), UID, GID)
    assert own._wrong(_st(reg | 0o640, 1234, 1234), UID, GID)


def owned_as(monkeypatch, names, uid, gid):
    """Make the walk see ``names`` as owned ``uid:gid`` (a non-root test cannot chown to 0)."""
    real = os.stat

    def fake(path, *a, **kw):
        st = real(path, *a, **kw)
        if kw.get("dir_fd") is not None and path in names:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, gid, st.st_size,
                                   int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
        return st

    monkeypatch.setattr(os, "stat", fake)


def secret_tree(tmp_path):
    root = tmp_path / "CrossSeed"
    (root / "config").mkdir(parents=True)
    js = root / "config" / "config.js"
    js.write_text("module.exports = {};\n")
    os.chmod(js, 0o640)
    return root


@linux
def test_scan_and_apply_skip_a_managed_secret_render(tmp_path, monkeypatch):
    """A 0:<pgid> 0640 secret render is neither counted nor chowned; the rest is."""
    root = secret_tree(tmp_path)
    uid, gid = os.getuid(), os.getgid()
    owned_as(monkeypatch, {"config.js"}, 0, gid)
    report = scan([root], uid, gid)
    assert report.wrong == 0 and report.roots[0].entries == 2
    chowned = []
    monkeypatch.setattr(os, "chown", lambda name, *a, **kw: chowned.append(name))
    rep = apply([root], uid, gid, checkpoint_dir=tmp_path / "ckpt")
    assert chowned == [] and rep.changed == 0


@linux
def test_the_same_file_with_a_foreign_owner_is_still_counted(tmp_path, monkeypatch):
    root = secret_tree(tmp_path)
    owned_as(monkeypatch, {"config.js"}, 1234, 1234)
    r = scan([root], os.getuid(), os.getgid()).roots[0]
    assert r.wrong == 1 and r.samples == [str(root / "config" / "config.js")]


@linux
def test_scan_tallies_entries_per_owner(tmp_path):
    root = flat(tmp_path, 4)
    r = scan([root], os.getuid() + 1, os.getgid()).roots[0]
    assert r.owners == {f"{os.getuid()}:{os.getgid()}": r.entries}


@linux
def test_scan_samples_are_capped(tmp_path):
    root = flat(tmp_path, 40)
    r = scan([root], os.getuid() + 1, os.getgid()).roots[0]
    assert r.wrong == 40 and len(r.samples) == 20


@linux
def test_scan_budget_and_cancel(tmp_path, monkeypatch):
    root = flat(tmp_path, 30)
    report = scan([root], 1, 1, budget=Budget(entries=10))
    assert report.truncated and report.entries == 10
    ticks = iter(range(1000))
    timed = scan([root], 1, 1, budget=Budget(entries=999, seconds=3), clock=lambda: next(ticks))
    assert timed.truncated
    monkeypatch.setattr(own, "CANCEL_EVERY", 5)
    token = CancelToken()
    token.cancel()
    with pytest.raises(OwnershipCancelled):
        scan([root], 1, 1, cancel=token)


@linux
def test_progress_is_throttled(tmp_path, fake):
    root = flat(tmp_path, 100)

    class Clock:
        t = 0.0

        def __call__(self):
            self.t += 0.1
            return self.t

    seen = []
    run(root, fake, tmp_path, progress=lambda d, total, r: seen.append((d, total)), clock=Clock(),
        total_estimate=100)  # fmt: skip
    assert 15 <= len(seen) <= 21 and seen == sorted(seen) and seen[0][1] == 100


@linux
def test_modes_unchanged(tmp_path, fake):
    root = tree(tmp_path)
    os.chmod(root / "f0", 0o640)
    before = {p: stat.S_IMODE(os.lstat(p).st_mode) for p in root.rglob("*")}
    run(root, fake, tmp_path)
    assert before == {p: stat.S_IMODE(os.lstat(p).st_mode) for p in root.rglob("*")}


def test_cancel_token():
    t = CancelToken()
    assert not t.cancelled
    t.cancel()
    assert t.cancelled
