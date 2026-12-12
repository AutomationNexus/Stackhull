"""WP-07: the storage preflight checks (preflight.py)."""

import errno
import os
import sys
from types import SimpleNamespace

import pytest

from stackhull.core import checks
from stackhull.core.checks import CheckContext
from stackhull.storage import ownership
from stackhull.storage import preflight as pf
from stackhull.storage.layout import create_layout

GIB = 1 << 30
MIB = 1 << 20
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd")


class FakeHost:
    def __init__(self, mounts="", euid=0):
        self.mounts, self.euid = mounts, euid

    def read_text(self, path):
        return self.mounts if path == "/proc/mounts" else None

    def geteuid(self):
        return self.euid


def make_ctx(tmp_path, host=None):
    media = SimpleNamespace(puid=911, pgid=911, categories=["tv"], libraries=["shows"])
    paths = SimpleNamespace(config_root=str(tmp_path / "config"), data_root=str(tmp_path / "data"))
    state = SimpleNamespace(root=tmp_path / "state")
    return CheckContext(SimpleNamespace(paths=paths, media=media), None, state, 8080, host or FakeHost())


def no_chown(path, uid, gid, **kw):
    pass


@pytest.fixture
def built(tmp_path):
    (tmp_path / "state").mkdir()
    ctx = make_ctx(tmp_path)
    create_layout(ctx.settings, chown=no_chown)
    return ctx


def listing(ctx, top):
    return os.listdir(os.path.join(os.path.realpath(ctx.settings.paths.data_root), top))


def test_registered_in_the_shared_runner():
    ids = {i for i in checks._REGISTRY if i.startswith("storage.")}
    names = ("mountpoint", "roots", "free_space", "fs_type", "same_device", "hardlink",
             "root_squash", "layout", "ownership", "transcode_capacity")  # fmt: skip
    assert ids == {f"storage.{n}" for n in names}
    assert checks._REGISTRY["storage.roots"].phases >= {"setup", "doctor"}
    for n in ("mountpoint", "same_device", "hardlink"):  # R58/R13: also gate setup and install
        assert checks._REGISTRY[f"storage.{n}"].phases == {"setup", "install", "doctor"}
    assert checks._REGISTRY["storage.transcode_capacity"].phases == {"doctor"}  # never a blocker


def test_roots_missing_uses_nearest_ancestor(tmp_path):
    res = pf.check_roots(make_ctx(tmp_path))
    assert res.status == "ok" and "nearest existing ancestor" in res.summary


def test_roots_existing_and_nested(tmp_path, built):
    assert pf.check_roots(built).status == "ok"
    built.settings.paths.config_root = str(tmp_path / "data" / "config")
    res = pf.check_roots(built)
    assert res.status == "fail" and "must not be inside" in res.summary


def test_roots_file_is_not_a_directory(tmp_path):
    (tmp_path / "config").write_text("x")
    assert pf.check_roots(make_ctx(tmp_path)).status == "fail"


@pytest.mark.parametrize(
    ("data_free", "other_free", "status"),
    [
        (100 * GIB, 10 * GIB, "ok"),
        (9 * GIB, 10 * GIB, "warn"),  # data below 10 GiB
        (40 * GIB, 10 * GIB, "warn"),  # data below 5 % of 1000 GiB
        (900 * MIB, 10 * GIB, "fail"),  # data below 1 GiB
        (100 * GIB, 1 * GIB, "warn"),  # config/state below 2 GiB
        (100 * GIB, 100 * MIB, "fail"),  # config/state below 200 MiB
    ],
)
def test_free_space_thresholds(tmp_path, monkeypatch, data_free, other_free, status):
    for d in ("data", "config", "state"):
        (tmp_path / d).mkdir()
    fake = lambda p: (data_free, 1000 * GIB) if p.endswith("data") else (other_free, 100 * GIB)  # noqa: E731
    monkeypatch.setattr(pf, "_free", fake)
    assert pf.check_free_space(make_ctx(tmp_path)).status == status


MOUNTS = (
    "/dev/sda1 / ext4 rw 0 0\n"
    "srv:/export /srv/data nfs4 rw 0 0\n"
    "/dev/sdb1 /srv/data/my\\040disk xfs rw 0 0\n"
    "tmpfs /srv/data/tmp tmpfs rw 0 0\n"
)


def test_mount_for_longest_prefix():
    assert pf.mount_for("/srv/data/tv", MOUNTS) == ("/srv/data", "nfs4")
    assert pf.mount_for("/srv/data/my disk/x", MOUNTS) == ("/srv/data/my disk", "xfs")
    assert pf.mount_for("/srv/data/my disks/x", MOUNTS) == ("/srv/data", "nfs4")
    assert pf.mount_for("/srv/data/tmp/x/y", MOUNTS) == ("/srv/data/tmp", "tmpfs")
    assert pf.mount_for("/home/x", MOUNTS) == ("/", "ext4")


def test_fs_type_check(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_real", lambda p: p)
    ctx = make_ctx(tmp_path, FakeHost(MOUNTS))
    ctx.settings.paths.data_root = "/srv/data/tmp"
    ctx.settings.paths.config_root = "/srv/data/cfg"
    res = pf.check_fs_type(ctx)
    assert res.status == "warn" and "lost on reboot" in res.summary
    assert res.data["fs_type"] == {"config_root": "nfs4", "data_root": "tmpfs"}
    ctx.settings.paths.data_root = "/srv/data/media"
    assert pf.check_fs_type(ctx).status == "ok"
    assert pf.check_fs_type(make_ctx(tmp_path, FakeHost(None))).status == "warn"


def test_layout_missing_warns_with_skipped(tmp_path):
    ctx = make_ctx(tmp_path)
    for fn in (pf.check_same_device, pf.check_hardlink):
        res = fn(ctx)
        assert res.status == "warn" and res.data["skipped"] and res.hint == "run cs setup"
    res = pf.check_layout(ctx)
    assert res.status == "warn" and res.hint == "run cs setup" and res.data["skipped"]


def test_same_device_fails_on_differing_dev(built, monkeypatch):
    assert pf.check_same_device(built).status == "ok"
    monkeypatch.setattr(pf, "_dev", lambda p: 2 if os.path.basename(p) == "media" else 1)
    res = pf.check_same_device(built)
    assert res.status == "fail" and "mounted once" in res.hint and res.data["st_dev"]["media"] == 2


def test_hardlink_passes_and_leaves_nothing(built):
    res = pf.check_hardlink(built)
    assert res.status == "ok", res
    for top in ("torrents", "media", "cross-seeds"):
        assert not [n for n in listing(built, top) if n.startswith(".cs-linktest-")]


def test_hardlink_exdev_fails_with_hint(built, monkeypatch):
    def exdev(src, dst):
        raise OSError(errno.EXDEV, "cross-device")

    monkeypatch.setattr(os, "link", exdev)
    res = pf.check_hardlink(built)
    assert res.status == "fail" and "different mounts" in res.summary and "one filesystem" in res.hint
    assert not [n for n in listing(built, "torrents") if n.startswith(".cs-linktest-")]


def test_hardlink_other_error_names_errno(built, monkeypatch):
    def denied(src, dst):
        raise OSError(errno.EPERM, "no")

    monkeypatch.setattr(os, "link", denied)
    res = pf.check_hardlink(built)
    assert res.status == "fail" and "EPERM" in res.summary


def test_root_squash_warns_when_not_root(built):
    built.host = FakeHost(euid=1000)
    res = pf.check_root_squash(built)
    assert res.status == "warn" and res.data["skipped"]


def test_root_squash_fails_with_export_hint_on_nfs4(tmp_path, built, monkeypatch):
    monkeypatch.setattr(pf, "_real", lambda p: p.replace("\\", "/"))
    data = str(tmp_path).replace("\\", "/")
    built.host = FakeHost(f"srv:/export {data} nfs4 rw 0 0\n", euid=0)

    def eperm(path, uid, gid):
        raise OSError(errno.EPERM, "squashed")

    monkeypatch.setattr(pf, "_chown", eperm)
    res = pf.check_root_squash(built)
    assert res.status == "fail" and res.hint == pf._EXPORT
    assert not [n for n in os.listdir(tmp_path / "config") if n.startswith(".cs-chowntest-")]


def test_root_squash_passes_when_owner_sticks(built, monkeypatch):
    built.host = FakeHost(euid=0)
    chowned = set()
    real_lstat = os.lstat

    def lstat(path):
        st = real_lstat(path)
        if path in chowned:
            fields = list(st)
            fields[4], fields[5] = 911, 911
            return os.stat_result(fields)
        return st

    monkeypatch.setattr(pf, "_chown", lambda p, u, g: chowned.add(p))
    monkeypatch.setattr(os, "lstat", lstat)
    assert pf.check_root_squash(built).status == "ok"


def test_root_squash_other_owner_is_squashed(built, monkeypatch):
    built.host = FakeHost(euid=0)
    monkeypatch.setattr(pf, "_chown", lambda p, u, g: None)  # "succeeds", owner unchanged
    if hasattr(os, "geteuid") and os.geteuid() == 911:
        pytest.skip("the runner already owns files as 911")
    res = pf.check_root_squash(built)
    assert res.status == "fail" and "root cannot chown" in res.summary


def test_layout_check(built, monkeypatch):
    owner = {"uid": 911}
    real_stat = os.stat

    def fake_stat(path, *a, **kw):
        st = real_stat(path, *a, **kw)
        fields = list(st)
        fields[0] = (fields[0] & ~0o7777) | 0o775
        fields[4], fields[5] = owner["uid"], 911
        return os.stat_result(fields)

    monkeypatch.setattr(os, "stat", fake_stat)
    assert pf.check_layout(built).status == "ok"
    owner["uid"] = 0
    res = pf.check_layout(built)
    assert res.status == "warn" and "ownership fix" in res.hint and len(res.data["wrong"]) == 5


@pytest.mark.parametrize(
    ("uid", "mode", "summary", "hint_has", "hint_lacks"),
    [
        (911, 0o755, "are not mode 0775", ["Re-create layout"], ["ownership fix", "by hand"]),
        (0, 0o755, "with another owner", ["ownership fix", "then Re-create layout"], ["by hand"]),
        (911, 0o777, "are not mode 0775", ["chmod 0775 it by hand"], ["ownership fix", "Re-create layout"]),
        (0, 0o775, "with another owner", ["ownership fix"], ["Re-create layout", "by hand"]),
        (0, 0o777, "with another owner", ["ownership fix", "by hand"], ["Re-create layout"]),
    ],
)
def test_layout_hint_names_the_action_that_clears_it(built, monkeypatch, uid, mode, summary, hint_has, hint_lacks):
    """WP-167: a mode-only mismatch points to Re-create layout, never to the ownership fix (which keeps modes)."""
    real_stat = os.stat

    def fake_stat(path, *a, **kw):
        fields = list(real_stat(path, *a, **kw))
        fields[0] = (fields[0] & ~0o7777) | mode
        fields[4], fields[5] = uid, 911
        return os.stat_result(fields)

    monkeypatch.setattr(os, "stat", fake_stat)
    res = pf.check_layout(built)
    assert res.status == "warn" and summary in res.summary, res
    assert all(h in res.hint for h in hint_has) and not any(h in res.hint for h in hint_lacks), res.hint


@linux
def test_ownership_check_truncates_and_warns(built, monkeypatch):
    data = built.settings.paths.data_root
    for i in range(30):
        open(os.path.join(data, f"f{i}"), "w").close()
    real = ownership.Budget
    monkeypatch.setattr(ownership, "Budget", lambda: real(entries=10))
    res = pf.check_ownership(built)
    assert res.status == "warn" and res.data["truncated"] is True
    assert "ownership fix" in res.hint


@linux
def test_ownership_check_ok_when_owned(built):
    built.settings.media.puid, built.settings.media.pgid = os.getuid(), os.getgid()
    res = pf.check_ownership(built)
    assert res.status == "ok" and res.data["truncated"] is False
