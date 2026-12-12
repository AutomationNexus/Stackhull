"""Fail-closed setup/layout and the ``storage.mountpoint`` mount-table contract.

Every fixture is a synthetic mount record: no real host, no ``/dev/sdX``, no network.
"""

from __future__ import annotations

import copy
import os
import secrets
import time
from types import SimpleNamespace

import pytest
from _cli_helpers import CliHost

from stackhull.core import checks
from stackhull.core import mountinfo
from stackhull.core import setup as core_setup
from stackhull.core.checks import CheckContext, checks_document
from stackhull.core.mountinfo import MountIdentity, MountRequirement, read_table
from stackhull.core.setup import SetupError, SetupValues, run_setup
from stackhull.storage import preflight as pf
from stackhull.storage.layout import (
    MountUnavailableError,
    create_layout,
    ensure_app_config_dirs,
)

ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
NFS = ROOT + "36 35 0:32 / /srv/data rw shared:3 - nfs4 srv.example.com:/export rw,vers=4.2\n"
WRONG_FS = ROOT + "36 35 0:32 / /srv/data rw shared:3 - xfs srv.example.com:/export rw\n"
WRONG_SOURCE = ROOT + "36 35 0:32 / /srv/data rw shared:3 - nfs4 other.example.com:/export rw\n"
linux = pytest.mark.linux  # tests/conftest.py skips it off Linux; `-m linux` selects it


def nfs(**identity):
    return MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4", **identity))


def optional():
    return MountRequirement(policy="optional_external")


class Host:
    """A host probe with a synthetic mount table; it records every file read."""

    def __init__(self, mountinfo_text=None, euid=0):
        self.mountinfo, self.euid, self.reads = mountinfo_text, euid, []

    def read_text(self, path):
        self.reads.append(path)
        if path == "/proc/self/mountinfo":
            return self.mountinfo
        return None

    def geteuid(self):
        return self.euid


def make_settings(config="/srv/config", data="/srv/data", mounts=None, backup=None):
    paths = SimpleNamespace(config_root=config, data_root=data, backup_target=backup,
                            mounts=mounts or {})  # fmt: skip
    media = SimpleNamespace(puid=911, pgid=911, categories=["tv"], libraries=["shows"])
    return SimpleNamespace(paths=paths, media=media)


def ctx_for(settings=None, host=None):
    return CheckContext(settings or make_settings(), None, None, 8080, host or Host(ROOT))


def table(text):
    return read_table(lambda _path: text)


def chown(*_a, **_k):
    pass


def test_check_is_registered_for_setup_install_and_doctor():
    assert checks._REGISTRY["storage.mountpoint"].phases == {"setup", "install", "doctor"}
    assert checks._REGISTRY["storage.transcode_capacity"].phases == {"doctor"}
    doc = checks_document([pf.check_mountpoint(ctx_for())])
    assert doc["checks"][0]["id"] == "storage.mountpoint"
    assert doc["checks"][0]["status"] == "ok"


def test_no_declaration_is_ok_and_never_reads_the_table():
    host = Host(NFS)
    res = pf.check_mountpoint(ctx_for(host=host))
    assert res.status == "ok" and res.data["declared"] == {}
    assert host.reads == []


def test_a_matching_required_mount_passes():
    settings = make_settings(data="/srv/data", mounts={"data_root": nfs()})
    res = pf.check_mountpoint(ctx_for(settings, Host(NFS)))
    assert res.status == "ok"
    assert res.data["declared"]["data_root"]["state"] == "matched"


def test_a_normal_directory_fails_and_names_the_mountpoint():
    settings = make_settings(data="/srv/data", mounts={"data_root": nfs()})
    res = pf.check_mountpoint(ctx_for(settings, Host(ROOT)))
    assert res.status == "fail"
    assert "/srv/data" in res.summary and "required_external" in res.summary
    assert "mount the declared filesystem there" in res.summary
    assert res.data["declared"]["data_root"]["state"] == "absent"


def test_wrong_filesystem_type_fails():
    settings = make_settings(data="/srv/data", mounts={"data_root": nfs()})
    res = pf.check_mountpoint(ctx_for(settings, Host(WRONG_FS)))
    assert res.status == "fail" and "fstype" in res.summary


def test_wrong_source_fails():
    settings = make_settings(data="/srv/data",
                             mounts={"data_root": nfs(source="srv.example.com:/export")})  # fmt: skip
    res = pf.check_mountpoint(ctx_for(settings, Host(WRONG_SOURCE)))
    assert res.status == "fail" and "source" in res.summary


def test_an_unavailable_table_fails_closed():
    settings = make_settings(data="/srv/data", mounts={"data_root": nfs()})
    res = pf.check_mountpoint(ctx_for(settings, Host(None)))
    assert res.status == "fail" and "mount table is unavailable" in res.summary


def test_an_optional_mount_that_is_absent_only_warns():
    settings = make_settings(data="/srv/data", mounts={"data_root": optional()})
    res = pf.check_mountpoint(ctx_for(settings, Host(ROOT)))
    assert res.status == "warn" and "optional_external" in res.summary


def test_backup_target_declarations_are_checked_too():
    settings = make_settings(backup="/srv/backup", mounts={"backup_target": nfs()})
    res = pf.check_mountpoint(ctx_for(settings, Host(ROOT)))
    assert res.status == "fail" and "/srv/backup" in res.summary


def test_the_check_never_touches_a_declared_path(monkeypatch):
    """A dead hard-NFS path cannot block it: the mount table is the only source."""
    def boom(*_a, **_k):
        raise AssertionError("the mount check resolved a declared path")

    monkeypatch.setattr(mountinfo.os.path, "exists", boom)
    monkeypatch.setattr(mountinfo.os.path, "realpath", boom)
    monkeypatch.setattr(pf, "_free", boom)  # no statvfs either
    settings = make_settings(data="/srv/data", mounts={"data_root": nfs()})
    started = time.monotonic()
    res = pf.check_mountpoint(ctx_for(settings, Host(ROOT)))
    elapsed = time.monotonic() - started
    assert res.status == "fail" and elapsed < 1.0


def _settings_under(tmp_path, mounts=None):
    base = tmp_path.as_posix()
    return make_settings(config=f"{base}/config", data=f"{base}/data", mounts=mounts)


def test_create_layout_refuses_beneath_an_absent_required_mount(tmp_path):
    settings = _settings_under(tmp_path, {"data_root": nfs()})
    before = sorted(p.name for p in tmp_path.iterdir())
    with pytest.raises(MountUnavailableError) as exc:
        create_layout(settings, chown=chown)
    text = str(exc.value)
    assert f"{tmp_path.as_posix()}/data" in text and "required_external" in text
    assert sorted(p.name for p in tmp_path.iterdir()) == before  # nothing created, not even config
    assert not (tmp_path / "config").exists() and not (tmp_path / "data").exists()


def test_create_layout_creates_normally_under_a_matching_required_mount(tmp_path):
    base = tmp_path.as_posix()
    mounted = ROOT + f"36 35 0:32 / {base}/data rw shared:3 - nfs4 srv.example.com:/export rw\n"
    settings = _settings_under(tmp_path, {"data_root": nfs()})
    report = create_layout(settings, chown=chown, mount_table=table(mounted))
    assert (tmp_path / "data" / "torrents" / "tv").is_dir()
    assert (tmp_path / "config").is_dir()
    assert report.created


def test_managed_roots_keep_the_legacy_behaviour(tmp_path):
    """No declaration: creation proceeds exactly as before, even with an unavailable table."""
    report = create_layout(_settings_under(tmp_path), chown=chown, mount_table=table(None))
    assert (tmp_path / "data" / "media" / "shows").is_dir() and report.created


def test_ensure_app_config_dirs_refuses_beneath_an_unmounted_required_config(tmp_path):
    config = f"{tmp_path.as_posix()}/config"
    with pytest.raises(MountUnavailableError):
        ensure_app_config_dirs([f"{config}/Plex/library"], 911, 911,
                               config_root=config, chown=chown,
                               mounts={"config_root": nfs()})  # fmt: skip
    assert not (tmp_path / "config").exists()


def test_ensure_app_config_dirs_creates_under_a_matching_required_config(tmp_path):
    base = tmp_path.as_posix()
    mounted = ROOT + f"36 35 0:32 / {base}/config rw shared:3 - nfs4 srv.example.com:/export rw\n"
    config = f"{base}/config"
    made = ensure_app_config_dirs(
        [f"{config}/Plex/library"], 911, 911, config_root=config, chown=chown,
        mounts={"config_root": nfs()}, mount_table=table(mounted),
    )  # fmt: skip
    assert [os.path.basename(p) for p in made] == ["Plex", "library"]
    assert (tmp_path / "config" / "Plex" / "library").is_dir()


def test_ensure_app_config_dirs_without_a_declaration_is_unchanged(tmp_path):
    config = f"{tmp_path.as_posix()}/config"
    made = ensure_app_config_dirs([f"{config}/Heimdall/config"], 911, 911,
                                  config_root=config, chown=chown)  # fmt: skip
    assert [os.path.basename(p) for p in made] == ["Heimdall", "config"]


def _setup_runtime(cli, mountinfo_text):
    host = CliHost()
    host.files["/proc/self/mountinfo"] = mountinfo_text
    rt = cli.build(host=host)
    rt.store.update(
        "paths",
        {"mounts": {"data_root": {"policy": "required_external", "identity": {"fstype": "nfs4"}}}},
        actor="operator",
    )
    return rt


def _declared(rt):
    return rt.settings.model_dump()


def _no_creation(*_a, **_k):
    raise AssertionError("created a layout beneath an unmounted required mount")


def _no_network(*_a, **_k):
    raise AssertionError("created the network beneath an unmounted required mount")


@pytest.fixture
def setup_gate(monkeypatch):
    """No probe of a dead path, and any attempt to create/start something fails the test."""
    monkeypatch.setattr(pf, "_free", lambda _p: (10**12, 10**13))
    monkeypatch.setattr(core_setup, "create_layout", _no_creation)
    monkeypatch.setattr(core_setup, "ensure_network", _no_network)


def _posix_base():
    """A synthetic absolute POSIX root: setup validates POSIX paths, and nothing creates it."""
    return f"/srv/check-{secrets.token_hex(4)}"


def _absent(path):
    return not os.path.lexists(os.path.realpath(path))


def test_setup_fails_closed_for_an_externally_declared_data_root(cli, setup_gate):
    """Acceptance A: a plain directory is not the mount, so setup fails, changing nothing."""
    base = _posix_base()
    rt = _setup_runtime(cli, ROOT)  # only ``/`` covers base/data: a directory, not the mount
    before, log = _declared(rt), []
    with pytest.raises(SetupError) as exc:
        run_setup(rt, SetupValues(config_root=f"{base}/config", data_root=f"{base}/data"),
                  log=log.append)  # fmt: skip
    text = str(exc.value)
    assert f"{base}/data" in text and "required_external" in text
    assert "mount the declared filesystem there" in text and "nothing was changed" in text
    assert any("fail: storage.mountpoint" in line for line in log)
    assert _absent(f"{base}/data") and _absent(f"{base}/config")  # nothing created at all
    assert _declared(rt) == before  # nothing persisted


def test_setup_with_the_required_mount_absent_aborts_before_install(cli, setup_gate):
    """Acceptance B: no mountpoint, no descendant, no network, no app start, state untouched."""
    base = _posix_base()
    rt = _setup_runtime(cli, ROOT)
    before = _declared(rt)
    mutating = {"network_create", "compose_up", "network_remove"}
    with pytest.raises(SetupError):
        run_setup(rt, SetupValues(config_root=f"{base}/config", data_root=f"{base}/data"),
                  log=lambda _line: None)  # fmt: skip
    assert _absent(f"{base}/data") and _absent(f"{base}/config")
    assert _declared(rt) == before
    assert not [c for c in rt.docker.calls if getattr(c, "method", "") in mutating]


@linux
def test_setup_proceeds_when_the_required_mount_matches(cli, setup_gate, monkeypatch, tmp_path):
    """The gate must not block a correct declaration: setup persists, then creation starts.

    Real paths under ``tmp_path`` so the pre-existing ``storage.roots`` check passes everywhere
    (a synthetic ``/srv/...`` root is not writable for a non-root CI runner); Linux-only because
    ``SetupValues`` requires an absolute POSIX path.
    """
    base = tmp_path.as_posix()
    mounted = ROOT + f"36 35 0:32 / {base}/data rw shared:3 - nfs4 srv.example.com:/export rw\n"
    rt = _setup_runtime(cli, mounted)
    before = _declared(rt)

    class Reached(Exception):
        """The gate let setup through to creation."""

    monkeypatch.setattr(core_setup, "create_layout", lambda *_a, **_k: (_ for _ in ()).throw(Reached))
    with pytest.raises(Reached):
        run_setup(rt, SetupValues(config_root=f"{base}/config", data_root=f"{base}/data"),
                  log=lambda _line: None)  # fmt: skip
    assert _declared(rt) != before  # the paths were persisted, so the gate passed
    assert rt.settings.paths.mounts["data_root"].policy == "required_external"


@linux
def test_setup_leaves_a_real_tree_untouched_on_posix(cli, setup_gate, tmp_path):
    """Acceptance A on a real POSIX tree: the existing plain directory and its content survive."""
    data = tmp_path / "mnt" / "data"
    data.mkdir(parents=True)
    (data / "sentinel").write_text("untouched")
    rt = _setup_runtime(cli, ROOT)
    with pytest.raises(SetupError):
        run_setup(rt, SetupValues(config_root=tmp_path.joinpath("cfg").as_posix(),
                                  data_root=data.as_posix()), log=lambda _line: None)  # fmt: skip
    assert [p.name for p in data.iterdir()] == ["sentinel"]
    assert (data / "sentinel").read_text() == "untouched"
    assert not (tmp_path / "cfg").exists()  # the other root was not created either


def _capacity_ctx(tmp_path, host, config="config", data="data"):
    base = tmp_path.as_posix()
    for name in (config, data):
        (tmp_path / name).mkdir(exist_ok=True)
    return ctx_for(make_settings(config=f"{base}/{config}", data=f"{base}/{data}"), host)


def test_capacity_reports_a_shared_device_and_warns_at_75(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_free", lambda _p: (2500, 10000))  # 75 % used
    res = pf.check_transcode_capacity(_capacity_ctx(tmp_path, Host(ROOT)))
    assert res.status == "warn" and res.data["level"] == "warn"
    assert res.data["layout"] == "shared"
    assert res.data["shared_with"] == ["config_root", "data_root"]
    assert res.data["used_pct"] == 75.0 and "75% full" in res.summary


def test_capacity_is_critical_at_90_but_never_a_blocker(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_free", lambda _p: (100, 1000))  # 90 % used
    tree = _capacity_ctx(tmp_path, Host(ROOT))
    before = sorted(p.name for p in tmp_path.iterdir())
    res = pf.check_transcode_capacity(tree)
    assert res.status == "warn" and res.data["level"] == "critical"
    assert res.summary.startswith("critical:") and res.data["used_pct"] == 90.0
    assert res.status != "fail"
    assert sorted(p.name for p in tmp_path.iterdir()) == before  # nothing created or deleted


def test_capacity_reports_a_separate_device_and_stays_ok(tmp_path, monkeypatch):
    base = tmp_path.as_posix()
    text = ROOT + f"40 35 8:1 / {base}/config/Plex/transcode rw shared:4 - ext4 tank/scratch rw\n"
    monkeypatch.setattr(pf, "_free", lambda _p: (5000, 10000))  # 50 % used
    res = pf.check_transcode_capacity(_capacity_ctx(tmp_path, Host(text)))
    assert res.status == "ok" and res.data["layout"] == "separate"
    assert res.data["shared_with"] == [] and "separate from config_root" in res.summary


def test_capacity_is_skipped_while_a_required_mount_is_unavailable(tmp_path, monkeypatch):
    """No usage read is attempted on a declared external path the table does not match."""
    def boom(_path):
        raise AssertionError("probed an unavailable external filesystem")

    monkeypatch.setattr(pf, "_free", boom)
    base = tmp_path.as_posix()
    settings = make_settings(config=f"{base}/config", data=f"{base}/data",
                             mounts={"data_root": nfs()})  # fmt: skip
    (tmp_path / "config").mkdir()
    res = pf.check_transcode_capacity(ctx_for(settings, Host(ROOT)))
    assert res.status == "warn" and res.data["skipped"] is True
    assert res.data["unavailable"] == ["data_root"]


def test_capacity_unreadable_table_is_a_warning_not_a_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_free", lambda _p: (1, 1))
    res = pf.check_transcode_capacity(_capacity_ctx(tmp_path, Host(None)))
    assert res.status == "warn" and res.data["skipped"] is True


def test_transcode_capacity_never_mutates_the_tree(tmp_path, monkeypatch):
    tree = _capacity_ctx(tmp_path, Host(ROOT))
    monkeypatch.setattr(pf, "_free", lambda _p: (0, 1000))  # 100 % used, still advisory
    snapshot = copy.deepcopy(sorted((p.relative_to(tmp_path).as_posix(), p.is_dir())
                                    for p in tmp_path.rglob("*")))  # fmt: skip
    res = pf.check_transcode_capacity(tree)
    assert res.status == "warn" and res.data["level"] == "critical"
    assert sorted((p.relative_to(tmp_path).as_posix(), p.is_dir())
                  for p in tmp_path.rglob("*")) == snapshot  # fmt: skip


def test_capacity_sentence_without_plex_says_so_plainly(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_free", lambda _p: (8400, 10000))  # 16 % used
    res = pf.check_transcode_capacity(_capacity_ctx(tmp_path, Host(ROOT)))
    assert res.summary == ("the default Plex transcode directory (Plex is not installed) shares the "
                           "config_root and data_root filesystem, 16% full")


def test_capacity_sentence_with_plex_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "_free", lambda _p: (8400, 10000))
    ctx = _capacity_ctx(tmp_path, Host(ROOT))
    (tmp_path / "config" / "Plex").mkdir()
    res = pf.check_transcode_capacity(ctx)
    assert res.summary == ("the Plex transcode directory shares the config_root and data_root "
                           "filesystem, 16% full")
