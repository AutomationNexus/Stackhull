"""The per-root sentinel and the per-app external bind declarations.

Every fixture is a synthetic mount record under ``/srv`` or the test's temp dir: no real host, no
block-device name, no network.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from stackhull.apps.manifest import load_manifest
from stackhull.core import mountinfo
from stackhull.core.mountinfo import (
    MountIdentity,
    MountRequirement,
    MountState,
    app_mount_key,
    observe,
    read_table,
    sentinel_present,
    split_app_key,
)
from stackhull.core.settings import Settings
from stackhull.lifecycle.redeploy import app_declared_mounts, mount_consumers
from stackhull.storage import preflight as pf
from stackhull.storage.layout import (
    MountUnavailableError,
    create_layout,
    ensure_app_config_dirs,
    require_mounted,
)

ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
NFS = ROOT + "36 35 0:32 / /srv/data rw shared:3 - nfs4 nas.example.com:/export rw,vers=4.2\n"
PLEX = os.path.join(os.path.dirname(mountinfo.__file__), "..", "apps", "plex", "app.yml")


def table(text):
    return read_table(lambda _path: text)


def nfs(sentinel=None):
    return MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4"), sentinel=sentinel)


def mounted_at(path):
    return ROOT + f"36 35 0:32 / {path} rw shared:3 - nfs4 nas.example.com:/export rw\n"


def chown(*_a, **_k):
    pass


# ------------------------------------------------------------------ the model


@pytest.mark.parametrize("value, stored", [("media", "media"), ("media/tv/", "media/tv"), (" .cs-mounted ", ".cs-mounted")])
def test_a_relative_sentinel_is_accepted(value, stored):
    assert nfs(value).sentinel == stored


@pytest.mark.parametrize("value", ["", "/", "/srv/data/media", "../escape", "media/../..", "a//b", "./media",
                                   "C:/data", "media\\tv", "x" * 256, "a\0b"])  # fmt: skip
def test_an_escaping_or_absolute_sentinel_is_refused(value):
    with pytest.raises(ValidationError):
        nfs(value)


def test_a_managed_path_takes_no_sentinel():
    with pytest.raises(ValidationError):
        MountRequirement(policy="managed", sentinel="media")


def test_a_row_without_a_sentinel_deserializes_unchanged():
    row = {"policy": "required_external", "identity": {"fstype": "nfs4", "source": "nas.example.com:/export"}}
    req = MountRequirement.model_validate(row)
    assert req.sentinel is None
    assert req.model_dump(mode="json", exclude_none=True) == row


def test_settings_accept_an_app_key_only_as_an_external_policy():
    ok = Settings.model_validate({"paths": {"mounts": {"app:plex:main:/transcode": nfs().model_dump(mode="json")}}})
    assert ok.paths.mounts["app:plex:main:/transcode"].policy == "required_external"
    with pytest.raises(ValidationError):
        Settings.model_validate({"paths": {"mounts": {"app:plex:main:/transcode": {"policy": "managed"}}}})
    for bad in ("app:Plex:main:/transcode", "app:plex:main:transcode", "app:plex:main:/a/../b", "plex:/transcode"):
        with pytest.raises(ValidationError):
            Settings.model_validate({"paths": {"mounts": {bad: nfs().model_dump(mode="json")}}})


def test_app_keys_round_trip():
    key = app_mount_key("plex", "main", "/transcode")
    assert key == "app:plex:main:/transcode" and split_app_key(key) == ("plex", "main", "/transcode")
    assert split_app_key("data_root") is None and split_app_key("app:plex:main:/a/./b") is None


# ------------------------------------------------------------------ observe


def test_an_nfs_root_with_its_sentinel_is_matched(monkeypatch):
    monkeypatch.setattr(mountinfo, "sentinel_present", lambda root, s: (root, s) == ("/srv/data", "media"))
    seen = observe("/srv/data", nfs("media"), table(NFS), resolve=False)
    assert seen.state is MountState.MATCHED and seen.ok


def test_an_nfs_root_without_its_sentinel_is_absent(monkeypatch):
    monkeypatch.setattr(mountinfo, "sentinel_present", lambda root, s: False)
    seen = observe("/srv/data", nfs("media"), table(NFS), resolve=False)
    assert seen.state is MountState.ABSENT and not seen.ok
    assert seen.detail == "mounted but the sentinel directory 'media' is missing"


def test_the_sentinel_is_never_probed_when_the_table_already_says_absent(monkeypatch):
    """An immutable-style empty dir with nothing mounted on it: ABSENT from the table alone."""
    def boom(*_a):
        raise AssertionError("probed the sentinel of an unmounted root")

    monkeypatch.setattr(mountinfo, "sentinel_present", boom)
    seen = observe("/srv/data", nfs("media"), table(ROOT), resolve=False)
    assert seen.state is MountState.ABSENT and seen.sentinel_missing is None


def test_sentinel_present_on_a_real_tree(tmp_path):
    (tmp_path / "media").mkdir()
    (tmp_path / "file").write_text("x", encoding="utf-8")
    assert sentinel_present(str(tmp_path), "media")
    assert not sentinel_present(str(tmp_path), "missing")
    assert not sentinel_present(str(tmp_path), "file")
    assert not sentinel_present(str(tmp_path / "gone"), "media")


def test_a_sentinel_symlink_that_leaves_the_root_is_missing(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir(), outside.mkdir()
    try:
        os.symlink(outside, root / "media", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    assert not sentinel_present(str(root), "media")
    os.symlink(root, root / "self", target_is_directory=True)
    assert not sentinel_present(str(root), "self")  # resolves to the root itself: not inside it


# ------------------------------------------------------------------ fail closed, never create


def test_create_layout_creates_nothing_when_the_sentinel_is_missing(tmp_path):
    base = tmp_path.as_posix()
    settings = SimpleNamespace(
        paths=SimpleNamespace(config_root=f"{base}/config", data_root=f"{base}/data", backup_target=None,
                              mounts={"data_root": nfs("media")}),
        media=SimpleNamespace(puid=911, pgid=911, categories=["tv"], libraries=["shows"]),
    )  # fmt: skip
    with pytest.raises(MountUnavailableError) as exc:
        create_layout(settings, chown=chown, mount_table=table(mounted_at(f"{base}/data")))
    assert "sentinel" in str(exc.value)
    assert sorted(p.name for p in tmp_path.iterdir()) == []


def test_an_immutable_style_empty_dir_without_a_mount_gets_no_mkdir(tmp_path):
    (tmp_path / "config").mkdir()  # the empty underlying mountpoint, nothing mounted on it
    config = f"{tmp_path.as_posix()}/config"
    with pytest.raises(MountUnavailableError):
        ensure_app_config_dirs([f"{config}/Plex/library"], 911, 911, config_root=config, chown=chown,
                               mounts={"config_root": nfs(".cs-mounted")}, mount_table=table(ROOT))  # fmt: skip
    assert list((tmp_path / "config").iterdir()) == []


def test_ensure_app_config_dirs_creates_once_the_sentinel_is_there(tmp_path):
    (tmp_path / "config" / ".cs-mounted").mkdir(parents=True)
    config = f"{tmp_path.as_posix()}/config"
    made = ensure_app_config_dirs([f"{config}/Plex/library"], 911, 911, config_root=config, chown=chown,
                                  mounts={"config_root": nfs(".cs-mounted")}, mount_table=table(mounted_at(config)))  # fmt: skip
    assert [os.path.basename(p) for p in made] == ["Plex", "library"]


def test_doctor_reports_a_missing_sentinel_as_absent(monkeypatch):
    monkeypatch.setattr(mountinfo, "sentinel_present", lambda *_a: False)
    paths = SimpleNamespace(config_root="/srv/config", data_root="/srv/data", backup_target=None,
                            mounts={"data_root": nfs("media")})  # fmt: skip
    host = SimpleNamespace(read_text=lambda p: NFS if p == "/proc/self/mountinfo" else None, geteuid=lambda: 0)
    from stackhull.core.checks import CheckContext

    res = pf.check_mountpoint(CheckContext(SimpleNamespace(paths=paths), None, None, 8080, host))
    assert res.status == "fail" and res.data["declared"]["data_root"]["state"] == "absent"


# ------------------------------------------------------------------ per-app external binds


def plex_paths(base, req):
    return SimpleNamespace(config_root=f"{base}/config", data_root=f"{base}/data", mounts={"app:plex:main:/transcode": req})


def test_an_app_key_adds_only_its_own_container_to_the_consumers():
    plex = load_manifest(PLEX)
    assert "app:plex:main:/transcode" not in mount_consumers(plex)
    got = mount_consumers(plex, {}, ["app:plex:main:/transcode", "app:sonarr:main:/config", "app:plex:main:/nope"])
    assert got["app:plex:main:/transcode"] == ("main",)
    assert not {"app:sonarr:main:/config", "app:plex:main:/nope"} & set(got)


def test_an_unmounted_app_bind_blocks_before_any_mkdir(tmp_path):
    plex, base = load_manifest(PLEX), tmp_path.as_posix()
    decl = app_declared_mounts(plex, {}, plex_paths(base, nfs()))
    assert [(d.key, d.path) for d in decl] == [("app:plex:main:/transcode", f"{base}/config/Plex/transcode")]
    with pytest.raises(MountUnavailableError):
        require_mounted(decl, table=table(ROOT))
    require_mounted(decl, table=table(mounted_at(f"{base}/config/Plex/transcode")))
    assert list(tmp_path.iterdir()) == []


def test_an_app_bind_honours_its_mount_sources_override(tmp_path):
    plex = load_manifest(PLEX)
    opts = {"mount_sources": {"main:/transcode": "/mnt/example/transcode"}}
    decl = app_declared_mounts(plex, opts, plex_paths("/srv/cs", nfs()))
    assert [d.path for d in decl] == ["/mnt/example/transcode"]
