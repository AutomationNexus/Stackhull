"""The v1 snapshot (what is captured, modes, excludes, v1 untouched)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import take_snapshot

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes are not enforced on Windows")


def plan_of(fx, tmp_path):
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    return rep.to_dict()["plan"]


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.fixture
def snap(tmp_path):
    fx = build_v1(tmp_path)
    plan = plan_of(fx, tmp_path)
    before = tree(fx.root)
    run = tmp_path / "run"
    run.mkdir()
    logs: list[str] = []
    idx = take_snapshot(plan, run, docker=fx.docker, registry=Registry.load(), log=logs.append)
    return SimpleNamespace(fx=fx, plan=plan, idx=idx, run=run, before=before, logs=logs)


def test_captures_state_inspect_images_and_configs(snap):
    root, idx = snap.run / "v1", snap.idx
    assert idx.root == root and (root / "state" / "state.json").is_file() or (root / "state").is_dir()
    assert sorted(idx.containers) == sorted(c.name for c in snap.fx.docker.list_containers({"com.docker.compose.project": "cognitivesystems"}))
    assert idx.containers and all((root / "inspect" / f"container-{n}.json").is_file() for n in idx.containers)
    assert snap.plan["network"]["name"] in idx.networks
    assert set(idx.images) == {a["app_id"] for a in snap.plan["apps"]}
    assert all(idx.images.values())
    assert idx.configs and all((root / "configs" / n).is_file() for names in idx.configs.values() for n in names)
    saved = json.loads((root / "index.json").read_text("utf-8"))
    assert saved["images"] == idx.images and saved["containers"] == idx.containers


def test_a_retried_snapshot_replaces_a_partial_one(snap):
    (snap.run / "v1" / "configs" / "partial.tar.gz").write_bytes(b"cut short")
    again = take_snapshot(snap.plan, snap.run, docker=snap.fx.docker, registry=Registry.load())
    assert not (snap.run / "v1" / "configs" / "partial.tar.gz").exists()
    assert again.containers == snap.idx.containers and again.images == snap.idx.images


def test_inspect_keeps_env_so_it_lives_in_the_snapshot_only(snap):
    first = snap.idx.containers[0]
    doc = json.loads((snap.run / "v1" / "inspect" / f"container-{first}.json").read_text("utf-8"))
    assert "Env" in (doc.get("Config") or {})


def test_config_archives_are_real_tarballs(snap):
    name = next(iter(snap.idx.configs.values()))[0]
    with tarfile.open(snap.run / "v1" / "configs" / name) as tf:
        assert tf.getmembers() is not None


def test_v1_is_never_written(snap):
    assert tree(snap.fx.root) == snap.before
    writes = [c.method for c in snap.fx.docker.calls if c.method not in {
        "list_containers", "inspect_container", "inspect_image", "network_inspect",
        "version", "info", "list_images", "list_networks"}]  # fmt: skip
    assert writes == []


def test_the_log_has_counts_not_values(snap):
    text = "\n".join(snap.logs)
    assert "snapshot:" in text and not any(c in text for c in snap.fx.canaries.all)


def test_snapshot_excludes_follow_the_manifest(tmp_path):
    fx = build_v1(tmp_path)
    plan = plan_of(fx, tmp_path)
    app = next(a for a in plan["apps"] if a["config_mounts"])
    src = Path(next(iter(app["config_mounts"].values())))
    (src / "Cache").mkdir(exist_ok=True)
    (src / "Cache" / "blob").write_text("x", encoding="utf-8")
    reg = SimpleNamespace(get=lambda _id: SimpleNamespace(snapshot=SimpleNamespace(exclude=("Cache/**",), sqlite=())))
    run = tmp_path / "run"
    run.mkdir()
    idx = take_snapshot(plan, run, docker=fx.docker, registry=reg)
    name = idx.configs[app["app_id"]][0]
    with tarfile.open(run / "v1" / "configs" / name) as tf:
        assert not [m.name for m in tf.getmembers() if "Cache/blob" in m.name]


def test_a_top_level_transcode_dir_is_excluded_from_the_pre_migration_snapshot(tmp_path):
    """``transcode/**`` is app-root-relative, so the v1 config archive drops scratch data."""
    fx = build_v1(tmp_path)
    plan = plan_of(fx, tmp_path)
    app = next(a for a in plan["apps"] if a["config_mounts"])
    src = Path(next(iter(app["config_mounts"].values())))
    (src / "transcode").mkdir(exist_ok=True)
    (src / "transcode" / "session.ts").write_text("x", encoding="utf-8")
    reg = SimpleNamespace(
        get=lambda _id: SimpleNamespace(snapshot=SimpleNamespace(exclude=("transcode/**",), sqlite=()))
    )
    run = tmp_path / "run-transcode"
    run.mkdir()
    idx = take_snapshot(plan, run, docker=fx.docker, registry=reg)
    name = idx.configs[app["app_id"]][0]
    with tarfile.open(run / "v1" / "configs" / name) as tf:
        assert not [m.name for m in tf.getmembers() if "transcode" in m.name]
    # control: the same tree without the exclude is captured, so the assertion above is the exclusion
    control = tmp_path / "run-control"
    control.mkdir()
    plain = SimpleNamespace(get=lambda _id: SimpleNamespace(snapshot=SimpleNamespace(exclude=(), sqlite=())))
    idx2 = take_snapshot(plan, control, docker=fx.docker, registry=plain)
    with tarfile.open(control / "v1" / "configs" / idx2.configs[app["app_id"]][0]) as tf:
        assert [m.name for m in tf.getmembers() if "transcode" in m.name]


@posix_only
def test_snapshot_modes(snap):
    """Every directory is 0700 and every file 0600: the snapshot holds env values and state."""
    seen = 0
    for base, _dirs, files in os.walk(snap.run / "v1"):
        assert stat.S_IMODE(os.stat(base).st_mode) == 0o700, base
        for name in files:
            p = Path(base, name)
            if not p.is_symlink():
                assert stat.S_IMODE(p.stat().st_mode) == 0o600, p
                seen += 1
    assert seen > 5
