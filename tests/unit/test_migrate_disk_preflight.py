"""The run's disk need (snapshot + both pinned backups), rebased snapshot globs, prune, finalize."""

from __future__ import annotations

import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_migrate_finalize import Ctx, fin, x  # noqa: F401 - the fixture
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.backups import archive
from stackhull.backups.run import HEADROOM
from stackhull.migrate import space
from stackhull.migrate.apply import StepError
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import glob_base, prune, reclaimable, take_snapshot

GB = 10**9


def _plex(tmp_path):
    """``<cfg>/Plex/library`` with a cache, metadata and a database: the shape v1 mounts."""
    cfg = tmp_path / "cfg"
    lib = cfg / "Plex" / "library"
    for rel, size in (("Cache/a.bin", 700), ("Metadata/m.bin", 500), ("keep.txt", 30), ("db/lib.db", 40)):
        (lib / rel).parent.mkdir(parents=True, exist_ok=True)
        (lib / rel).write_bytes(b"x" * size)
    return cfg, lib


EXCLUDES = ["library/Cache/**", "library/Metadata/**"]


def test_rebased_globs_exclude_below_the_mount(tmp_path):
    _, lib = _plex(tmp_path)
    assert archive.estimate(lib, EXCLUDES) == 1270  # unrebased: the globs never match (the old bug)
    assert archive.estimate(lib, EXCLUDES, glob_base="library") == 70
    assert archive.measure(lib, EXCLUDES, "library") == (70, False)
    assert archive.measure(lib, ["library/**"], "library") == (0, False)  # the mount itself is excluded
    assert archive.measure(tmp_path / "missing") == (0, False)


def test_measure_stops_at_the_deadline(tmp_path):
    _, lib = _plex(tmp_path)
    size, cut = archive.measure(lib, deadline=0.0, clock=lambda: 1.0)
    assert cut is True and size <= 1270


def test_glob_base_needs_the_manifests_top_dir(tmp_path):
    cfg = tmp_path / "cfg"
    assert glob_base(cfg / "Plex" / "library", str(cfg), "plex") == "library"  # case-insensitive
    assert glob_base(cfg / "Plex", str(cfg), "Plex") == ""
    assert glob_base(cfg / "Other" / "library", str(cfg), "Plex") == ""
    assert glob_base(tmp_path / "elsewhere", str(cfg), "Plex") == ""


def test_the_snapshot_honours_rebased_excludes_and_matches_its_estimate(tmp_path):
    cfg, lib = _plex(tmp_path)
    man = SimpleNamespace(name="Plex", snapshot=SimpleNamespace(exclude=EXCLUDES, sqlite=["library/db/*.db"]))
    registry = SimpleNamespace(get=lambda app_id: man)
    plan = {"apps": [{"app_id": "plex", "config_mounts": {"main:/config": str(lib)}}],
            "settings": {"config_root": str(cfg)}}  # fmt: skip
    docker = SimpleNamespace(list_containers=lambda *a, **k: [], network_inspect=lambda n: None)
    (tmp_path / "run").mkdir()
    take_snapshot(plan, tmp_path / "run", docker=docker, registry=registry)
    with tarfile.open(tmp_path / "run" / "v1" / "configs" / "plex-config.tar.gz") as tar:
        names = {n.strip("./") for n in tar.getnames()}
    assert "keep.txt" in names and not any(n.startswith(("Cache", "Metadata")) for n in names)
    assert space.snapshot_bytes(plan, registry, space.Measure()) == 70


def test_verdict_same_filesystem_adds_snapshot_and_backups_with_headroom():
    v = space.verdict(1000, (100, 400), state_dir="/s", target="/s/backups", free=lambda p: 0, dev=lambda p: 1)
    need = 1100 + int(500 * 1.1) + HEADROOM
    assert v["same_filesystem"] and v["checks"][0]["need_bytes"] == need and not v["ok"]
    ok = space.verdict(1000, (100, 400), state_dir="/s", target="/s/b", free=lambda p: need, dev=lambda p: 1)
    assert ok["ok"]  # exactly the need is enough
    short = space.verdict(1000, (100, 400), state_dir="/s", target="/s/b", free=lambda p: need - 1, dev=lambda p: 1)
    assert not short["ok"] and "free" in space.explain(short)
    assert space.verdict(1000, (100, 400), state_dir="/s", target="/s/b", free=lambda p: need - 5, dev=lambda p: 1,
                         reclaim=5)["ok"]  # fmt: skip


def test_verdict_other_filesystem_checks_each_side(tmp_path):
    (tmp_path / "s").mkdir(), (tmp_path / "b").mkdir()
    devs = {"s": 1, "b": 2}
    v = space.verdict(1000, (100, 400), state_dir=tmp_path / "s", target=tmp_path / "b" / "sets", free=lambda p: 1100,
                      dev=lambda p: devs[Path(p).name])  # fmt: skip
    assert not v["same_filesystem"] and [c["role"] for c in v["checks"]] == ["snapshot", "pinned backups"]
    assert v["checks"][0]["free_bytes"] >= v["checks"][0]["need_bytes"] and not v["ok"]
    assert "pinned backups" in space.explain(v) and "snapshot need" not in space.explain(v)


def test_the_host_b_numbers_block_the_dry_run():
    """37 GB raw on the backup and snapshot side, 61.2 GB free on one filesystem: about 81.7 GB needed."""
    v = space.verdict(37 * GB, (0, 37 * GB), state_dir="/s", target="/s/b", free=lambda p: int(61.2 * GB), dev=lambda p: 1)
    assert not v["ok"] and 81.5 * GB < v["checks"][0]["need_bytes"] < 82 * GB


def test_dry_run_reports_the_breakdown_and_blocks_on_the_backup_share(tmp_path):
    fx = build_v1(tmp_path)

    def go(statvfs, **kw):
        return run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                           state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=statvfs, **kw))  # fmt: skip

    snap = go(lambda _: SimpleNamespace(f_bavail=10**9, f_frsize=4096))
    disk = snap.sections[0].data["disk"]
    assert disk["ok"] and disk["snapshot_bytes"] == snap.snapshot_estimate_bytes
    assert {"pre_finalize_backup_bytes", "backup_need_bytes", "checks"} <= disk.keys()
    assert any(line.startswith("pinned backups:") for line in snap.sections[0].lines)
    assert any("pinned backup and v1 snapshot" in line for line in snap.sections[9].lines)
    room = disk["snapshot_need_bytes"] + 1  # enough for the snapshot alone, not for the backups' headroom
    rep = go(lambda _: SimpleNamespace(f_bavail=room, f_frsize=1))
    blocker = next(b for b in rep.blockers if b["code"] == "disk_space")
    assert "backups.target" in blocker["hint"] and "GB" in blocker["message"]


def test_reclaimable_keeps_runs_a_container_still_uses(tmp_path):
    root = tmp_path / "state"
    runs = {}
    for name, state in (("a", "rolled_back"), ("b", "rolled_back"), ("c", "applied"), ("d", "rolled_back")):
        led = Ledger.create(root, name)
        (led.run_dir / "v1" / "compose").mkdir(parents=True)
        (led.run_dir / "v1" / "compose" / "01-docker-compose.yml").write_text("services: {}", encoding="utf-8")
        led.set_state(state)
        runs[name] = led.run_dir
    used = {"com.docker.compose.project.config_files": str(runs["b"] / "v1" / "compose" / "01-docker-compose.yml"),
            "com.docker.compose.project.working_dir": "/srv/v1"}  # fmt: skip
    calls = []
    found = reclaimable(root, lambda: calls.append(1) or [used], current=runs["d"])
    assert [p.parent for p, _ in found] == [runs["a"]] and calls == [1] and found[0][1] > 0
    assert prune(found) == found[0][1] and not (runs["a"] / "v1").exists() and (runs["b"] / "v1").exists()
    assert [p for p, _ in reclaimable(root, [], current=runs["d"])] == [runs["b"] / "v1"]  # unused now: reclaimable


def test_reclaimable_reads_no_labels_without_a_candidate(tmp_path):
    led = Ledger.create(tmp_path / "state", "r")
    (led.run_dir / "v1").mkdir()
    assert reclaimable(tmp_path / "state", lambda: pytest.fail("labels read")) == []  # running, not rolled back


def test_finalize_refuses_a_backup_that_cannot_fit_and_stays_applied(x):  # noqa: F811
    x.seams.free_bytes = lambda p: 1
    with pytest.raises(StepError) as exc:
        fin(x)
    assert exc.value.code == "disk_space" and "free" in str(exc.value) and "backups.target" in str(exc.value)
    assert Ledger.newest(x.rt.paths.root).state == "applied" and x.backups == [] and (x.led.run_dir / "v1").exists()


def test_finalize_offers_the_port_move_when_not_asked(x):  # noqa: F811
    x.toml.write_text("port = 8801\n\n[edge]\nport = 443\n", encoding="utf-8")
    fin(x)
    assert "set port = 8800 in" in x.ctx.text and "restart" in x.ctx.text
    assert "port = 8801" in x.toml.read_text("utf-8")  # nothing written without --move-panel-port


def test_finalize_offers_nothing_on_8800(x):  # noqa: F811
    x.toml.write_text("port = 8800\n", encoding="utf-8")
    fin(x)
    assert "set port = 8800" not in x.ctx.text
