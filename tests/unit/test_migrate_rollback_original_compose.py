"""A rollback recreates v1 from v1's own compose file, and a snapshot never copies a snapshot copy.

Before the fix a rollback passed the snapshot copy as ``--file``, so the recreated v1 container's
``config_files`` label named ``<state>/migration/<run>/v1/compose/<copy>``. Synthetic names and paths only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from _cutover_helpers import build_world
from _edge_helpers import REDIS, edge_world
from test_migrate_rollback_leftovers import FILES_LABEL, WDIR_LABEL, own_project
from v1_fixture import add_app, build_v1

from stackhull.apps.registry import Registry
from stackhull.docker.fake import FakeDocker
from stackhull.migrate import cutover
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import original_compose, run_copy, take_snapshot
from stackhull.migrate.steps import s10_removals


def ups(x, since=0):
    return [c.args for c in x.docker.calls[since:] if c.method == "v1_scoped_up_no_deps"]


def old_copy(root: Path, run: str, name: str, original: Path | None, body: str | None = None) -> Path:
    """Write ``<root>/migration/<run>/v1/compose/<name>`` and an index mapping it to ``original``."""
    comp = root / "migration" / run / "v1" / "compose"
    comp.mkdir(parents=True, exist_ok=True)
    copy = comp / name
    copy.write_text(body or "services: {}\n", encoding="utf-8")
    if original is not None:
        idx = {"compose": [name], "compose_sources": {name: original.as_posix()}}
        (comp.parent / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    return copy


def live(wd: Path, service: str) -> Path:
    wd.mkdir(parents=True, exist_ok=True)
    f = wd / "docker-compose.yml"
    f.write_text(yaml.safe_dump({"services": {service: {"image": "example.com/x:1"}}}), encoding="utf-8")
    return f


# ---------------------------------------------------------------- rollback: cutover.restore


@pytest.fixture
def w(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(cutover, "RESTORE_SETTLE", 0.0)
    snap = x.led.run_dir / "v1"
    x.copy = snap / "compose" / "00-compose.yml"
    x.orig = tmp_path / "v1" / "stack" / "docker-compose.yml"
    idx = json.loads((snap / "index.json").read_text("utf-8"))
    idx["compose_sources"] = {"00-compose.yml": x.orig.as_posix()}
    (snap / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    return x


def test_the_rollback_recreates_v1_from_its_original_compose_file(w):
    w.orig.parent.mkdir(parents=True)
    w.orig.write_bytes(w.copy.read_bytes())
    tgts = cutover.targets(w.env, w.app)
    w.docker.v1_remove("Alpha")
    mark = len(w.docker.calls)
    assert cutover.restore(w.env, w.app, tgts)
    up = ups(w, mark)[0]
    assert Path(up["compose_file"]) == w.orig and Path(up["project_dir"]) == Path("/srv/v1/stack")
    assert not any("snapshot copy" in ln for ln in w.ctx.lines)


@pytest.mark.parametrize("state", ["gone", "no_service"])
def test_the_rollback_falls_back_to_the_snapshot_copy_and_says_so(w, state):
    if state == "no_service":
        live(w.orig.parent, "other")
    tgts = cutover.targets(w.env, w.app)
    w.docker.v1_remove("Alpha")
    mark = len(w.docker.calls)
    assert cutover.restore(w.env, w.app, tgts)
    assert Path(ups(w, mark)[0]["compose_file"]) == w.copy
    assert any(ln.startswith("alpha: v1's compose file is gone or no longer defines it; recreating from the snapshot copy")
               for ln in w.ctx.lines)  # fmt: skip


def test_a_snapshot_without_compose_sources_falls_back_too(w):
    snap = w.led.run_dir / "v1"
    (snap / "index.json").write_text(json.dumps({"compose": ["00-compose.yml"]}), encoding="utf-8")
    tgts = cutover.targets(w.env, w.app)
    w.docker.v1_remove("Alpha")
    mark = len(w.docker.calls)
    assert cutover.restore(w.env, w.app, tgts)
    assert Path(ups(w, mark)[0]["compose_file"]) == w.copy
    assert any("is not recorded in the snapshot" in ln for ln in w.ctx.lines)


# ---------------------------------------------------------------- rollback: step 10's undo


@pytest.fixture
def e(life, tmp_path, monkeypatch):
    return edge_world(life, tmp_path, monkeypatch)


def test_step_10_undo_recreates_a_leftover_from_v1s_own_file(e, tmp_path):
    wd, _snap = own_project(e, tmp_path)
    s10_removals.do(e.env)
    s10_removals.undo(e.env)
    up = next(a for a in ups(e, e.mark) if a["service"] == "redis")
    assert Path(up["compose_file"]) == wd / "docker-compose.yml" and up["project_dir"] == str(wd)


def test_step_10_undo_maps_a_snapshot_copy_label_back_to_v1s_file(e, tmp_path):
    """Redis was recreated by an older rollback from an old run that has since been pruned."""
    wd, _snap = own_project(e, tmp_path)
    gone = tmp_path / "old" / "migration" / "r0" / "v1" / "compose" / "02-02-docker-compose.yml"
    e.docker.containers[REDIS].labels[FILES_LABEL] = str(gone)
    s10_removals.do(e.env)
    assert e.led.data["facts"]["removed"][REDIS]["compose"]["compose_files"] == [str(gone)]
    s10_removals.undo(e.env)
    up = next(a for a in ups(e, e.mark) if a["service"] == "redis")
    assert Path(up["compose_file"]) == wd / "docker-compose.yml"
    assert e.docker.containers[REDIS].status == "running"


# ---------------------------------------------------------------- snapshot: never copy a copy


def snap_plan(wd: Path, label: Path) -> dict:
    app = {"app_id": "flaresolverr", "v1_container": "FlareSolverr", "image": "", "compose_working_dir": str(wd),
           "compose_files": [str(label)], "compose_service": "flaresolverr", "sidecars": []}  # fmt: skip
    return {"apps": [app], "network": {}}


def test_the_snapshot_maps_a_copy_label_back_through_the_old_runs_index(tmp_path):
    wd = tmp_path / "home" / "flaresolverr"
    orig = live(wd, "flaresolverr")
    label = old_copy(tmp_path / "state", "r1", "07-docker-compose.yml", orig, body="services: {flaresolverr: {}}\n")
    run = tmp_path / "state" / "migration" / "r2"
    run.mkdir(parents=True)
    lines = []
    idx = take_snapshot(snap_plan(wd, label), run, docker=FakeDocker(), log=lines.append)
    assert idx.compose == ["01-docker-compose.yml"]
    assert idx.compose_sources == {"01-docker-compose.yml": orig.as_posix()}
    assert (run / "v1" / "compose" / "01-docker-compose.yml").read_bytes() == orig.read_bytes()
    assert any("names a snapshot copy; copying v1's flaresolverr/docker-compose.yml" in ln for ln in lines)


def test_a_copy_of_a_copy_is_followed_to_v1s_file(tmp_path):
    wd = tmp_path / "home" / "flaresolverr"
    orig = live(wd, "flaresolverr")
    first = old_copy(tmp_path / "state", "r1", "07-docker-compose.yml", orig)
    second = old_copy(tmp_path / "state", "r2", "07-07-docker-compose.yml", first)
    assert run_copy(second) is not None and run_copy(orig) is None
    assert original_compose(second, str(wd), "flaresolverr") == orig


def test_a_pruned_run_falls_back_to_the_working_dirs_compose_file(tmp_path):
    wd = tmp_path / "home" / "flaresolverr"
    orig = live(wd, "flaresolverr")
    label = tmp_path / "state" / "migration" / "r1" / "v1" / "compose" / "07-docker-compose.yml"  # pruned: nothing there
    run = tmp_path / "state" / "migration" / "r2"
    run.mkdir(parents=True)
    idx = take_snapshot(snap_plan(wd, label), run, docker=FakeDocker())
    assert idx.compose_sources == {"01-docker-compose.yml": orig.as_posix()}


def test_with_no_original_left_the_copy_is_never_copied(tmp_path):
    wd = tmp_path / "home" / "flaresolverr"
    live(wd, "something-else")  # the working dir's file does not define the service
    label = old_copy(tmp_path / "state", "r1", "07-docker-compose.yml", None, body="services: {flaresolverr: {}}\n")
    run = tmp_path / "state" / "migration" / "r2"
    run.mkdir(parents=True)
    lines = []
    idx = take_snapshot(snap_plan(wd, label), run, docker=FakeDocker(), log=lines.append)
    assert idx.compose == [] and idx.compose_sources == {}
    assert any("no v1 original left, not copied" in ln for ln in lines)


# ---------------------------------------------------------------- dry-run: warning or blocker


def dry(fx, tmp_path):
    return run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                       state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip


def point_into_run(fx, tmp_path, name):
    labels = fx.docker.containers[name].labels
    wd = Path(labels[WDIR_LABEL])
    copy = old_copy(tmp_path / "mgr" / "state", "r1", "07-07-docker-compose.yml", None)
    labels[FILES_LABEL] = str(copy)
    return wd, copy


def test_the_dry_run_warns_when_v1_labels_point_into_a_run_dir(tmp_path):
    fx = build_v1(tmp_path)
    add_app(fx, "Radarr")
    wd, copy = point_into_run(fx, tmp_path, "Radarr")
    rep = dry(fx, tmp_path)
    s9 = rep.sections[8]
    assert s9.data["labels_in_run_dir"] == [
        {"container": "Radarr", "label": copy.as_posix(), "original": (wd / "docker-compose.yml").as_posix()}]
    assert any(w.startswith("Radarr: its compose label names a StackHull snapshot copy (r1/v1/compose/")
               for w in s9.warnings)  # fmt: skip
    assert "v1_compose_in_run_dir" not in {b["code"] for b in rep.blockers}
    assert not [p for p in s9.data["unmanaged_leftovers"] if p.endswith("Radarr/docker-compose.yml")]


def test_the_dry_run_blocks_when_no_original_is_left(tmp_path):
    fx = build_v1(tmp_path)
    add_app(fx, "Radarr")
    wd, _copy = point_into_run(fx, tmp_path, "Radarr")
    (wd / "docker-compose.yml").unlink()
    rep = dry(fx, tmp_path)
    b = next(b for b in rep.blockers if b["code"] == "v1_compose_in_run_dir")
    assert b["section"] == 9 and b["message"].startswith("Radarr: its compose label names a StackHull snapshot copy")
    assert rep.sections[8].data["labels_in_run_dir"][0]["original"] is None


def test_a_normal_v1_host_has_no_run_dir_labels(tmp_path):
    fx = build_v1(tmp_path)
    rep = dry(fx, tmp_path)
    assert rep.sections[8].data["labels_in_run_dir"] == []
