"""Rollback recreates a removed v1 leftover that has its own compose project dir (host B's ``Redis``).

Synthetic names and paths only (example.com, tmp_path). Builds on ``_edge_helpers.edge_world`` and the v1 fixture.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from _cutover_helpers import DIGEST, V1_PROJECT
from _edge_helpers import REDIS, calls, edge_world
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.migrate.apply import StepError
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import take_snapshot
from stackhull.migrate.steps import s10_removals

WDIR_LABEL, FILES_LABEL = "com.docker.compose.project.working_dir", "com.docker.compose.project.config_files"


def own_project(x, tmp_path, *, running=True):
    """Move ``Redis`` into its own v1 compose dir, as v1 renders it, with its snapshot copy and snapshot .env."""
    wd = tmp_path / "install" / "Redis"
    wd.mkdir(parents=True)
    live = wd / "docker-compose.yml"
    spec = {"services": {"redis": {"image": f"example.com/redis@{DIGEST}", "container_name": REDIS}}}
    live.write_text(yaml.safe_dump(spec), encoding="utf-8")
    snap = x.led.run_dir / "v1"
    shared = snap / "compose" / "00-compose.yml"
    doc = json.loads(shared.read_text("utf-8"))
    del doc["services"]["redis"]  # not in any app's compose file: the snapshot must carry its own
    shared.write_text(json.dumps(doc), encoding="utf-8")
    shutil.copyfile(live, snap / "compose" / "02-docker-compose.yml")
    (snap / "compose" / "env-01.env").write_text("REDIS_X=1\n", encoding="utf-8")
    index = json.loads((snap / "index.json").read_text("utf-8"))
    index["compose"].append("02-docker-compose.yml")
    index["compose_sources"] = {"02-docker-compose.yml": live.as_posix()}
    index["env_files"] = {str(wd): "env-01.env"}
    (snap / "index.json").write_text(json.dumps(index), encoding="utf-8")
    x.docker.v1_remove(REDIS)
    x.docker.add_container(
        REDIS, image=f"example.com/redis@{DIGEST}", project=V1_PROJECT, service="redis",
        labels={WDIR_LABEL: str(wd), FILES_LABEL: str(live)}, status="running" if running else "exited",
        networks=["stackhull"],
    )  # fmt: skip
    x.mark = len(x.docker.calls)
    return wd, snap


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    return edge_world(life, tmp_path, monkeypatch)


def ups(x):
    return [c.args for c in x.docker.calls[x.mark:] if c.method == "v1_scoped_up_no_deps"]


def test_a_leftover_in_its_own_project_is_recreated_from_its_snapshot_file_and_env(x, tmp_path):
    wd, snap = own_project(x, tmp_path)
    s10_removals.do(x.env)
    fact = x.led.data["facts"]["removed"][REDIS]["compose"]
    assert fact == {"compose_working_dir": str(wd), "compose_files": [str(wd / "docker-compose.yml")],
                    "compose_service": "redis"}  # fmt: skip
    s10_removals.undo(x.env)
    up = next(a for a in ups(x) if a["service"] == "redis")
    assert Path(up["compose_file"]) == wd / "docker-compose.yml"  # v1's own file while it is there
    assert up["project_dir"] == str(wd) and Path(up["env_file"]) == snap / "compose" / "env-01.env"
    assert x.docker.containers[REDIS].status == "running"
    assert any(line == f"{REDIS}: recreated" for line in x.ctx.lines)
    assert not [c for c in x.led.data["checklist"] if REDIS in c]


def test_a_leftover_that_was_stopped_stays_stopped(x, tmp_path):
    own_project(x, tmp_path, running=False)
    s10_removals.do(x.env)
    s10_removals.undo(x.env)
    assert x.docker.containers[REDIS].status == "exited"
    assert (("v1_stop", REDIS)) in calls(x, "v1_stop")[-1:]


def test_an_older_ledger_falls_back_to_the_plan_row(x, tmp_path):
    wd, _snap = own_project(x, tmp_path)
    s10_removals.do(x.env)
    del x.led.data["facts"]["removed"][REDIS]["compose"]  # a run recorded by an older release
    row = next(r for r in x.env.plan["removals"]["containers"] if r["container"] == REDIS)
    row.update(compose_working_dir=str(wd), compose_files=[str(wd / "docker-compose.yml")], compose_service="redis")
    s10_removals.undo(x.env)
    assert x.docker.containers[REDIS].status == "running"


def test_a_missing_compose_file_fails_the_undo_with_the_reason(x, tmp_path):
    _wd, snap = own_project(x, tmp_path)
    s10_removals.do(x.env)
    (snap / "compose" / "02-docker-compose.yml").unlink()
    with pytest.raises(StepError) as ei:
        s10_removals.undo(x.env)
    assert ei.value.code == "restore_failed" and REDIS in str(ei.value)
    line = next(line for line in x.ctx.lines if line.startswith(f"{REDIS}: NOT recreated"))
    assert line.endswith("(StepError: service redis is not in the snapshot (Redis/docker-compose.yml))")
    assert any(REDIS in c and "is not in the snapshot" in c for c in x.led.data["checklist"])
    assert REDIS not in x.docker.containers
    assert x.docker.containers["Rarrnomore"].status == "running"  # the others are still recreated


def test_the_snapshot_carries_a_leftovers_own_compose_file_and_env(tmp_path):
    fx = build_v1(tmp_path)
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    plan = rep.to_dict()["plan"]
    row = next(r for r in plan["removals"]["containers"] if r["container"] == "Redis")
    wd = fx.root / "install" / "Redis"
    assert row["compose_working_dir"] == str(wd) and row["compose_service"] == "Redis"
    assert row["compose_files"] == [str(wd / "docker-compose.yml")]
    run = tmp_path / "run"
    run.mkdir()
    idx = take_snapshot(plan, run, docker=fx.docker, registry=Registry.load())
    copy = next(n for n, src in idx.compose_sources.items() if src == (wd / "docker-compose.yml").as_posix())
    assert (run / "v1" / "compose" / copy).read_bytes() == (wd / "docker-compose.yml").read_bytes()
    assert str(wd) in idx.env_files
    saved = json.loads((run / "v1" / "index.json").read_text("utf-8"))
    assert saved["compose_sources"] == idx.compose_sources and len(set(idx.compose)) == len(idx.compose)
