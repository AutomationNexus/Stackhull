"""WP-134: a v1 app that was unhealthy before the migration (baseline, rollback probe, dry-run warning)."""

from __future__ import annotations

import subprocess
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.core.systemd import Systemd
from stackhull.docker.fake import FakeDocker
from stackhull.migrate import cutover, rollback, v1_health
from stackhull.migrate.apply import Env, StepError
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps import s01_freeze

NAME, AID = "BetterDesk_console", "betterdesk"
PLAN = {"apps": [{"app_id": AID, "v1_container": NAME}], "order": [AID]}
CRASH_LOOP = {"state": "restarting", "health": "starting", "restarts": 14}
HEALTHY = {"state": "running", "health": "healthy", "restarts": 0}


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Ctx:
    def __init__(self):
        self.logs = []

    def log(self, msg):
        self.logs.append(msg)

    def check_cancel(self):
        pass

    @contextmanager
    def locked(self, *names):
        yield


def _info(running=True, restarting=False, count=0, health=None, status=None):
    state = {"Running": running, "Restarting": restarting, "StartedAt": "t0"}
    if status:
        state["Status"] = status
    if health is not None:
        state["Health"] = {"Status": health}
    return {"RestartCount": count, "State": state}


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(cutover, "time", c)
    monkeypatch.setattr(cutover, "RESTORE_SETTLE", 10.0)
    return c


def world(tmp_path, monkeypatch, back, baseline=None):
    """An env whose restored v1 container always inspects as ``back``; the app is cut over (``configured``)."""
    led = Ledger.create(tmp_path / "state", "r1")
    led.set_app(AID, "configured")
    if baseline is not None:
        led.note(v1_health.FACT, {NAME: dict(baseline)})
    docker = SimpleNamespace(inspect_container=lambda name: back, v1_start=lambda name: None)
    rt = SimpleNamespace(docker=docker, paths=SimpleNamespace(stacks=tmp_path / "stacks"))
    monkeypatch.setattr(rollback.cutover, "targets", lambda env, app: [cutover.Target(NAME, "console", Path("c.yml"))])
    monkeypatch.setattr(rollback, "_forget", lambda rt, aid: None)
    return Env(rt, Ctx(), {"plan": PLAN}, led)


def test_a1_a_baseline_unhealthy_container_back_crash_looping_is_reverted(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(restarting=True, count=20, health="starting"), CRASH_LOOP)
    rollback._undo_apps(env)
    assert env.ledger.data["apps"][AID]["state"] == "reverted"
    assert any(f"{AID}: v1 restored; it was already unhealthy before the migration ({NAME}: restarting" in m
               for m in env.ctx.logs)  # fmt: skip
    assert any("was not healthy in v1 before the migration" in c for c in env.ledger.data["checklist"])
    assert not any("did not come back healthy" in c for c in env.ledger.data["checklist"])


def test_a1_docker_status_restarting_counts_as_restarting(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(running=False, status="restarting"), CRASH_LOOP)
    rollback._undo_apps(env)
    assert env.ledger.data["apps"][AID]["state"] == "reverted"


def test_a2_a_baseline_healthy_container_back_unhealthy_fails_the_restore(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(health="unhealthy"), HEALTHY)
    with pytest.raises(StepError) as ei:
        rollback._undo_apps(env)
    assert ei.value.code == "restore_failed"
    assert env.ledger.data["apps"][AID]["state"] == "configured"
    assert f"{AID}: v1 restored and NOT healthy" in env.ctx.logs


def test_a2_a_baseline_unhealthy_container_that_stays_down_still_fails(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(running=False), CRASH_LOOP)
    with pytest.raises(StepError):
        rollback._undo_apps(env)
    assert env.ledger.data["apps"][AID]["state"] == "configured"


def test_a2_a_healthy_restore_of_an_unhealthy_baseline_reads_healthy(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(health="healthy"), CRASH_LOOP)
    rollback._undo_apps(env)
    assert f"{AID}: v1 restored and healthy" in env.ctx.logs
    assert not any("was not healthy" in c for c in env.ledger.data["checklist"])


def test_a4_without_a_baseline_the_probe_is_as_strict_as_before(tmp_path, monkeypatch):
    env = world(tmp_path, monkeypatch, _info(restarting=True, count=20, health="starting"))
    with pytest.raises(StepError) as ei:
        rollback._undo_apps(env)
    assert ei.value.code == "restore_failed"


def _fake_env(tmp_path, docker, plan=None):
    led = Ledger.create(tmp_path / "state", "r1")
    sd = Systemd(run=lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))
    return Env(SimpleNamespace(docker=docker), Ctx(), {"plan": plan or PLAN}, led, sd)


def test_a3_step1_records_the_baseline_and_a_resumed_run_keeps_the_first(tmp_path):
    docker = FakeDocker()
    docker.add_container(NAME, status="restarting")
    docker.add_container("Gone")
    env = _fake_env(tmp_path, docker, {"apps": [{"app_id": AID, "v1_container": NAME, "sidecars": [
        {"v1_container": "Gone"}]}, {"app_id": "x", "v1_container": "Missing"}]})  # fmt: skip
    s01_freeze.do(env)
    first = env.ledger.data["facts"][v1_health.FACT]
    assert first[NAME]["state"] == "restarting" and "Missing" not in first
    assert any("not healthy in v1 before the migration: " + NAME in m for m in env.ctx.logs)
    docker.containers[NAME].status = "running"
    docker.set_health(NAME, "healthy")
    s01_freeze.do(Env(env.rt, Ctx(), env.report, Ledger.load(env.ledger.run_dir), env.systemd))
    again = Ledger.load(env.ledger.run_dir).data["facts"][v1_health.FACT]
    assert again[NAME] == first[NAME] == {"state": "restarting", "health": None, "restarts": 0}


def test_a3_the_stop_mark_is_written_once_and_a_climbing_count_is_unhealthy(tmp_path):
    counts = iter([5, 9])
    docker = SimpleNamespace(inspect_container=lambda name: _info(count=next(counts)))
    env = _fake_env(tmp_path, docker)
    env.ledger.note(v1_health.FACT, {NAME: {"state": "running", "health": None, "restarts": 2}})
    v1_health.mark_stop(env, [NAME, "Other"])
    v1_health.mark_stop(env, [NAME])
    entry = env.ledger.data["facts"][v1_health.FACT][NAME]
    assert entry["restarts_at_stop"] == 5
    assert v1_health.baseline_reason(entry) == "restart count 2 -> 5"
    assert v1_health.baseline_reason({"state": "running", "health": None, "restarts": 7}) is None
    assert v1_health.baseline_reason({"state": "running", "health": "healthy", "restarts": 0}) is None
    assert v1_health.baseline_reason(None) is None


def test_a3_the_stop_mark_needs_a_baseline(tmp_path):
    env = _fake_env(tmp_path, SimpleNamespace(inspect_container=lambda name: pytest.fail("no baseline, no inspect")))
    v1_health.mark_stop(env, [NAME])
    assert v1_health.FACT not in env.ledger.data["facts"]


def test_b_the_dry_run_warns_for_a_restarting_or_unhealthy_container_only(tmp_path):
    fx = build_v1(tmp_path)
    fx.docker.containers["Qbittorrent"].status = "restarting"
    fx.docker.set_health("Paperless_webserver", "unhealthy")
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    warns = [w for w in rep.sections[1].warnings if "is not healthy in v1" in w]
    tail = "; the migration replaces it, and a rollback puts it back as it is"
    assert "Qbittorrent (qbittorrent) is not healthy in v1 (restarting)" + tail in warns
    assert any(w.startswith("Paperless_webserver (") and "(health unhealthy)" in w for w in warns)
    assert len(warns) == 2  # Sonarr and the rest are healthy


def test_b_many_restarts_are_a_warning_and_a_few_are_not():
    assert v1_health.dryrun_reason({"state": "running", "health": None, "restarts": 4}) == "4 restarts"
    assert v1_health.dryrun_reason({"state": "running", "health": "starting", "restarts": 3}) is None
