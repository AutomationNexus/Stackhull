"""WP-314 (NET-1): an inline namespace watch submits the single-flight vpn.boot_check; it is never a job itself."""

from __future__ import annotations

import copy
import json

import pytest
from test_shared_vpn_boot_check import deployed_member, methods
from test_shared_vpn_boot_check import srt as _srt

from stackhull.core import activity
from stackhull.core.jobs import JobConflict
from stackhull.core.scheduler import Interval
from stackhull.lifecycle import health, records, redeploy, shared_vpn
from stackhull.notify import events

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn


class Runner:
    """A runner that records what the watch submits."""

    def __init__(self, error=None):
        self.submitted, self.error = [], error

    def submit(self, kind, params, *, actor, **kw):
        if self.error:
            raise self.error
        self.submitted.append((kind, params, actor))
        return len(self.submitted)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    shared_vpn._heal_reset()
    box = {"now": 10_000.0}
    monkeypatch.setattr(shared_vpn, "_clock", lambda: box["now"])
    monkeypatch.setattr(shared_vpn, "_sleep", lambda s: None)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)
    yield box
    shared_vpn._heal_reset()


def stale(rt, app_id="a"):
    rt.docker.containers[f"cs-{app_id}"].joins = "0" * 64  # the gluetun it joined is gone


def tick(rt, n=2):
    """Run the watch ``n`` times: the debounce needs a member stuck on two ticks in a row."""
    for _ in range(n):
        shared_vpn._watch(rt)


def rows(rt, action):
    return activity.list_recent(rt.db, 20, action=action)


def test_a_member_on_a_gone_namespace_submits_one_boot_check_and_one_row(srt):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    tick(srt)
    assert srt.runner.submitted == [(shared_vpn.BOOT_KIND, {}, "system")]
    got = rows(srt, "vpn.self_heal")
    assert len(got) == 1 and got[0].detail == {"stuck": ["a"], "job_id": 1}


def test_a_healthy_namespace_submits_nothing_and_only_inspects(srt):
    deployed_member(srt)
    srt.runner = Runner()
    srt.docker.calls.clear()
    tick(srt)
    assert srt.runner.submitted == [] and not rows(srt, "vpn.self_heal")
    assert set(methods(srt)) <= {"inspect_container"}


def test_no_deployed_members_makes_no_docker_call(srt):
    srt.runner = Runner()
    srt.docker.calls.clear()
    shared_vpn._watch(srt)
    assert methods(srt) == [] and srt.runner.submitted == []


def test_gluetun_stopped_on_purpose_submits_nothing(srt):
    deployed_member(srt)
    stale(srt)
    records.mark_installed(srt.db, shared_vpn.ID, 1)
    records.set_desired_state(srt.db, shared_vpn.ID, "stopped")
    srt.runner = Runner()
    srt.docker.calls.clear()
    shared_vpn._watch(srt)
    assert srt.runner.submitted == [] and methods(srt) == []


@pytest.mark.parametrize("kind", ["vpn.boot_check", "vpn.redeploy"])
def test_a_live_boot_check_or_redeploy_job_submits_nothing(srt, kind):
    deployed_member(srt)
    stale(srt)
    with srt.db.transaction() as conn:
        conn.execute("INSERT INTO jobs(kind, params_json, status, created_at, actor, log_path) "
                     "VALUES (?, '{}', 'running', '2026-01-01T00:00:00Z', 'system', '')", (kind,))
    srt.runner = Runner()
    srt.docker.calls.clear()
    shared_vpn._watch(srt)
    assert srt.runner.submitted == [] and methods(srt) == []


def test_a_member_that_is_not_running_while_gluetun_runs_is_stuck(srt):
    deployed_member(srt, status="exited")
    srt.runner = Runner()
    tick(srt)
    assert len(srt.runner.submitted) == 1


def test_a_member_the_operator_stopped_is_not_stuck(srt):
    deployed_member(srt, status="exited")
    records.set_desired_state(srt.db, "a", "stopped")
    srt.runner = Runner()
    tick(srt)
    assert srt.runner.submitted == []


def test_backoff_gives_up_after_three_unresolved_submissions_and_a_clean_check_resets(srt, _clean):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    tick(srt)
    _clean["now"] += 120
    tick(srt)  # inside 10 minutes: no second submit
    assert len(srt.runner.submitted) == 1
    for n in (2, 3):
        _clean["now"] += 600
        tick(srt)
        assert len(srt.runner.submitted) == n
    assert not rows(srt, "vpn.self_heal_gave_up")
    _clean["now"] += 600
    tick(srt, 3)
    assert len(srt.runner.submitted) == 3 and len(rows(srt, "vpn.self_heal_gave_up")) == 1
    srt.docker.containers["cs-a"].joins = srt.docker.inspect_container("cs-vpn-gluetun")["Id"]  # healed
    shared_vpn._watch(srt)
    stale(srt)
    _clean["now"] += 600
    tick(srt)
    assert len(srt.runner.submitted) == 4  # the counter was reset


def test_a_set_change_inside_the_gap_does_not_submit(srt, _clean):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    srt.runner = Runner()
    tick(srt)
    assert len(srt.runner.submitted) == 1
    stale(srt, "b")
    _clean["now"] += 240
    tick(srt, 3)
    assert len(srt.runner.submitted) == 1
    _clean["now"] += 400
    tick(srt)
    assert len(srt.runner.submitted) == 2


def test_a_clean_then_stuck_cycle_inside_the_gap_does_not_submit(srt, _clean):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    tick(srt)
    healed = srt.docker.inspect_container("cs-vpn-gluetun")["Id"]
    srt.docker.containers["cs-a"].joins = healed
    shared_vpn._watch(srt)
    stale(srt)
    _clean["now"] += 360
    tick(srt, 3)
    assert len(srt.runner.submitted) == 1


def test_a_member_out_of_budget_gets_no_new_budget_from_another_members_change(srt, _clean):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    srt.runner = Runner()
    for _ in range(3):
        tick(srt)
        _clean["now"] += 600
    tick(srt)
    assert len(srt.runner.submitted) == 3 and len(rows(srt, "vpn.self_heal_gave_up")) == 1
    stale(srt, "b")
    for _ in range(3):
        tick(srt)
        _clean["now"] += 600
    assert len(srt.runner.submitted) == 6  # three more, all for b alone
    assert [r.detail["stuck"] for r in rows(srt, "vpn.self_heal")[:3]] == [["b"]] * 3
    assert shared_vpn._heal["counts"]["a"] == 3 and len(rows(srt, "vpn.self_heal_gave_up")) == 1  # a only; b is not yet out


def test_a_member_stuck_throughout_is_not_starved_by_a_changing_set(srt):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    srt.runner = Runner()
    shared_vpn._watch(srt)  # {a}
    stale(srt, "b")
    shared_vpn._watch(srt)  # {a, b}: a is stuck on both ticks
    assert len(srt.runner.submitted) == 1
    assert rows(srt, "vpn.self_heal")[0].detail["stuck"] == ["a"]


def test_a_namespace_stale_member_on_the_same_gluetun_id_submits_once(srt):
    deployed_member(srt)
    srt.docker._need("cs-a").started_at = "2000-01-01T00:00:00Z"
    srt.docker._need("cs-vpn-gluetun").started_at = "2000-01-02T00:00:00Z"
    assert not health.namespace_gone(srt, "a") and health.namespace_stale(srt, "a")
    srt.runner = Runner()
    tick(srt)
    assert len(srt.runner.submitted) == 1


def test_a_member_held_by_a_mount_hold_is_not_stuck(srt):
    deployed_member(srt, status="exited")
    (srt.paths.root / redeploy.HOLDS_FILE).write_text(
        json.dumps({"held": {"cs-a": {"app": "a", "mount": "/m", "held_at": "x"}}}), encoding="utf-8")
    srt.runner = Runner()
    tick(srt, 3)
    assert srt.runner.submitted == [] and not rows(srt, "vpn.self_heal")


def test_a_live_job_of_a_member_or_a_backup_skips_the_tick(srt):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    for kind, app in (("app.redeploy", "a"), ("backup.run", None)):
        with srt.db.transaction() as conn:
            conn.execute("INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path) "
                         "VALUES (?, ?, '{}', 'running', '2026-01-01T00:00:00Z', 'system', '')", (kind, app))
        srt.docker.calls.clear()
        tick(srt)
        assert srt.runner.submitted == [] and methods(srt) == []
        with srt.db.transaction() as conn:
            conn.execute("DELETE FROM jobs")


def test_the_debounce_needs_the_same_member_on_two_ticks(srt):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    shared_vpn._watch(srt)
    assert srt.runner.submitted == []
    shared_vpn._watch(srt)
    assert len(srt.runner.submitted) == 1


def test_another_member_failing_after_a_give_up_is_still_repaired(srt, _clean):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    srt.runner = Runner()
    for _ in range(3):
        tick(srt)
        _clean["now"] += 600
    tick(srt)
    assert len(rows(srt, "vpn.self_heal_gave_up")) == 1 and len(srt.runner.submitted) == 3
    stale(srt, "b")  # b has its own budget; a stays given up
    tick(srt)
    assert len(srt.runner.submitted) == 4


def test_an_unreadable_gluetun_leaves_the_backoff_state_unchanged(srt, _clean):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    tick(srt)
    before = copy.deepcopy(shared_vpn._heal)
    srt.docker.containers["cs-vpn-gluetun"].status = "exited"
    _clean["now"] += 5
    tick(srt)
    assert shared_vpn._heal == before and len(srt.runner.submitted) == 1


def test_gluetun_is_inspected_once_per_tick(srt):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    srt.runner = Runner()
    srt.docker.calls.clear()
    shared_vpn._watch(srt)
    inspected = [c.args["name"] for c in srt.docker.calls if c.method == "inspect_container"]
    assert inspected.count("cs-vpn-gluetun") == 1


def test_a_conflicting_boot_check_is_not_an_error_and_writes_no_row(srt):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner(error=JobConflict("already queued"))
    tick(srt)
    assert not rows(srt, "vpn.self_heal") and shared_vpn._heal["counts"] == {}


def test_a_docker_error_is_caught_and_logged_once(srt, caplog):
    deployed_member(srt)

    def boom(name):
        raise RuntimeError("docker is down")

    srt.docker.inspect_container = boom
    srt.runner = Runner()
    tick(srt)
    assert srt.runner.submitted == []
    assert sum("self-heal check failed" in r.getMessage() for r in caplog.records) == 1


def test_the_schedule_is_inline_and_adds_no_job_kind():
    calls = []
    scheduler = type("S", (), {"register": lambda self, *a: calls.append(a)})()
    shared_vpn.register_schedule(scheduler)
    name, trigger, fn = calls[0]
    assert isinstance(trigger, Interval) and trigger.seconds == 120 and fn is shared_vpn._watch
    from stackhull.core.jobs import _KINDS

    assert name not in _KINDS


def test_the_notification_events_are_in_the_catalogue():
    assert {"vpn_self_heal", "vpn_self_heal_gave_up"} <= set(events.EVENTS)
    assert events.EVENTS["vpn_self_heal"].title == "Shared VPN repair started: {tunnel}"


def test_an_unwell_tunnel_submits_nothing_until_it_is_healthy(srt, _clean):
    deployed_member(srt, status="exited")
    srt.runner = Runner()
    for status in ("unhealthy", "starting"):
        srt.docker.set_health(shared_vpn.vpn.SHARED_CONTAINER, status)
        for _ in range(6):
            _clean["now"] += 60
            shared_vpn._watch(srt)
        assert srt.runner.submitted == [] and not rows(srt, "vpn.self_heal"), status
    assert not shared_vpn._heal["counts"]  # no attempt was counted while it was unwell
    srt.docker.set_health(shared_vpn.vpn.SHARED_CONTAINER, "healthy")
    tick(srt, 2)
    assert len(srt.runner.submitted) == 1
