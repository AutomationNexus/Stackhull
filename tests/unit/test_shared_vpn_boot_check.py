"""After a reboot, shared members come back only onto a healthy tunnel (vpn.boot_check)."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn import member, on_tunnel
from test_shared_vpn import srt as _srt
from test_shared_vpn_fail_closed import old_own, plain_main

from stackhull.core import activity
from stackhull.core.jobs import JobConflict
from stackhull.lifecycle import health, records, shared_vpn

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    ticks = iter(range(0, 1_000_000, 100))
    monkeypatch.setattr(shared_vpn, "_clock", lambda: next(ticks))
    monkeypatch.setattr(shared_vpn, "_sleep", lambda s: None)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)


def deployed_member(rt, app_id="a", status="running"):
    ctx = StubCtx(rt)
    member(rt, app_id)
    shared_vpn.reconcile(ctx, app_id)
    on_tunnel(rt, app_id, status=status)


def methods(rt):
    return [c.method for c in rt.docker.calls]


def actions(rt, action):
    return activity.list_recent(rt.db, 10, action=action)


def test_a_healthy_tunnel_with_healthy_members_restarts_nothing(srt):
    deployed_member(srt)
    srt.docker.calls.clear()
    out = shared_vpn._boot_check_job(StubCtx(srt), {})
    assert out == {"fixed": [], "stopped": []}
    assert not {"compose_recreate", "compose_restart", "stop_container"} & set(methods(srt))
    assert len(actions(srt, shared_vpn.BOOT_DONE)) == 1 and not actions(srt, shared_vpn.BOOT_DOWN)


def test_a_member_on_a_gone_namespace_is_recreated_by_the_cascade(srt):
    deployed_member(srt)
    srt.docker.containers["cs-a"].joins = "0" * 64
    assert health.namespace_gone(srt, "a")
    out = shared_vpn._boot_check_job(StubCtx(srt), {})
    assert out["fixed"] == ["a"]
    assert "compose_recreate" in methods(srt) and not health.namespace_gone(srt, "a")
    assert actions(srt, shared_vpn.BOOT_DONE)[0].detail == {"fixed": ["a"]}


def test_a_member_that_is_not_running_is_started_onto_the_tunnel(srt):
    deployed_member(srt, status="exited")
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["fixed"] == ["a"]


def test_a_member_the_operator_stopped_is_left_alone(srt):
    deployed_member(srt, status="exited")
    records.set_desired_state(srt.db, "a", "stopped")
    srt.docker.calls.clear()
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["fixed"] == []
    assert "compose_recreate" not in methods(srt)


def test_a_tunnel_that_never_turns_healthy_stops_every_running_member(srt):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    srt.docker.tunnel_health = "starting"
    srt.docker.set_health("cs-vpn-gluetun", "starting")
    out = shared_vpn._boot_check_job(StubCtx(srt), {})
    assert out == {"fixed": [], "stopped": ["a", "b"]}
    assert not srt.docker.inspect_container("cs-a")["State"]["Running"]
    assert not srt.docker.inspect_container("cs-b")["State"]["Running"]
    assert records.wants_running(srt.db, "a") and records.wants_running(srt.db, "b")  # intent untouched
    assert len(actions(srt, shared_vpn.BOOT_DOWN)) == 1


def test_no_shared_members_queues_nothing(srt):
    submitted = []
    srt.runner = type("R", (), {"submit": lambda self, *a, **k: submitted.append(a) or 1})()
    assert shared_vpn.start_boot_check(srt) is None and submitted == []
    deployed_member(srt)
    assert shared_vpn.start_boot_check(srt) == 1
    assert submitted[0][0] == shared_vpn.BOOT_KIND


def test_a_conflicting_boot_check_is_not_an_error(srt):
    deployed_member(srt)

    def busy(*a, **k):
        raise JobConflict("already queued")

    srt.runner = type("R", (), {"submit": staticmethod(busy)})()
    assert shared_vpn.start_boot_check(srt) is None


# --- an upgraded own app still on its live old tunnel is not a boot member ------------


def running(rt, app_id):
    return bool(((rt.docker.inspect_container(f"cs-{app_id}") or {}).get("State") or {}).get("Running"))


def no_runner(rt):
    submitted = []
    rt.runner = type("R", (), {"submit": lambda self, *a, **k: submitted.append(a) or 1})()
    return submitted


def test_an_upgraded_own_app_on_its_live_old_tunnel_queues_no_boot_check(srt):
    old_own(srt, "a")  # stored VPN-on, never joined: main runs in cs-a-gluetun by its 64-hex id
    assert health.pending_join(srt, "a") and health.on_old_gluetun(srt, "a")
    submitted = no_runner(srt)
    assert shared_vpn.start_boot_check(srt) is None and submitted == []
    assert shared_vpn._boot_check_job(StubCtx(srt), {}) == {"fixed": [], "stopped": []}
    assert running(srt, "a") and "stop_container" not in methods(srt)


def test_an_unhealthy_tunnel_stops_the_members_but_not_an_app_on_its_old_tunnel(srt):
    deployed_member(srt, "b")
    old_own(srt, "a")
    srt.docker.set_health("cs-vpn-gluetun", "starting")
    out = shared_vpn._boot_check_job(StubCtx(srt), {})
    assert out == {"fixed": [], "stopped": ["b"]}
    assert running(srt, "a") and not running(srt, "b")


def test_a_pending_joiner_outside_any_tunnel_is_still_stopped(srt):  # fail closed
    plain_main(srt, "a")  # stored VPN-on, running in no tunnel at all
    submitted = no_runner(srt)
    assert shared_vpn.start_boot_check(srt) == 1 and submitted
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["stopped"] == ["a"]
    assert not running(srt, "a")


def test_a_pending_joiner_whose_old_tunnel_is_down_is_still_stopped(srt):  # fail closed
    old_own(srt, "a", status="exited")
    assert not health.on_old_gluetun(srt, "a")
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["stopped"] == ["a"]
    assert not running(srt, "a")
