"""A failed shared-VPN join never leaves a VPN app on the plain network."""

from __future__ import annotations

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_shared_vpn import MANAGED, member
from test_shared_vpn import srt as _srt

from stackhull.core import activity
from stackhull.lifecycle import health, records, redeploy, shared_vpn
from stackhull.lifecycle.health import HealthGateFailed
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.net import preflight

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn
PLAIN = {"HostConfig": {"NetworkMode": "stackhull"}}
TUNNEL = {"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}}
CALLS = lambda rt: [(c.method, c.args.get("name") or c.args.get("project")) for c in rt.docker.calls]  # noqa: E731


def plain_main(rt, app_id="a", extra=PLAIN):
    member(rt, app_id)
    rt.docker.add_container(f"cs-{app_id}", project=f"cs-{app_id}", service=app_id, labels=MANAGED, inspect_extra=extra)


@pytest.fixture(autouse=True)
def _mounts(monkeypatch):
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)


def assert_held_off(rt, ctx):
    assert ("start_container", "cs-a") not in CALLS(rt)
    assert not rt.docker.inspect_container("cs-a")["State"]["Running"]
    assert any(line.startswith("a: left stopped: the VPN join failed") for line in ctx.lines)
    assert [r.target for r in activity.list_recent(rt.db, 5, action=shared_vpn.JOIN_FAILED)] == ["a"]
    assert records.wants_running(rt.db, "a")  # the operator's intent is untouched


def test_a_plain_joiner_whose_up_fails_stays_stopped(srt):
    ctx = StubCtx(srt)
    plain_main(srt)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    assert_held_off(srt, ctx)


def test_a_plain_joiner_whose_tunnel_never_turns_healthy_stays_stopped(srt):
    ctx = StubCtx(srt)
    plain_main(srt)
    srt.docker.tunnel_health = "unhealthy"
    with pytest.raises(HealthGateFailed):
        shared_vpn.reconcile(ctx, "a")
    assert_held_off(srt, ctx)


OLD_ID = "cd" * 32  # the 64-hex id Docker records in NetworkMode for a compose ``service:`` network


def old_own(rt, app_id="a", status="running", health="healthy"):
    """An upgraded own app: main runs in its own cs-<app>-gluetun's namespace, by that gluetun's id."""
    rt.docker.add_container(f"cs-{app_id}-gluetun", project=f"cs-{app_id}", service=f"{app_id}-gluetun",
                            labels=MANAGED, status=status, inspect_extra={"Id": OLD_ID})  # fmt: skip
    if health:
        rt.docker.set_health(f"cs-{app_id}-gluetun", health)  # gluetun's own HEALTHCHECK
    plain_main(rt, app_id, extra={"HostConfig": {"NetworkMode": f"container:{OLD_ID}"}})


def test_an_old_own_mode_joiner_that_fails_goes_back_onto_its_own_tunnel(srt):
    ctx = StubCtx(srt)
    old_own(srt)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    calls = CALLS(srt)
    assert calls.index(("start_container", "cs-a-gluetun")) < calls.index(("start_container", "cs-a"))
    assert srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]  # kept, never removed
    assert srt.docker.inspect_container("cs-a")["State"]["Running"]
    assert health.on_old_gluetun(srt, "a") and not activity.list_recent(srt.db, 5, action=shared_vpn.JOIN_FAILED)


def test_an_old_own_mode_joiner_whose_gluetun_cannot_start_again_is_left_stopped(srt, monkeypatch):  # fail closed
    ctx = StubCtx(srt)
    old_own(srt)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    start = srt.docker.start_container

    def start_container(name, *a, **kw):
        if name == "cs-a-gluetun":
            raise RuntimeError("synthetic start failure")
        return start(name, *a, **kw)

    monkeypatch.setattr(srt.docker, "start_container", start_container)
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    assert_held_off(srt, ctx)


def on_tunnel(rt, app_id="a"):
    """Record ``app_id`` in the last cs-vpn render: a member, not a pending joiner."""
    row = records.get_app(rt.db, "vpn")
    records.upsert_app(rt.db, "vpn", options={**row.options, "members": [app_id]}, exposure="internal",
                       auth_mode="none")


def stack_for(rt, app_id="a"):
    d = rt.paths.stacks / app_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "compose.yml").write_text(yaml.safe_dump({"services": {app_id: {
        "container_name": f"cs-{app_id}", "image": "example.com/app:1", "labels": MANAGED}}}))


def test_start_app_recreates_a_vpn_main_that_has_a_plain_network(srt, monkeypatch):
    ctx = StubCtx(srt)
    plain_main(srt)
    srt.docker.containers["cs-a"].status = "exited"
    stack_for(srt)
    on_tunnel(srt)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    assert health.tunnel_ok(srt, "a") is False
    redeploy.start_app(ctx, "a")
    methods = [m for m, _ in CALLS(srt)]
    assert "compose_up" in methods and "compose_start" not in methods
    assert any("not in a tunnel namespace" in line for line in ctx.lines)


def test_start_app_still_starts_a_main_that_is_in_a_tunnel(srt, monkeypatch):
    ctx = StubCtx(srt)
    plain_main(srt, extra=TUNNEL)
    srt.docker.containers["cs-a"].status = "exited"
    stack_for(srt)
    on_tunnel(srt)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    assert health.tunnel_ok(srt, "a") is True
    redeploy.start_app(ctx, "a")
    methods = [m for m, _ in CALLS(srt)]
    assert "compose_start" in methods and "compose_up" not in methods


def test_tunnel_ok_is_not_applicable_without_vpn_or_container(srt):
    member(srt, "b", {})  # VPN off
    srt.docker.add_container("cs-b", project="cs-b", service="b", labels=MANAGED, inspect_extra=PLAIN)
    assert health.tunnel_ok(srt, "b") is None
    member(srt, "c")  # VPN on, no container yet
    assert health.tunnel_ok(srt, "c") is None


def applied(rt):
    return preflight.check_vpn_applied(rt)


def test_vpn_applied_check(srt):
    assert applied(srt) is None  # no app has the VPN on
    plain_main(srt)
    r = applied(srt)
    assert r.status == "fail" and r.data == {"apps": ["a"]} and "cs redeploy a" in r.hint
    srt.docker.containers["cs-a"].status = "exited"
    assert applied(srt).status == "ok"  # stopped, but no failed join recorded
    activity.record(srt.db, actor="system", action=shared_vpn.JOIN_FAILED, target="a")
    r = applied(srt)
    assert r.status == "warn" and r.data == {"apps": ["a"]}
    records.set_desired_state(srt.db, "a", "stopped")
    assert applied(srt).status == "ok"  # the operator stopped it
    records.set_desired_state(srt.db, "a", "running")
    srt.docker.containers["cs-a"].inspect_extra = TUNNEL
    srt.docker.containers["cs-a"].status = "running"
    assert applied(srt).status == "ok"


def test_a_failed_joiner_starts_only_once_its_old_gluetun_is_healthy_again(srt, monkeypatch):
    ctx = StubCtx(srt)
    old_own(srt)
    polls = []
    real = shared_vpn._one

    def one(rt, name, probe, restarts):  # a restarted gluetun runs before its firewall is up: starting, then healthy
        if name == "cs-a-gluetun":
            polls.append(name)
            srt.docker.set_health(name, "healthy" if len(polls) >= 3 else "starting")
        return real(rt, name, probe, restarts)

    monkeypatch.setattr(shared_vpn, "_one", one)
    monkeypatch.setattr(shared_vpn, "_sleep", lambda s: None)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    assert len(polls) == 3  # main waited through two "starting" polls
    calls = CALLS(srt)
    assert calls.index(("start_container", "cs-a-gluetun")) < calls.index(("start_container", "cs-a"))
    assert srt.docker.inspect_container("cs-a")["State"]["Running"]


def test_a_failed_joiner_whose_old_gluetun_never_turns_healthy_stays_stopped(srt, monkeypatch):  # fail closed
    ctx = StubCtx(srt)
    old_own(srt, health="starting")
    ticks = iter(range(0, 1_000_000, 10))
    monkeypatch.setattr(shared_vpn, "_clock", lambda: next(ticks))
    monkeypatch.setattr(shared_vpn, "_sleep", lambda s: None)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    assert srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]  # started again, kept
    assert ("start_container", "cs-a") not in CALLS(srt)
    assert_held_off(srt, ctx)
    assert any("did not become healthy again" in line for line in ctx.lines)


def test_a_failed_joiner_whose_old_gluetun_has_no_healthcheck_stays_stopped(srt):  # fail closed, never Running-only
    ctx = StubCtx(srt)
    old_own(srt, health=None)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    assert ("start_container", "cs-a") not in CALLS(srt)
    assert_held_off(srt, ctx)


# --- the old own gluetun matched by its real 64-hex container Id --------------------------------------


def old_own_by_real_id(rt, app_id="a"):
    """An old own app as Docker records it: main's ``NetworkMode`` is ``container:<the gluetun's own 64-hex Id>``."""
    rt.docker.add_container(f"cs-{app_id}-gluetun", project=f"cs-{app_id}", service=f"{app_id}-gluetun",
                            labels=MANAGED)  # fmt: skip
    rt.docker.set_health(f"cs-{app_id}-gluetun", "healthy")
    full = rt.docker.containers[f"cs-{app_id}-gluetun"].id
    assert len(full) == 64 and all(ch in "0123456789abcdef" for ch in full)
    assert rt.docker.inspect_container(f"cs-{app_id}-gluetun")["Id"] == full
    plain_main(rt, app_id, extra={"HostConfig": {"NetworkMode": f"container:{full}"}})
    return full


def test_an_old_gluetun_is_matched_by_its_real_64_hex_id_and_only_by_it(srt):
    full = old_own_by_real_id(srt)
    assert health.on_old_gluetun(srt, "a")
    for other in ("ab" * 32, full[:12]):  # another container's Id, or a short Id: not the old tunnel (fail closed)
        srt.docker.containers["cs-a"].inspect_extra = {"HostConfig": {"NetworkMode": f"container:{other}"}}
        assert not health.on_old_gluetun(srt, "a"), other


def test_a_joiner_on_its_old_gluetun_by_real_id_that_fails_goes_back_onto_it(srt):
    ctx = StubCtx(srt)
    full = old_own_by_real_id(srt)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    calls = CALLS(srt)
    assert calls.index(("start_container", "cs-a-gluetun")) < calls.index(("start_container", "cs-a"))
    assert srt.docker.containers["cs-a-gluetun"].id == full  # the same container, started again, never removed
    assert srt.docker.inspect_container("cs-a")["HostConfig"]["NetworkMode"] == f"container:{full}"
    assert health.on_old_gluetun(srt, "a")
