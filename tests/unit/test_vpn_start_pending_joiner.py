"""A VPN app that is not on the shared tunnel yet joins it on start, never starts plain."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn import MANAGED, member
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.lifecycle import health, records, redeploy, shared_vpn
from stackhull.lifecycle.redeploy import LifecycleError

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn
PLAIN = {"HostConfig": {"NetworkMode": "stackhull"}}
TUNNEL = {"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}}


def joiner(rt, app_id="a", extra=PLAIN):
    member(rt, app_id)
    rt.docker.add_container(f"cs-{app_id}", project=f"cs-{app_id}", service=app_id, labels=MANAGED, inspect_extra=extra)
    rt.docker.containers[f"cs-{app_id}"].status = "exited"


@pytest.fixture
def seen(monkeypatch, srt):
    calls: list[str] = []
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: calls.append("gate"))
    monkeypatch.setattr(redeploy, "redeploy_app", lambda ctx, a, **k: calls.append(f"redeploy {a}"))
    return calls


def methods(rt):
    return [c.method for c in rt.docker.calls]


def test_a_pending_joiner_is_named_and_points_at_the_shared_tunnel(srt):
    joiner(srt)
    assert health.pending_join(srt, "a")
    assert health.gluetun_of(srt, "a") == vpn.SHARED_CONTAINER  # never cs-a-gluetun (the reported bug)
    assert not health.namespace_stale(srt, "a")
    member(srt, "b", {})
    assert not health.pending_join(srt, "b")  # VPN off
    assert not health.pending_join(srt, vpn.SHARED_ID)


def test_starting_a_pending_joiner_runs_the_join(srt, seen):
    ctx = StubCtx(srt)
    joiner(srt)
    redeploy.start_app(ctx, "a")
    assert seen == ["redeploy a"]
    assert not {"compose_start", "compose_up", "start_container"} & set(methods(srt))
    assert any("joining it (a redeploy)" in line for line in ctx.lines)
    assert records.wants_running(srt.db, "a")


def test_restarting_a_pending_joiner_runs_the_join(srt, seen, monkeypatch):
    joiner(srt)

    def join(ctx, app_id, **_):  # the join recreates the app's container (as `compose up` does)
        seen.append(f"redeploy {app_id}")
        srt.docker.start_container(f"cs-{app_id}")

    monkeypatch.setattr(redeploy, "redeploy_app", join)
    stamps = redeploy.restart_app(StubCtx(srt), "a")
    after = srt.docker.inspect_container("cs-a")["State"]["StartedAt"]
    assert after and stamps == {"cs-a": (None, after)}  # the new container's start, no "before"
    assert seen == ["redeploy a"]
    assert "compose_restart" not in methods(srt)


def test_a_container_that_vanished_after_the_join_is_skipped_in_the_stamps(srt, seen, monkeypatch):
    joiner(srt)
    srt.docker.add_container("cs-a-redis", project="cs-a", service="a-redis")
    monkeypatch.setattr(redeploy, "redeploy_app", lambda ctx, app_id, **_: srt.docker.start_container("cs-a"))
    inspect = srt.docker.inspect_container
    monkeypatch.setattr(srt.docker, "inspect_container",
                        lambda name, **kw: None if name == "cs-a-redis" else inspect(name, **kw))  # fmt: skip
    stamps = redeploy.restart_app(StubCtx(srt), "a")  # listed, then gone: no TypeError
    assert list(stamps) == ["cs-a"] and stamps["cs-a"][0] is None


def test_a_failed_join_on_start_leaves_the_app_stopped(srt, monkeypatch):
    """The join's reconcile: cs-vpn cannot come up, so the rollback keeps the plain main stopped.

    The stub app cannot render, so the redeploy is cut down to the join it runs first.
    """
    ctx = StubCtx(srt)
    joiner(srt)
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "redeploy_app", lambda c, a, **k: shared_vpn.reconcile(c, a))
    srt.docker.containers["cs-a"].status = "running"  # it ran plain before: the join stops it first
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        redeploy.start_app(ctx, "a")
    assert not srt.docker.inspect_container("cs-a")["State"]["Running"]
    assert ("start_container", "cs-a") not in [(c.method, c.args.get("name")) for c in srt.docker.calls]
    assert "compose_start" not in methods(srt)


def test_no_shared_tunnel_refuses_the_start(srt, seen):
    joiner(srt)
    srt.secrets.delete("vpn.wireguard_private_key")  # the shared tunnel is no longer configured
    with pytest.raises(LifecycleError, match=redeploy.NO_TUNNEL):
        redeploy.start_app(StubCtx(srt), "a")
    assert seen == []
    assert not {"compose_start", "compose_up", "start_container"} & set(methods(srt))
    assert redeploy.NO_TUNNEL == ("VPN is on but the shared VPN is not set up; "
                                  "set it up under Settings → Shared VPN or turn this app's VPN off")


def test_without_the_tunnel_lock_the_start_is_refused(srt, seen, monkeypatch):
    joiner(srt)
    monkeypatch.setattr(shared_vpn, "_held", lambda: ("app:a",))  # the boot sweep holds only app:a
    with pytest.raises(LifecycleError, match="has not joined it yet"):
        redeploy.start_app(StubCtx(srt), "a")
    assert seen == []
    assert "compose_start" not in methods(srt)


def test_a_member_starts_as_before(srt, seen):
    ctx = StubCtx(srt)
    joiner(srt, extra=TUNNEL)
    records.upsert_app(srt.db, vpn.SHARED_ID, options={**records.get_app(srt.db, vpn.SHARED_ID).options,
                                                       "members": ["a"]}, exposure="internal", auth_mode="none")
    stack = srt.paths.stacks / "a"
    stack.mkdir(parents=True, exist_ok=True)
    (stack / "compose.yml").write_text("services: {}\n")
    assert not health.pending_join(srt, "a")
    redeploy.start_app(ctx, "a")
    assert "compose_start" in methods(srt)
    assert seen == ["gate"]


def test_the_start_job_takes_the_join_locks_only_for_a_pending_joiner(srt):
    joiner(srt)
    assert shared_vpn.LOCK in redeploy._start_lock({"app": "a"}, srt)
    assert "network" in redeploy._start_lock({"app": "a"}, srt)
    member(srt, "b", {})
    assert redeploy._start_lock({"app": "b"}, srt) == ["app:b"]
