"""Start, restart and rollback recreate a stopped shared member whose tunnel was replaced."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn import joined, member, on_tunnel, tunnel_id
from test_shared_vpn import srt as _srt

from stackhull.docker.controller import ProjectName
from stackhull.lifecycle import health, records, redeploy, shared_vpn
from stackhull.updates import apply

srt = _srt
REF = "example.com/app:1"


@pytest.fixture
def stranded(monkeypatch, srt):
    """Member ``a`` stopped on a gluetun id that no longer exists (``vpn.redeploy`` left it stopped)."""
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: None)
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    on_tunnel(srt, "a", status="exited")
    srt.docker.containers["cs-a"].joins = "0" * 64
    assert health.namespace_gone(srt, "a")
    srt.docker.calls.clear()
    return srt


def methods(rt):
    return [c.method for c in rt.docker.calls]


def test_start_recreates_a_stopped_member_whose_tunnel_is_gone(stranded):
    ctx = StubCtx(stranded)
    redeploy.start_app(ctx, "a")
    assert "compose_recreate" in methods(stranded)
    assert joined(stranded, "a") == f"container:{tunnel_id(stranded)}"
    assert stranded.docker.inspect_container("cs-a")["State"]["Running"]
    assert not health.namespace_gone(stranded, "a")
    assert any("gluetun that is gone; recreating it" in line for line in ctx.lines)


def test_restart_recreates_a_stopped_member_whose_tunnel_is_gone(stranded):
    redeploy.restart_app(StubCtx(stranded), "a")
    assert "compose_recreate" in methods(stranded)
    assert joined(stranded, "a") == f"container:{tunnel_id(stranded)}"
    assert stranded.docker.inspect_container("cs-a")["State"]["Running"]


def test_rollback_recreate_step_moves_a_member_off_a_gone_tunnel(stranded, monkeypatch):
    rt = stranded
    me = SimpleNamespace(rt=rt, id="a", stack=rt.paths.stacks / "a", m=None, started=False)
    me.m = SimpleNamespace(health=SimpleNamespace(timeout=1))
    ctx = StubCtx(rt)
    before = rt.docker.inspect_container("cs-a")["Id"]
    monkeypatch.setattr(apply, "health_gate", lambda *a, **k: None)
    monkeypatch.setattr(apply.vpn_listeners, "verify", lambda *a, **k: None)
    apply._Update._recreate(me, ctx, {"main": REF}, pull_never=True, gate_hook=False)
    assert "compose_recreate" in methods(rt)
    assert rt.docker.inspect_container("cs-a")["Id"] != before
    assert joined(rt, "a") == f"container:{tunnel_id(rt)}"


def test_rollback_recreate_failure_raises_a_recreate_step(stranded, monkeypatch):
    rt = stranded
    me = SimpleNamespace(rt=rt, id="a", stack=rt.paths.stacks / "a", m=None, started=False)
    rt.docker.fail_next("compose_recreate", rt.docker._result(False, ["boom"], None))
    with pytest.raises(apply._Step, match="compose recreate failed") as exc:
        apply._Update._recreate(me, StubCtx(rt), {"main": REF}, pull_never=True, gate_hook=False)
    assert exc.value.cls == "recreate"


def test_a_member_on_the_current_namespace_takes_the_plain_start(srt, monkeypatch):
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: None)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: None)
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    on_tunnel(srt, "a", status="exited")
    assert not health.namespace_gone(srt, "a")
    srt.docker.calls.clear()
    redeploy.start_app(StubCtx(srt), "a")
    assert "compose_start" in methods(srt) and "compose_recreate" not in methods(srt)
    assert records.wants_running(srt.db, "a")
    assert ProjectName.for_app("a")
