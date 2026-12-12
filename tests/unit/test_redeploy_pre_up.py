"""The ``pre_up`` seam of ``redeploy_app`` (after pre_install, before the mount re-check and up)."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.lifecycle import records, redeploy
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import redeploy_app


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def rt(life, server):
    runtime = life.build(web={"port": server.port})
    install_app(StubCtx(runtime), "web")
    records.mark_removed(runtime.db, "web")  # the switch shape: reinstall over a removed record
    runtime.docker.calls.clear()
    return runtime


def methods(rt):
    return [c.method for c in rt.docker.calls]


def test_pre_up_runs_after_pre_install_and_before_up(rt, monkeypatch):
    order = []
    monkeypatch.setattr(redeploy, "require_app_mounts", lambda *a, **k: order.append("mounts"))
    real_hook = redeploy._hook
    monkeypatch.setattr(redeploy, "_hook", lambda ctx, app, phase, **k: (order.append(phase), real_hook(ctx, app, phase, **k)))
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web", installing=True, pre_up=lambda c: (order.append("pre_up"), None)[1])
    i = order.index("pre_up")
    assert order.index("pre_install") < i
    assert i < len(order) - 1 - order[::-1].index("mounts")  # the mount re-check after the seam
    assert ctx.steps.index("pre_install hook") < ctx.steps.index("pre_up") < ctx.steps.index("up")
    assert records.get_app(rt.db, "web").installed


def test_pre_up_receives_the_job_context(rt):
    seen = []
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web", installing=True, pre_up=seen.append)
    assert seen == [ctx]


def test_none_is_a_no_op(rt):
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web", installing=True)
    assert "pre_up" not in ctx.steps and "compose_up" in methods(rt)


def test_an_exception_takes_the_failure_path(rt):
    def boom(ctx):
        raise RuntimeError("transfer refused")

    ctx = StubCtx(rt)
    with pytest.raises(RuntimeError, match="transfer refused"):
        redeploy_app(ctx, "web", installing=True, pre_up=boom)
    assert "compose_up" not in methods(rt) and "compose_pull" not in methods(rt)
    assert not records.get_app(rt.db, "web").installed
    assert records.active_deployment(rt.db, "web") is None


def test_a_failure_removes_a_fresh_stack(rt):
    import shutil

    stack = rt.paths.stacks / "web"
    shutil.rmtree(stack)  # a first install: the stack dir does not exist yet

    def boom(ctx):
        assert stack.exists()  # rendered before the seam
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        redeploy_app(StubCtx(rt), "web", installing=True, pre_up=boom)
    assert not stack.exists()


def test_pre_up_is_never_skipped_by_the_unchanged_render_shortcut(life, server):
    runtime = life.build(web={"port": server.port})
    install_app(StubCtx(runtime), "web")
    plain = StubCtx(runtime)
    redeploy_app(plain, "web")
    assert "no changes" in plain.text and "pre_up" not in plain.steps  # pre_up=None keeps the shortcut
    seen = []
    ctx = StubCtx(runtime)
    redeploy_app(ctx, "web", pre_up=seen.append)
    assert seen == [ctx] and "pre_up" in ctx.steps and "no changes" not in ctx.text
