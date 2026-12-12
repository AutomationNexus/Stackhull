"""Redeploy, a real restart verified by StartedAt, start and stop."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app

from stackhull.apps.registry import Registry
from stackhull.core import jobs
from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records, redeploy
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import (
    LifecycleError,
    redeploy_app,
    restart_app,
    start_app,
    stop_app,
)
from stackhull.render.stack import StackWriteResult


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
    runtime.docker.calls.clear()
    return runtime


def methods(rt):
    return [c.method for c in rt.docker.calls]


def started(rt):
    return rt.docker.inspect_container("cs-web")["State"]["StartedAt"]


def test_restart_moves_started_at_and_never_runs_compose_up(rt):
    before = started(rt)
    ctx = StubCtx(rt)
    stamps = restart_app(ctx, "web")
    assert started(rt) != before
    assert stamps == {"cs-web": (before, started(rt))}
    assert "compose_restart" in methods(rt) and "compose_up" not in methods(rt)
    assert ctx.text.count("health gate passed") == 1


def test_restart_fails_when_started_at_is_unchanged(rt):
    rt.docker.freeze_restart("cs-web")
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError, match="restart did not restart cs-web"):
        restart_app(ctx, "web")
    assert "health gate passed" not in ctx.text
    assert "compose_up" not in methods(rt)


def test_restart_needs_an_installed_app(life, server):
    runtime = life.build(web={"port": server.port})
    with pytest.raises(LifecycleError, match="web is not installed"):
        restart_app(StubCtx(runtime), "web")


def test_stop_then_start(rt):
    stop_app(StubCtx(rt), "web")
    assert rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"
    ctx = StubCtx(rt)
    start_app(ctx, "web")
    assert rt.docker.inspect_container("cs-web")["State"]["Status"] == "running"
    assert ctx.text.count("health gate passed") == 1
    assert "compose_up" not in methods(rt)


def test_start_fails_when_compose_start_fails(rt):
    stop_app(StubCtx(rt), "web")
    rt.docker.fail_next("compose_start", _bad())
    with pytest.raises(LifecycleError, match="compose start failed for cs-web"):
        start_app(StubCtx(rt), "web")


def _bad():
    from stackhull.docker.controller import ComposeResult

    return ComposeResult(False, 1, ("boom",), 0.0)


def test_unchanged_redeploy_does_nothing(rt):
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert ctx.lines[-1] == "no changes"
    assert "compose_up" not in methods(rt) and "compose_pull" not in methods(rt)
    assert "health gate passed" not in ctx.text
    assert len(_revs(rt)) == 1


def test_an_unchanged_redeploy_seeds_a_missing_baseline_without_restarting(rt):
    """The no-op branch restores a deleted baseline and still logs "no changes"."""
    dep = records.active_deployment(rt.db, "web")
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM deployment_files WHERE deployment_id = ?", (dep.id,))
    assert records.deployment_files(rt.db, dep.id) is None
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert ctx.lines[-1] == "no changes"
    assert records.deployment_files(rt.db, dep.id)
    assert "compose_up" not in methods(rt) and "compose_restart" not in methods(rt)
    assert records.active_deployment(rt.db, "web").id == dep.id


def test_create_stopped_records_a_baseline_and_stays_stopped(rt):
    stop_app(StubCtx(rt), "web")
    active = records.active_deployment(rt.db, "web")
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM deployment_files WHERE deployment_id = ?", (active.id,))
    assert records.deployment_files(rt.db, active.id) is None
    redeploy.create_stopped(StubCtx(rt), "web")
    assert records.deployment_files(rt.db, active.id)
    assert rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"


def _revs(rt):
    return [
        (r["rev"], r["status"])
        for r in rt.db.connection().execute("SELECT rev, status FROM deployments ORDER BY rev")
    ]


def test_changed_redeploy_pulls_ups_gates_and_supersedes(rt, tmp_path):
    write_app(tmp_path / "apps", "web", port=rt.registry.get("web").health.http.port,
              mounts=[{"kind": "config", "target": "/config"}])  # fmt: skip
    rt.registry = Registry.load(tmp_path / "apps")
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert methods(rt).index("compose_pull") < methods(rt).index("compose_up")
    assert _revs(rt) == [(1, "superseded"), (2, "active")]
    assert ctx.text.count("health gate passed") == 1
    assert records.active_deployment(rt.db, "web").rev == 2


def test_a_files_only_change_restarts_instead_of_compose_up(rt, monkeypatch):
    real = redeploy.write_stack

    def only_files(*a, **k):
        real(*a, **k)
        return StackWriteResult(changed=True, compose_changed=False, env_changed=False,
                                files_changed=True)  # fmt: skip

    monkeypatch.setattr(redeploy, "write_stack", only_files)
    before = started(rt)
    redeploy_app(StubCtx(rt), "web")
    assert "compose_up" not in methods(rt) and "compose_pull" not in methods(rt)
    assert started(rt) != before


def test_redeploy_reuses_the_active_digest(rt, monkeypatch):
    monkeypatch.setattr(rt.images, "resolve", lambda *a: pytest.fail("resolved a pinned image"))
    redeploy_app(StubCtx(rt), "web")


def test_redeploy_needs_an_installed_app(life, server):
    runtime = life.build(web={"port": server.port})
    with pytest.raises(LifecycleError, match="web is not installed"):
        redeploy_app(StubCtx(runtime), "web")


@pytest.mark.parametrize("kind", ["app.redeploy", "app.restart", "app.start", "app.stop"])
def test_the_kinds_lock_the_app(rt, kind):
    expected = ["network", "app:web"] if kind == "app.redeploy" else ["app:web"]
    assert jobs._KINDS[kind].locks({"app": "web"}, rt) == expected


def test_restart_runs_as_a_job(rt):
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("app.restart", {"app": "web"}, app_id="web", actor="operator")
        assert rec.status == "succeeded", rec.error
    finally:
        runner.stop(timeout=5)
