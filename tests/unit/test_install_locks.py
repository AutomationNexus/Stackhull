"""``app.install`` locks inside the job; nothing the registered lock list gave is lost."""

from __future__ import annotations

import threading
import time

import pytest
from _lifecycle_helpers import serve

from stackhull.core.jobs import JobRunner
from stackhull.core.locks import acquire
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle import records
from stackhull.links import reconcile


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def env(life, server):
    rt = life.build(web={"port": server.port})
    runner = JobRunner(rt)
    runner.start()
    yield rt, runner
    runner.stop(timeout=5)


def wait_for(cond, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def log(runner, job_id):
    path = runner.log_path(job_id)
    return path.read_text() if path.exists() else ""


def free(rt, *names):
    """True when the locks can be taken now (so no job still holds them)."""
    with acquire(*names, timeout=1, paths=rt.paths):
        return True


@pytest.mark.parametrize("kind", ["app.install", "app.remove"])
@pytest.mark.parametrize("held", ["app:web", "network"])
def test_a_held_lock_makes_the_job_wait_and_cancel_ends_it(env, kind, held):
    rt, runner = env
    with acquire(held, timeout=1, paths=rt.paths):
        job_id = runner.submit(kind, {"app": "web"}, app_id="web", actor="operator")  # accepted
        assert wait_for(lambda: "waiting for lock" in log(runner, job_id))
        assert runner.get(job_id).status == "running"  # waiting, not refused
        assert runner.cancel(job_id) is True
        assert wait_for(lambda: runner.get(job_id).status == "cancelled", timeout=5)
    assert free(rt, "network", "app:web")
    assert records.installed_apps(rt.db) == []


def test_the_job_proceeds_once_the_lock_is_released(env):
    rt, runner = env
    with acquire("app:web", timeout=1, paths=rt.paths):
        job_id = runner.submit("app.install", {"app": "web"}, app_id="web", actor="operator")
        assert wait_for(lambda: "waiting for lock" in log(runner, job_id))
    assert wait_for(lambda: runner.get(job_id).status in ("succeeded", "failed"), timeout=30)
    assert runner.get(job_id).status == "succeeded", runner.get(job_id).error
    assert records.installed_apps(rt.db) == ["web"]


def test_two_installs_of_one_app_never_overlap(env, monkeypatch):
    rt, runner = env
    state = {"now": 0, "peak": 0}
    guard = threading.Lock()

    def slow(ctx, app_id, **kw):
        with guard:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.4)
        with guard:
            state["now"] -= 1

    monkeypatch.setattr(install_module, "install_app", slow)
    monkeypatch.setattr(reconcile, "on_app_installed", lambda ctx, app_id: None)
    ids = [runner.submit("app.install", {"app": "web"}, app_id="web", actor="operator") for _ in range(2)]
    assert wait_for(lambda: all(runner.get(i).status == "succeeded" for i in ids), timeout=15)
    assert state["peak"] == 1


@pytest.mark.parametrize("how", ["fail", "cancel"])
def test_locks_are_released_on_failure_and_cancellation(env, monkeypatch, how):
    rt, runner = env
    inside = threading.Event()

    def body(ctx, app_id, **kw):
        inside.set()
        if how == "fail":
            raise RuntimeError("boom")
        while True:
            ctx.check_cancel()
            time.sleep(0.05)

    monkeypatch.setattr(install_module, "install_app", body)
    job_id = runner.submit("app.install", {"app": "web"}, app_id="web", actor="operator")
    assert inside.wait(10)
    if how == "cancel":
        assert runner.cancel(job_id) is True
    want = "failed" if how == "fail" else "cancelled"
    assert wait_for(lambda: runner.get(job_id).status == want, timeout=10)
    assert free(rt, "network", "app:web")


def test_step_ten_runs_after_the_install_lock_is_released(env, monkeypatch):
    rt, runner = env
    seen = {}
    monkeypatch.setattr(install_module, "install_app", lambda ctx, app_id, **kw: None)

    def step10(ctx, app_id):
        seen[app_id] = free(rt, "network", "app:web")  # same thread as the job: would raise if held

    monkeypatch.setattr(reconcile, "on_app_installed", step10)
    job_id = runner.submit("app.install", {"app": "web"}, app_id="web", actor="operator")
    assert wait_for(lambda: runner.get(job_id).status == "succeeded", timeout=10)
    assert seen == {"web": True}
