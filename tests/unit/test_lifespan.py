"""The lifespan starts and stops everything in the documented order."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _cli_helpers import configure
from fastapi.testclient import TestClient

from stackhull.api import lifespan
from stackhull.api.app import create_app
from stackhull.api.listeners import ListenOpts
from stackhull.core.localtoken import TOKEN_FILE
from stackhull.core.scheduler import Interval, Scheduler

DEFAULT_HOOKS = list(lifespan.STARTUP_HOOKS)  # before any fixture empties it


@pytest.fixture
def traced(cli, monkeypatch):
    """An owned runtime (``open_runtime`` is patched) with every lifecycle step recorded."""
    rt = configure(cli.build())
    order: list[str] = []

    def wrap(obj, name, label):
        original = getattr(obj, name)

        def spy(*a, **k):
            order.append(label)
            return original(*a, **k)

        monkeypatch.setattr(obj, name, spy)

    monkeypatch.setattr(lifespan, "open_runtime", lambda: order.append("open") or rt)
    wrap(lifespan, "ensure_local_token", "token")
    wrap(rt.runner, "start", "runner.start")
    wrap(rt.runner, "stop", "runner.stop")
    wrap(rt.db, "close", "db.close")
    wrap(Scheduler, "start", "scheduler.start")
    wrap(Scheduler, "stop", "scheduler.stop")
    monkeypatch.setattr(lifespan, "STARTUP_HOOKS", [])
    monkeypatch.setattr(lifespan, "SCHEDULES", [])
    return SimpleNamespace(rt=rt, order=order)


def test_starts_in_order_and_stops_in_reverse(traced):
    hooks = traced.order
    lifespan.STARTUP_HOOKS.extend(
        [lambda rt: hooks.append("hook.1"), lambda rt: hooks.append("hook.2")]
    )
    lifespan.SCHEDULES.append(
        lambda sched: (hooks.append("schedule"), sched.register("demo.x", Interval(3600), lambda r: None))
    )  # fmt: skip
    app = create_app()
    assert app.state.runtime is None  # building the app touched nothing
    with TestClient(app, base_url="http://127.0.0.1:8800", client=("127.0.0.1", 1)) as client:
        assert client.get("/api/health").status_code == 200
        assert traced.order == [
            "open", "token", "runner.start", "hook.1", "hook.2", "schedule", "scheduler.start",
        ]
        assert app.state.runtime is traced.rt
        assert (traced.rt.paths.root / TOKEN_FILE).is_file()
    assert traced.order[7:] == ["scheduler.stop", "runner.stop", "db.close"]
    assert app.state.runtime is None  # an owned runtime is released


def test_jobs_prune_is_registered_daily(traced):
    seen = {}
    lifespan.SCHEDULES.append(lambda sched: seen.update(sched.next_runs()))
    with TestClient(create_app(), base_url="http://127.0.0.1:8800"):
        pass
    assert "jobs.prune" in seen  # registered before the later registrars run


def test_the_scheduler_is_running_while_the_app_is_up(traced):
    names = {}
    app = create_app()
    with TestClient(app, base_url="http://127.0.0.1:8800"):
        names.update(app.state.scheduler.next_runs())
    assert names["jobs.prune"] is not None
    assert (names["jobs.prune"].hour, names["jobs.prune"].minute) >= (4, 15)


def test_a_failing_startup_hook_is_logged_and_does_not_stop_the_start(traced, caplog):
    ran = []

    def bad(rt):
        raise RuntimeError("hook exploded")

    lifespan.STARTUP_HOOKS.extend([bad, lambda rt: ran.append(1)])
    with caplog.at_level("ERROR"):
        with TestClient(create_app(), base_url="http://127.0.0.1:8800") as client:
            assert client.get("/api/health").status_code == 200
    assert ran == [1]
    assert "startup hook bad failed" in caplog.text


def test_the_vpn_boot_check_is_registered_and_the_start_only_queues_it(traced, monkeypatch):
    from stackhull.lifecycle import shared_vpn

    hooks = DEFAULT_HOOKS  # the fixture emptied the live list
    assert shared_vpn.start_boot_check in hooks
    assert hooks.index(shared_vpn.start_boot_check) < hooks.index(lifespan.startup_reconcile.start_reconcile)
    submitted = []
    monkeypatch.setattr(shared_vpn, "_boot_members", lambda rt: ["a"])
    monkeypatch.setattr(traced.rt.runner, "submit", lambda kind, params, actor=None: submitted.append(kind) or 7)
    lifespan.STARTUP_HOOKS.append(shared_vpn.start_boot_check)
    with TestClient(create_app(), base_url="http://127.0.0.1:8800") as client:
        assert client.get("/api/health").status_code == 200  # the start did not wait for the job
    assert submitted == [shared_vpn.BOOT_KIND]


def test_a_borrowed_runtime_is_not_closed(cli, monkeypatch):
    rt = configure(cli.build())
    monkeypatch.setattr(lifespan, "SCHEDULES", [])
    monkeypatch.setattr(lifespan, "STARTUP_HOOKS", [])
    app = create_app(rt)
    with TestClient(app, base_url="http://127.0.0.1:8800"):
        assert app.state.runtime is rt
    assert app.state.runtime is rt
    assert rt.db.connection().execute("SELECT 1").fetchone()[0] == 1


def test_the_bridge_supervisor_runs_with_the_app(traced):
    class Server:
        should_exit = False
        served = False

        async def serve(self, sockets):
            import asyncio

            self.served = True
            while not self.should_exit:
                await asyncio.sleep(0.005)

    binds, server = [], Server()

    def sock(host, port):
        binds.append((host, port))
        return SimpleNamespace(close=lambda: None)

    app = create_app()
    app.state.listen = ListenOpts(8800, sock, lambda a, s: server)
    with TestClient(app, base_url="http://127.0.0.1:8800", client=("127.0.0.1", 1)) as client:
        end = time.monotonic() + 3
        while not server.served and time.monotonic() < end:
            time.sleep(0.01)
        assert binds == [("172.30.0.1", 8800)]
        info = client.get("/api/system/info", headers=_auth(traced.rt)).json()
        assert info["listeners"]["bridge_up"] is True
    assert server.should_exit  # the lifespan shutdown stopped it
    assert app.state.bridge_up is False


def _auth(rt):
    from stackhull.core.localtoken import read_local_token

    return {"Authorization": f"Bearer {read_local_token(rt.paths)}"}
