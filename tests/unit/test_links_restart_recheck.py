"""An app's auto links are re-checked after a start/restart/redeploy and after a crash restart."""

from __future__ import annotations

import json
import logging

import pytest
from _links_helpers import healthy, link_runtime

from stackhull.core import activity
from stackhull.core.jobs import JobEvent, JobRunner
from stackhull.docker.controller import DockerError
from stackhull.links import reconcile, restart_watch

ALL = ("linkprov", "linkapi", "linkfile")


class Docker:
    """Inspect answers from a dict keyed by container name; an ``Exception`` value is raised."""

    def __init__(self):
        self.boxes: dict[str, object] = {}
        self.calls: list[str] = []

    def set(self, app, *, cid="c1", count=0, running=True, health=None):
        state = {"Running": running, **({"Health": {"Status": health}} if health else {})}
        self.boxes[f"cs-{app}"] = {"Id": cid, "RestartCount": count, "State": state}

    def inspect_container(self, name, **kw):
        self.calls.append(name)
        got = self.boxes.get(name)
        if isinstance(got, Exception):
            raise got
        return got


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    reconcile._ensure_rows(runtime, reconcile.desired_links(runtime))
    runtime.runner = JobRunner(runtime)  # not started: jobs stay queued
    runtime.docker = Docker()
    restart_watch._reset()
    box = {"now": 1000.0}
    monkeypatch.setattr(restart_watch, "_clock", lambda: box["now"])
    runtime.box = box
    yield runtime
    restart_watch._reset()
    runtime.db.close()


def syncs(rt):
    return [(r["id"], json.loads(r["params_json"]), r["actor"], r["status"]) for r in rt.db.connection().execute(
        "SELECT id, params_json, actor, status FROM jobs WHERE kind = 'links.sync' ORDER BY id")]


def finish(rt, job_id, status="succeeded"):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, job_id))


def set_status(rt, status, kinds=("links.sync",)):
    with rt.db.transaction() as conn:
        conn.execute(f"UPDATE jobs SET status = ? WHERE kind IN ({','.join('?' * len(kinds))})", (status, *kinds))


def set_mode(rt, mode):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode = ?", (mode,))


# 1-3 ------------------------------------------------------------------------------------------------------


def test_the_provider_of_an_auto_link_queues_one_app_scoped_sync(rt):
    assert {r["mode"] for r in reconcile.rows(rt)} == {"auto"}
    job = reconcile.on_app_restarted(rt, "linkprov")
    assert job is not None
    assert [(p, a) for _, p, a, _ in syncs(rt)] == [({"app": "linkprov"}, "system")]


@pytest.mark.parametrize("mode", ["manual", "off"])
def test_manual_off_and_unlinked_apps_queue_nothing(rt, mode):
    set_mode(rt, mode)
    assert reconcile.on_app_restarted(rt, "linkapi") is None
    assert reconcile.on_app_restarted(rt, "linkprov") is None
    assert reconcile.on_app_restarted(rt, "nolinks") is None
    assert syncs(rt) == []


@pytest.mark.parametrize("scope", [{"app": "linkapi"}, {}, {"provider": "linkapi"}])
def test_a_queued_covering_sync_makes_it_redundant(rt, scope):
    reconcile.request_sync(rt, scope)
    assert reconcile.on_app_restarted(rt, "linkapi") is None
    assert len(syncs(rt)) == 1


def test_a_running_sync_does_not_make_it_redundant(rt):
    first = reconcile.request_sync(rt, {"app": "linkapi"})
    finish(rt, first, "running")
    assert reconcile.on_app_restarted(rt, "linkapi") is not None
    assert len(syncs(rt)) == 2


# 4-5 ------------------------------------------------------------------------------------------------------


def _fire(rt, kind, status="succeeded", app="linkapi"):
    job_id, _ = rt.runner._insert(kind, {}, app, "operator", status)
    reconcile._after_restart(rt)(JobEvent(job_id, "status", {"status": status}))


@pytest.mark.parametrize("kind", ["app.start", "app.restart", "app.redeploy"])
def test_the_listener_queues_a_sync_after_a_succeeded_job(rt, kind):
    _fire(rt, kind)
    assert [p for _, p, _, _ in syncs(rt)] == [{"app": "linkapi"}]


@pytest.mark.parametrize("kind", ["app.stop", "app.install", "app.remove"])
def test_the_listener_ignores_other_kinds(rt, kind):
    _fire(rt, kind)
    assert syncs(rt) == []


def test_the_listener_ignores_a_failed_job_and_one_without_an_app(rt):
    _fire(rt, "app.start", status="failed")
    _fire(rt, "app.start", app=None)
    assert syncs(rt) == []


def test_a_listener_that_raises_logs_a_warning_and_never_raises(rt, monkeypatch, caplog):
    def boom(rt_, app):
        raise RuntimeError("boom")

    monkeypatch.setattr(reconcile, "on_app_restarted", boom)
    with caplog.at_level(logging.WARNING):
        _fire(rt, "app.restart")  # would raise out of the listener if it were not wrapped
    assert any("not queued" in r.getMessage() for r in caplog.records)
    row = rt.db.connection().execute("SELECT status FROM jobs ORDER BY id DESC LIMIT 1").fetchone()
    assert row[0] == "succeeded"


# 6-9 ------------------------------------------------------------------------------------------------------


def tick(rt):
    restart_watch._watch(rt)


def recorded(rt):
    return activity.list_recent(rt.db, 20, action="links.restart_recheck")


def test_a_crash_restart_queues_one_sync_and_one_activity_row(rt):
    rt.docker.set("linkapi", count=2)
    tick(rt)
    assert syncs(rt) == []  # seeded
    rt.docker.set("linkapi", count=3)
    tick(rt)
    assert [p for _, p, a, _ in syncs(rt) if a == "system"] == [{"app": "linkapi"}]
    (row,) = recorded(rt)
    assert row.actor == "system" and row.target == "linkapi"
    assert row.detail == {"restart_count": 3, "job_id": syncs(rt)[0][0]}
    tick(rt)
    assert len(syncs(rt)) == 1 and len(recorded(rt)) == 1


def test_a_tick_with_nothing_to_do_writes_nothing(rt):
    rt.docker.set("linkapi")
    tick(rt)
    tick(rt)
    assert syncs(rt) == [] and recorded(rt) == []


@pytest.mark.parametrize("change", [
    {"cid": "c2", "count": 5},  # a recreate
    {"count": 0},  # a lower count
])
def test_a_recreate_or_a_lower_count_reseeds_without_a_trigger(rt, change):
    rt.docker.set("linkapi", count=2)
    tick(rt)
    rt.docker.set("linkapi", **change)
    tick(rt)
    assert syncs(rt) == []
    rt.docker.set("linkapi", **{"cid": change.get("cid", "c1"), "count": change["count"]})
    tick(rt)
    assert syncs(rt) == []  # the new count is the baseline now


@pytest.mark.parametrize("bad", [{"running": False}, {"health": "unhealthy"}, {"health": "starting"}])
def test_a_container_that_is_not_up_waits_then_triggers(rt, bad):
    rt.docker.set("linkapi", count=1)
    tick(rt)
    rt.docker.set("linkapi", count=2, **bad)
    tick(rt)
    assert syncs(rt) == []
    rt.docker.set("linkapi", count=2, health="healthy")
    tick(rt)
    assert len(syncs(rt)) == 1


@pytest.mark.parametrize("state", ["queued", "running"])
def test_a_job_of_the_app_in_flight_waits_then_triggers(rt, state):
    rt.docker.set("linkapi", count=1)
    tick(rt)
    busy = rt.runner.submit("app.restart", {}, app_id="linkapi", actor="operator")
    if state == "running":
        finish(rt, busy, "running")
    rt.docker.set("linkapi", count=2)
    tick(rt)
    assert syncs(rt) == []
    finish(rt, busy)
    tick(rt)
    assert len(syncs(rt)) == 1


def test_a_second_crash_within_the_gap_waits_then_triggers(rt):
    rt.docker.set("linkapi", count=1)
    tick(rt)
    rt.docker.set("linkapi", count=2)
    tick(rt)
    (first,) = syncs(rt)
    set_status(rt, "succeeded")
    rt.box["now"] += restart_watch.GAP_S - 1
    rt.docker.set("linkapi", count=3)
    tick(rt)
    assert len(syncs(rt)) == 1
    rt.box["now"] += 2
    tick(rt)
    assert len(syncs(rt)) == 2 and first[0] != syncs(rt)[1][0]


def test_a_restart_cs_made_is_reseeded_by_the_listener(rt):
    rt.docker.set("linkapi", count=1)
    tick(rt)
    rt.docker.set("linkapi", count=2)  # a crash before StackHull restarted it
    _fire(rt, "app.restart")  # the listener queues its sync and re-seeds the baseline
    set_status(rt, "succeeded")
    before = len(syncs(rt))
    tick(rt)
    assert len(syncs(rt)) == before and recorded(rt) == []


def test_an_inspect_error_skips_only_that_app(rt):
    for app in ("linkapi", "linkfile"):
        rt.docker.set(app, count=1)
    tick(rt)
    rt.docker.boxes["cs-linkapi"] = DockerError("inspect", "gone")
    rt.docker.set("linkfile", count=2)
    tick(rt)
    assert [p for _, p, _, _ in syncs(rt)] == [{"app": "linkfile"}]


def test_any_other_error_is_logged_once_per_message_and_never_raised(rt, caplog):
    rt.docker.set("linkapi")
    rt.docker.boxes["cs-linkapi"] = RuntimeError("token=abc123 failure")
    with caplog.at_level(logging.WARNING):
        tick(rt)
        tick(rt)
    msgs = [r.getMessage() for r in caplog.records if "restart watch" in r.getMessage()]
    assert len(msgs) == 1 and "abc123" not in msgs[0]
    assert syncs(rt) == []


# 10 -------------------------------------------------------------------------------------------------------


def test_a_succeeded_links_sync_triggers_nothing(rt):
    _fire(rt, "links.sync")  # the loop risk: a sync that restarts a consumer must not queue another
    assert len(syncs(rt)) == 1 and rt.docker.calls == []  # only the fired job itself


def test_an_app_without_auto_links_is_not_inspected_after_a_start(rt):
    set_mode(rt, "manual")
    _fire(rt, "app.start")
    assert syncs(rt) == [] and rt.docker.calls == []
