"""``GET /api/system/schedules`` and ``POST /api/system/schedules/{name}/run``."""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.api import lifespan
from stackhull.core.scheduler import Interval, Scheduler
from stackhull.updates import apply as update_apply

# Hardcoded on purpose: a new schedule must change this list.
NAMES = [
    "adguard.dot_reconcile", "app.pcd_check", "auth.login_guard", "auth.login_policy", "backups.run", "certs.check", "certs.safety_net",
    "credentials.verify", "dns.reconcile", "docker.watch", "edge.reconcile", "health.sweep", "jobs.prune", "links.restart_watch", "links.sync", "mounts.reconcile", "net.forward_check", "net.grant_expire", "net.segment.retry", "net.stack_reconcile", "switch.expiry",
    "system.drift_check", "system.stats_sample", "updates.auto_apply", "updates.check",
    "updates.digest", "updates.self_auto_apply", "vpn.ipv6_watch", "vpn.self_heal",
]  # fmt: skip
LIST = "/api/system/schedules"


def run_path(name):
    return f"/api/system/schedules/{name}/run"


def prune(rt):
    return rt.runner.submit("jobs.prune", {}, actor="scheduler")


def schedule_rows(rt):
    rows = rt.db.connection().execute("SELECT * FROM activity WHERE action = 'schedule.run' ORDER BY id")
    return [(r["actor"], r["target"], json.loads(r["detail_json"])) for r in rows]


@pytest.fixture
def api(cli):
    return make_api(cli)


@pytest.fixture
def live(api, monkeypatch):
    """The real lifespan, so every registration runs; the startup hooks are off (no side jobs)."""
    monkeypatch.setattr(lifespan, "STARTUP_HOOKS", [])
    with api.client() as client:
        yield SimpleNamespace(api=api, client=client)


@pytest.fixture
def sched(api):
    """A scheduler of the test's own on ``app.state`` (the runner is not started: jobs stay queued)."""
    s = Scheduler(api.rt)
    api.app.state.scheduler = s
    return s


def test_the_list_has_all_registered_schedules_with_trigger_and_next_run(live):
    r = live.client.get(LIST)
    assert r.status_code == 200
    rows = r.json()
    assert [x["name"] for x in rows] == NAMES
    by = {x["name"]: x for x in rows}
    for x in rows:
        assert x["enabled"] is True and x["last_job"] is None and x["live"] is False, x
        assert x["trigger"]["kind"] in ("interval", "daily"), x
        assert datetime.fromisoformat(x["next_run"]).utcoffset() is not None, x
    assert by["jobs.prune"]["trigger"] == {"kind": "daily", "at": "04:15", "jitter": 600}
    assert by["auth.login_guard"]["trigger"] == {"kind": "interval", "seconds": 900, "jitter": 0}
    assert by["auth.login_policy"]["trigger"] == {"kind": "interval", "seconds": 900, "jitter": 0}
    assert by["updates.check"]["trigger"] == {"kind": "interval", "seconds": 21600, "jitter": 300}
    assert by["backups.run"]["trigger"] == {"kind": "daily", "at": "03:30", "jitter": 300}
    assert by["updates.auto_apply"]["trigger"] == {"kind": "daily", "at": "03:00", "jitter": 0}
    assert by["links.restart_watch"]["trigger"] == {"kind": "interval", "seconds": 300, "jitter": 30}
    assert by["docker.watch"]["trigger"] == {"kind": "interval", "seconds": 60, "jitter": 0}
    assert by["credentials.verify"]["trigger"] == {"kind": "daily", "at": "05:20", "jitter": 600}


def test_auto_apply_outside_the_window_applies_nothing(live, monkeypatch):
    monkeypatch.setattr(update_apply, "_candidates", lambda rt: ["web"])  # an update is waiting
    monkeypatch.setattr(update_apply, "_now", lambda: datetime(2026, 6, 1, 12, 0).astimezone())
    r = live.client.post(run_path("updates.auto_apply"))
    assert r.status_code == 202 and r.json() == {"name": "updates.auto_apply", "job": None}
    assert "location" not in r.headers
    kinds = [row["kind"] for row in live.api.rt.db.connection().execute("SELECT kind FROM jobs")]
    assert "update.apply" not in kinds
    assert schedule_rows(live.api.rt) == [("operator", "updates.auto_apply", {"job": None})]


def test_auto_apply_inside_the_window_queues_the_update(api, sched, monkeypatch):
    monkeypatch.setattr(update_apply, "_candidates", lambda rt: ["web"])
    monkeypatch.setattr(update_apply, "_now", lambda: datetime(2026, 6, 1, 3, 30).astimezone())
    update_apply.register_schedule(sched)
    r = api.client().post(run_path("updates.auto_apply"))
    assert r.status_code == 202
    rec = api.rt.runner.get(r.json()["job"])
    assert (rec.kind, rec.app_id, rec.actor) == ("update.apply", "web", "scheduler")


def test_run_queues_the_action_with_its_own_actor_and_records_the_operator(api, sched):
    sched.register("demo.job", Interval(60), prune)
    r = api.client().post(run_path("demo.job"))
    assert r.status_code == 202
    job = r.json()["job"]
    assert r.json() == {"name": "demo.job", "job": job} and r.headers["location"] == f"/api/jobs/{job}"
    assert api.rt.runner.get(job).actor == "scheduler"
    assert schedule_rows(api.rt) == [("operator", "demo.job", {"job": job})]
    assert api.client().get(LIST).json()[0] | {"next_run": None} == {
        "name": "demo.job", "enabled": True, "trigger": {"kind": "interval", "seconds": 60, "jitter": 0},
        "next_run": None, "last_job": job, "live": True}  # fmt: skip


def test_a_second_run_while_the_job_is_live_is_409(api, sched):
    sched.register("demo.job", Interval(60), prune)
    c = api.client()
    assert c.post(run_path("demo.job")).status_code == 202
    r = c.post(run_path("demo.job"))
    assert r.status_code == 409 and r.json()["code"] == "job_conflict"
    assert len(schedule_rows(api.rt)) == 1


def test_an_unknown_name_is_404(api, sched):
    r = api.client().post(run_path("no.such"))
    assert r.status_code == 404 and r.json()["code"] == "not_found"


def test_a_disabled_schedule_is_409(api, sched):
    sched.register("demo.off", lambda settings: None, prune)
    r = api.client().post(run_path("demo.off"))
    assert r.status_code == 409
    assert r.json()["code"] == "conflict" and r.json()["message"] == "schedule demo.off is disabled"
    assert schedule_rows(api.rt) == []


def test_an_action_that_queues_nothing_answers_202_with_no_job(api, sched):
    sched.register("demo.guarded", Interval(60), lambda rt: None)
    r = api.client().post(run_path("demo.guarded"))
    assert r.status_code == 202 and r.json() == {"name": "demo.guarded", "job": None}
    assert schedule_rows(api.rt) == [("operator", "demo.guarded", {"job": None})]


def test_an_action_that_raises_is_500_and_records_nothing(api, sched):
    def boom(rt):
        raise RuntimeError("boom")

    sched.register("demo.boom", Interval(60), boom)
    r = api.client().post(run_path("demo.boom"))
    assert r.status_code == 500 and r.json()["code"] == "internal"
    assert schedule_rows(api.rt) == []


@pytest.mark.parametrize(("method", "path"), [("GET", LIST), ("POST", run_path("jobs.prune"))])
def test_without_a_scheduler_both_routes_are_503(api, method, path):
    r = api.client().request(method, path)
    assert r.status_code == 503 and r.json()["code"] == "unavailable"


@pytest.mark.parametrize(("method", "path"), [("GET", LIST), ("POST", run_path("demo.job"))])
def test_no_session_and_no_token_is_401(api, sched, method, path):
    sched.register("demo.job", Interval(60), prune)
    r = api.client(token=False).request(method, path)
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"
    assert schedule_rows(api.rt) == []


def test_an_admin_session_needs_the_csrf_header_to_run(api, sched, cheap_hash):
    sched.register("demo.job", Interval(60), prune)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.get(LIST).status_code == 200
    r = b.request("POST", run_path("demo.job"), csrf=False)
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    assert schedule_rows(api.rt) == []
    assert b.post(run_path("demo.job")).status_code == 202
    assert schedule_rows(api.rt)[0][0] == "operator"
