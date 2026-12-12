"""The ``system/setup/install`` routes (the admin cookie and the CSRF header)."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.lifecycle import setup_install as si

APPS = {"base": {}, "web": {"requires": ["base"]}, "solo": {}}
ROUTES = [
    ("GET", "/api/system/setup/install"),
    ("POST", "/api/system/setup/install/start"),
    ("POST", "/api/system/setup/install/retry"),
    ("POST", "/api/system/setup/install/skip"),
]


@pytest.fixture
def api(cli, cheap_hash):
    built = make_api(cli, apps=APPS)
    si.start_listener(built.rt)  # the lifespan's startup hook
    return built


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def plan(api):
    return api.client().get("/api/system/setup/install").json()


def finish(api, status="succeeded", error=None):
    """End the plan's current job through the runner's one status writer."""
    job_id = plan(api)["job_id"]
    assert api.rt.runner._set_status(job_id, "running")
    assert api.rt.runner._set_status(job_id, status, error=error)
    return job_id


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[1:])
def test_post_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json={})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_the_plan_is_empty_before_the_first_start(api):
    assert plan(api) == {"rows": [], "job_id": None, "source": None}


def test_start_answers_202_with_the_first_job(browser):
    r = browser.post("/api/system/setup/install/start", {"apps": ["web", "solo"]})
    assert r.status_code == 202, r.text
    job_id = r.json()["job_id"]
    assert r.headers["Location"] == f"/api/jobs/{job_id}"
    body = plan_for(browser)
    assert [(x["app"], x["status"]) for x in body["rows"]] == [
        ("base", "running"), ("web", "pending"), ("solo", "pending")]
    assert body["job_id"] == job_id


def plan_for(browser):
    """The plan as the signed-in session sees it (the browser's own cookie jar)."""
    return browser.get("/api/system/setup/install").json()


def test_the_plan_job_is_a_normal_app_install(api):
    r = api.client().post("/api/system/setup/install/start", json={"apps": ["web"]})
    job_id = r.json()["job_id"]
    job = api.rt.runner.get(job_id)
    assert (job.kind, job.app_id, job.actor) == ("app.install", "base", "operator")
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    assert json.loads(row["params_json"]) == {"app": "base", "with_requires": True, "acknowledge": []}


def test_start_on_a_live_plan_is_409(api):
    c = api.client()
    assert c.post("/api/system/setup/install/start", json={"apps": ["web"]}).status_code == 202
    r = c.post("/api/system/setup/install/start", json={"apps": ["solo"]})
    assert r.status_code == 409 and r.json()["code"] == "conflict"


def test_an_unknown_app_is_422(api):
    r = api.client().post("/api/system/setup/install/start", json={"apps": ["web", "nope"]})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert plan(api) == {"rows": [], "job_id": None, "source": None}


def test_retry_and_skip_without_a_failed_row_are_409(api):
    api.client().post("/api/system/setup/install/start", json={"apps": ["web"]})
    for action in ("retry", "skip"):
        r = api.client().post(f"/api/system/setup/install/{action}")
        assert r.status_code == 409 and r.json()["code"] == "conflict", action


def test_a_failure_shows_the_error_and_retry_queues_the_same_app(api):
    c = api.client()
    first = c.post("/api/system/setup/install/start", json={"apps": ["web"]}).json()["job_id"]
    finish(api, "failed", error="pull failed")
    failed = plan(api)
    assert [(x["app"], x["status"], x["error"]) for x in failed["rows"]] == [
        ("base", "failed", "pull failed"), ("web", "pending", None)]
    assert failed["job_id"] == first
    r = c.post("/api/system/setup/install/retry")
    assert r.status_code == 202 and r.json()["job_id"] != first
    assert api.rt.runner.get(r.json()["job_id"]).app_id == "base"
    assert [x["status"] for x in plan(api)["rows"]] == ["running", "pending"]


def test_skip_continues_the_plan(api):
    c = api.client()
    c.post("/api/system/setup/install/start", json={"apps": ["web"]})
    finish(api, "failed")
    r = c.post("/api/system/setup/install/skip")
    assert r.status_code == 202 and r.json()["job_id"] is not None
    body = plan(api)
    assert [(x["app"], x["status"]) for x in body["rows"]] == [("base", "skipped"), ("web", "running")]
    assert body["job_id"] == r.json()["job_id"]


def test_skipping_the_last_failed_app_completes_the_plan(api):
    c = api.client()
    c.post("/api/system/setup/install/start", json={"apps": ["solo"]})
    finish(api, "failed")
    r = c.post("/api/system/setup/install/skip")
    assert (r.status_code, r.json()) == (202, {"job_id": None})
    assert [x["status"] for x in plan(api)["rows"]] == ["skipped"]


def test_install_live_resumes_the_wizard_until_the_plan_ends(api):
    def status():
        return api.client().get("/api/system/setup").json()["install_live"]

    assert status() is False
    api.client().post("/api/system/setup/install/start", json={"apps": ["web"]})
    assert status() is True
    finish(api)
    assert status() is True  # web is still pending
    finish(api)
    assert status() is False
    assert [x["status"] for x in plan(api)["rows"]] == ["succeeded", "succeeded"]


@pytest.mark.parametrize("action", ["start", "retry", "skip"])
def test_a_migration_running_is_409(api, monkeypatch, action):
    monkeypatch.setattr("stackhull.migrate.ledger.is_running", lambda *a, **k: True)
    r = api.client().post(f"/api/system/setup/install/{action}", json={"apps": ["web"]})
    assert r.status_code == 409 and r.json()["code"] == "migration_running"
    assert plan(api) == {"rows": [], "job_id": None, "source": None}
