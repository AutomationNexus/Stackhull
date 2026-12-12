"""``POST /api/updates/apply`` and ``/api/updates/rollback/{app}``."""

from __future__ import annotations

import json

import pytest
from _auth_helpers import Browser, freeze, setup_admin
import test_api_updates as base
from test_updates_check import NEW, OLD

from stackhull.updates import apply

put_row = base.put_row
api = base.api  # the fixture, shared
ROUTES = [("POST", "/api/updates/apply"), ("POST", "/api/updates/rollback/a"),
          ("POST", "/api/updates/rollback/a/preview")]  # fmt: skip


def snapshot(rt, app="a", outcome="applied", job="7"):
    d = rt.paths.root / "snapshots" / app / job
    d.mkdir(parents=True)
    (d / "snapshot.json").write_text(json.dumps({
        "job_id": int(job), "created_at": "2026-10-17T00:00:00+00:00", "outcome": outcome, "source_rev": 1,
        "image_refs": {"main": {"repo": "example.test/a", "digest": OLD}}, "render_hash": "x"}), encoding="utf-8")  # fmt: skip


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


def test_apply_one_app_queues_a_manual_job(api):
    put_row(api.rt, available_digest=NEW, last_result="available")
    r = api.client().post("/api/updates/apply", json={"app": "a"})
    assert r.status_code == 202 and len(r.json()["job_ids"]) == 1
    (job,) = api.rt.runner.list(status="queued")
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()
    assert job.kind == apply.KIND and job.app_id == "a" and json.loads(row["params_json"])["manual"] is True


def test_apply_all_queues_only_apps_with_an_available_digest(api):
    c = api.client()
    assert c.post("/api/updates/apply", json={"all": True}).json() == {"job_ids": []}
    put_row(api.rt, available_digest=NEW, last_result="available")
    assert c.put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    r = c.post("/api/updates/apply", json={"all": True})
    assert r.status_code == 202 and len(r.json()["job_ids"]) == 1


def test_apply_validates_its_body(api):
    c = api.client()
    assert c.post("/api/updates/apply", json={"app": "nope"}).status_code == 404
    for body in ({}, {"app": "a", "all": True}):
        r = c.post("/api/updates/apply", json=body)
        assert (r.status_code, r.json()["code"]) == (422, "validation_error")


def test_rollback_without_a_snapshot_is_409(api):
    c = api.client()
    for tail in ("", "/preview"):
        r = c.post(f"/api/updates/rollback/a{tail}")
        assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert c.post("/api/updates/rollback/nope/preview").status_code in (404, 409)


def test_rollback_preview_and_the_sensitive_apply(api, monkeypatch):
    clock = freeze(monkeypatch)
    snapshot(api.rt)
    setup_admin(api)
    browser = Browser(api)
    assert browser.login().status_code == 200
    p = browser.post("/api/updates/rollback/a/preview", {})
    assert p.status_code == 200 and p.json()["source_rev"] == 1 and p.json()["warnings"]
    r = browser.post("/api/updates/rollback/a", {})
    assert r.status_code == 202 and r.json()["job_id"]
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [apply.ROLLBACK]
    clock.advance(seconds=400)
    r = browser.post("/api/updates/rollback/a", {})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert browser.post("/api/updates/rollback/a/preview", {}).status_code == 200
