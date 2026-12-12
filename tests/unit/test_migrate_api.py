"""``/api/migrate`` apply, rollback, finalize and status, plus the update and install holds."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.migrate import apply as migrate_apply
from stackhull.migrate import finalize, rollback
from stackhull.migrate.dryrun import OPERATOR_PRECONDITION
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.reports import store_report
from stackhull.migrate.steps.s00_preconditions import PHRASE
from stackhull.updates import apply as uapply
from stackhull.updates import selfupdate as su

FAKE = "FAKE-SECRET-do-not-use"


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli)


def report(**kw):
    return {"id": "r1", "generated_at": datetime.now(UTC).isoformat(), "v1_version": "0.9.0", "plan_hash": "h",
            "blockers": [], "plan": {}, "sections": [], **kw}  # fmt: skip


def run(api, state):
    led = Ledger.create(api.rt.paths.root, "r1")
    led.set_state(state)
    return led


def post(api, path, **body):
    return api.client().post(path, json=body)


# ------------------------------------------------------------------ apply


def test_apply_needs_the_phrase(api):
    store_report(api.rt.db, report(), "job")
    for body in ({"confirm": "yes"}, {"confirm": ""}):
        r = post(api, "/api/migrate/apply", **body)
        assert r.status_code == 422 and PHRASE in r.json()["message"]
    assert not api.rt.runner.list(status="queued")


def test_apply_without_a_report_is_404(api):
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 404 and r.json()["code"] == "not_found"


def test_apply_with_blockers_or_a_stale_report_is_refused(api):
    store_report(api.rt.db, report(blockers=[{"code": "x"}]), "job")
    assert post(api, "/api/migrate/apply", confirm=PHRASE).status_code == 409
    store_report(api.rt.db, report(id="r2", generated_at=(datetime.now(UTC) - timedelta(hours=2)).isoformat()), "job")
    assert post(api, "/api/migrate/apply", confirm=PHRASE, report_id="r2").status_code == 409


def test_apply_queues_the_job_with_202_and_a_location(api):
    store_report(api.rt.db, report(), "job")
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 202 and r.json()["job_id"] > 0
    assert r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [migrate_apply.KIND]
    again = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert again.status_code == 409 and again.json()["code"] == "migration_running"


def test_apply_refuses_extra_fields_and_an_applied_run(api):
    store_report(api.rt.db, report(), "job")
    assert post(api, "/api/migrate/apply", confirm=PHRASE, yes=True).status_code == 422
    run(api, "applied")
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 409 and r.json()["code"] == "conflict"


def test_a_stopped_run_resumes_after_the_hour_and_a_new_report_is_refused(api):
    old = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    store_report(api.rt.db, report(generated_at=old), "job")
    run(api, "stopped")  # the run of r1 stopped; the operator fixed things for two hours
    store_report(api.rt.db, report(id="r2"), "job")  # and ran a fresh dry-run meanwhile
    r = post(api, "/api/migrate/apply", confirm=PHRASE, report_id="r2")
    assert r.status_code == 409 and "roll back first" in r.json()["message"]
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 202
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],)).fetchone()
    assert json.loads(row[0])["report_id"] == "r1"  # the run's own report, not the newer one


def test_a_stale_report_without_an_unfinished_run_is_still_refused(api):
    store_report(api.rt.db, report(generated_at=(datetime.now(UTC) - timedelta(hours=2)).isoformat()), "job")
    run(api, "rolled_back")
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 409 and "older than 1 hour" in r.json()["message"]


def test_after_a_rollback_the_same_report_is_refused_and_a_fresh_one_starts_a_new_run(api):
    store_report(api.rt.db, report(), "job")
    run(api, "rolled_back")  # the run of r1 was rolled back; r1 is still under an hour old
    for body in ({}, {"report_id": "r1"}):
        r = post(api, "/api/migrate/apply", confirm=PHRASE, **body)
        assert r.status_code == 409 and "used by an earlier run" in r.json()["message"]
    assert not api.rt.runner.list(status="queued")
    store_report(api.rt.db, report(id="r2"), "job")  # the fresh dry-run
    r = post(api, "/api/migrate/apply", confirm=PHRASE)
    assert r.status_code == 202
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],)).fetchone()
    assert json.loads(row[0])["report_id"] == "r2"


# ------------------------------------------------------------------ rollback and finalize


def test_rollback_phrase_state_and_job(api):
    assert post(api, "/api/migrate/rollback", confirm="nope").status_code == 422
    assert post(api, "/api/migrate/rollback", confirm=rollback.PHRASE).status_code == 404
    led = run(api, "finalized")
    assert post(api, "/api/migrate/rollback", confirm=rollback.PHRASE).status_code == 409
    led.set_state("applied")
    r = post(api, "/api/migrate/rollback", confirm=rollback.PHRASE)
    assert r.status_code == 202
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [rollback.KIND]
    assert post(api, "/api/migrate/rollback", confirm=rollback.PHRASE).status_code == 409


def test_finalize_only_when_applied_and_passes_the_port_flag(api):
    assert post(api, "/api/migrate/finalize", confirm="nope").status_code == 422
    assert post(api, "/api/migrate/finalize", confirm=finalize.PHRASE).status_code == 404
    led = run(api, "stopped")
    r = post(api, "/api/migrate/finalize", confirm=finalize.PHRASE)
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    led.set_state("applied")
    r = post(api, "/api/migrate/finalize", confirm=finalize.PHRASE, move_panel_port=True)
    assert r.status_code == 202
    (job,) = api.rt.runner.list(status="queued")
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()
    assert job.kind == finalize.KIND and json.loads(row["params_json"]) == {"move_panel_port": True}


def test_a_migration_job_blocks_the_others(api):
    run(api, "applied")
    assert post(api, "/api/migrate/finalize", confirm=finalize.PHRASE).status_code == 202
    r = post(api, "/api/migrate/rollback", confirm=rollback.PHRASE)
    assert r.status_code == 409 and r.json()["code"] == "migration_running"


def test_the_three_routes_need_a_recent_reauth_from_a_session(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    run(api, "applied")
    assert b.post("/api/migrate/finalize", {"confirm": finalize.PHRASE}).status_code == 202
    other = Browser(api)
    assert other.client.post("/api/migrate/rollback", json={"confirm": rollback.PHRASE}).status_code == 401


# ------------------------------------------------------------------ status


def test_status_without_a_run(api):
    r = api.client().get("/api/migrate/status")
    assert r.status_code == 200
    assert r.json()["state"] == "none" and r.json()["operator_precondition"] == list(OPERATOR_PRECONDITION)


def test_status_needs_a_login(api):
    assert api.client(token=False).get("/api/migrate/status").status_code == 401


def test_status_window_counts_days_and_flags_overdue(api):
    led = run(api, "applied")
    body = api.client().get("/api/migrate/status").json()
    assert body["state"] == "applied" and body["window"]["days_since"] == 0
    assert body["window"]["recommended_days"] == 7 and body["window"]["overdue"] is False
    led.data["applied_at"] = (datetime.now(UTC) - timedelta(days=9)).isoformat()
    led.save()
    win = api.client().get("/api/migrate/status").json()["window"]
    assert win["days_since"] == 9 and win["overdue"] is True
    led.set_state("finalized")
    assert api.client().get("/api/migrate/status").json()["window"] is None


def test_status_lists_steps_and_holds_no_secret_value(api):
    led = run(api, "stopped")
    led.set_step("s3", "failed", "secrets_failed")
    led.note("secret_names", ["registry.example.com"])
    led.add_checklist("re-enter the VPN account")
    raw = api.client().get("/api/migrate/status")
    body = raw.json()
    assert [s["id"] for s in body["steps"]][:2] == ["s0", "s1"] and body["steps"][-1]["id"] == "s11"
    assert body["error"] == "secrets_failed" and body["checklist"] == ["re-enter the VPN account"]
    assert FAKE not in raw.text


# ------------------------------------------------------------------ holds


def test_scheduled_updates_are_held_while_unfinalized(api, monkeypatch):
    queued = []
    monkeypatch.setattr(uapply, "window_end", lambda w, now: now)
    monkeypatch.setattr(uapply, "apply_all", lambda rt, **kw: queued.append(kw) or [1])
    led = run(api, "applied")
    assert uapply.auto_apply_tick(api.rt) == [] and not queued
    rows = api.rt.db.connection().execute("SELECT actor FROM activity WHERE action = 'update.held'").fetchall()
    assert [r["actor"] for r in rows] == ["scheduler"]
    for state in ("finalized", "rolled_back"):
        led.set_state(state)
        uapply.auto_apply_tick(api.rt)
    assert len(queued) == 2  # the hold ended


def test_a_manual_update_needs_reauth_and_carries_the_warning(api, monkeypatch):
    monkeypatch.setattr(uapply, "apply_all", lambda rt, **kw: [5])
    led = run(api, "applied")
    r = post(api, "/api/updates/apply", all=True)
    assert r.status_code == 202 and "v1 digest" in r.json()["warning"]
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.post("/api/updates/apply", {"all": True}).status_code == 202  # a fresh login counts
    led.set_state("finalized")
    assert post(api, "/api/updates/apply", all=True).json().get("warning") is None


def test_updates_installs_and_removals_answer_409_while_running(api):
    run(api, "running")
    for path, body in (("/api/updates/apply", {"all": True}), ("/api/apps/alpha/install", {}), ("/api/apps/alpha/remove", {})):
        r = post(api, path, **body)
        assert (r.status_code, r.json()["code"]) == (409, "migration_running"), path


def test_self_update_is_refused_while_a_run_is_running(api, monkeypatch):
    monkeypatch.setattr(su, "latest_version", lambda timeout=5.0: "99.0.0")
    root = api.rt.paths.root
    assert su.migration_running(root) is False
    led = run(api, "running")
    assert su.migration_running(root) is True
    r = post(api, "/api/system/self-update")
    assert r.status_code == 409 and r.json()["code"] == "conflict" and "migration" in r.json()["message"]
    led.set_state("applied")
    assert su.migration_running(root) is False


def test_the_cleanup_keep_set_holds_the_ledger_digests_until_the_run_ends(api):
    digest = "example.com/alpha@sha256:" + "ab" * 32
    led = run(api, "applied")
    led.set_images({"Alpha": digest, "Empty": ""})
    assert digest in uapply.protected_image_refs(api.rt)
    for state in ("stopped", "running"):
        led.set_state(state)
        assert digest in uapply.protected_image_refs(api.rt)
    for state in ("finalized", "rolled_back"):
        led.set_state(state)
        assert digest not in uapply.protected_image_refs(api.rt)
