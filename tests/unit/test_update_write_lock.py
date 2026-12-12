"""Config writes for an app are refused (409) while its update or rollback job runs."""

from __future__ import annotations

import pytest
from _panel_helpers import install

from stackhull.cli.client import ApiFailure
from stackhull.cli.commands import api_error
from stackhull.updates import apply

PUTS = [
    ("/api/apps/plain/options", {}),
    ("/api/apps/plain/options/network", {}),
    ("/api/apps/login/auth-mode", {"mode": "sso"}),
]


def job(rt, kind, app_id, status="running"):
    with rt.db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path)"
            " VALUES (?, ?, '{}', ?, '2026-01-01T00:00:00Z', 'system', '')", (kind, app_id, status))
    return cur.lastrowid


def finish(rt, job_id):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (job_id,))


@pytest.mark.parametrize("kind", [apply.KIND, apply.ROLLBACK])
@pytest.mark.parametrize(("path", "body"), PUTS)
def test_a_write_during_an_update_is_409_and_works_after(papi, kind, path, body):
    install(papi.rt, "plain")
    install(papi.rt, "login")
    c = papi.client()
    jid = job(papi.rt, kind, path.split("/")[3])
    r = c.put(path, json=body)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert r.json()["message"] == f"an update of {path.split('/')[3]} is in progress; try again when it finishes"
    finish(papi.rt, jid)
    assert "is in progress" not in c.put(path, json=body).text  # the guard is gone (auth-mode may fail later without traefik)


def test_reads_other_apps_and_queued_jobs_are_not_blocked(papi):
    install(papi.rt, "plain")
    install(papi.rt, "login")
    c = papi.client()
    job(papi.rt, apply.KIND, "login")
    assert c.get("/api/apps/plain/options").status_code == 200
    assert c.get("/api/apps/login/options").status_code == 200
    assert c.get("/api/apps/login/options/network").status_code == 200
    assert c.put("/api/apps/plain/options", json={}).status_code == 200  # another app's update
    job(papi.rt, apply.KIND, "plain", status="queued")  # not started: no window yet
    assert c.put("/api/apps/plain/options", json={}).status_code == 200


def test_the_jobs_own_writes_do_not_go_through_the_guard(papi):
    """The update job writes via records/redeploy, not the API routes, so a running job never blocks itself."""
    install(papi.rt, "plain")
    job(papi.rt, apply.KIND, "plain")
    assert apply.in_progress(papi.rt, "plain")
    from stackhull.lifecycle import records

    records.upsert_app(papi.rt.db, "plain", options={"x": 1}, exposure="lan", auth_mode="sso")
    assert records.get_app(papi.rt.db, "plain").options == {"x": 1}


def test_the_cli_exits_non_zero_with_the_message(capsys):
    msg = "an update of plain is in progress; try again when it finishes"
    code = api_error(ApiFailure(409, "conflict", msg), type("A", (), {"app": "plain"})())
    assert code == 1
    assert msg in capsys.readouterr().err
