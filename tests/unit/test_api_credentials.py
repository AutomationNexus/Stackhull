"""WP-34a2: credentials list/reveal/rotate/re-harvest (re-auth, CSRF, no-store, no value in a job or an audit row)."""

from __future__ import annotations

import json

import pytest
from _auth_helpers import Browser, freeze, setup_admin
from _panel_helpers import install

from stackhull.links import reconcile

SECRET = "synthetic-value-0123456789"


@pytest.fixture
def app(papi, monkeypatch):
    """``withsec`` installed with its preseed and readback secrets set; link syncs recorded."""
    install(papi.rt, "withsec")
    for name, kind in (("pw", "password"), ("made", "api_key"), ("fixed", "password")):
        papi.rt.secrets.set(f"withsec.{name}", SECRET, kind=kind, owner_app="withsec")
    synced = []
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda rt, a, n: synced.append((a, n)))
    papi.synced = synced
    return papi


def activity(rt, action):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = ?", (action,))]


def jobs(rt, kind):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM jobs WHERE kind = ?", (kind,))]


def test_the_list_has_facts_and_never_a_value(app):
    r = app.client().get("/api/apps/withsec/credentials")
    assert r.status_code == 200 and SECRET not in r.text
    got = {c["name"]: c for c in r.json()["credentials"]}
    assert got["pw"] | {"rotated_at": None} == {
        "name": "pw", "label": "Pw", "kind": "password", "harvest": "preseed", "rotatable": True, "set": True,
        "rotated_at": None, "links": [], "derived_from": None, "in_use": True, "source": "operator",
        "verified_at": None, "last_check": None}  # fmt: skip
    assert r.json()["verifiable"] is False  # the fixture app ships no verify_credentials hook
    assert got["fixed"]["rotatable"] is False and got["made"]["rotatable"] is False  # readback: not Stackhull-rotatable
    assert got["pw_hash"]["derived_from"] == "pw" and got["pw_hash"]["set"] is False
    assert app.client().get("/api/apps/nope/credentials").status_code == 404


def test_reveal_needs_a_fresh_reauth_and_audits_the_name_only(app, monkeypatch):
    path = "/api/apps/withsec/credentials/pw/reveal"
    setup_admin(app)
    clock = freeze(monkeypatch)
    b = Browser(app)
    b.login()
    clock.advance(seconds=400)
    r = b.request("POST", path)
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and SECRET not in r.text
    assert activity(app.rt, "secret.reveal") == []
    r = app.client().post(path)
    assert r.status_code == 200 and r.json() == {"name": "pw", "value": SECRET, "in_use": True}
    assert r.headers["cache-control"] == "no-store"
    rows = activity(app.rt, "secret.reveal")
    assert len(rows) == 1 and SECRET not in json.dumps(rows) and rows[0]["target"] == "withsec"


def test_reveal_refuses_a_derived_or_missing_secret(app):
    c = app.client()
    r = c.post("/api/apps/withsec/credentials/pw_hash/reveal")
    assert (r.status_code, r.json()["code"]) == (409, "derived_secret")
    app.rt.secrets.delete("withsec.made")
    assert c.post("/api/apps/withsec/credentials/made/reveal").status_code == 404
    assert c.post("/api/apps/withsec/credentials/zzz/reveal").status_code == 404


def test_rotate_queues_a_job_with_no_value_in_it(app):
    r = app.client().post("/api/apps/withsec/credentials/pw/rotate")
    assert r.status_code == 202, r.text
    row = jobs(app.rt, "secret.rotate")
    assert len(row) == 1 and row[0]["app_id"] == "withsec" and SECRET not in json.dumps(row)


@pytest.mark.parametrize(("name", "code"), [("fixed", "not_rotatable"), ("pw_hash", "derived_secret")])
def test_rotate_refusals(app, name, code):
    r = app.client().post(f"/api/apps/withsec/credentials/{name}/rotate")
    assert (r.status_code, r.json()["code"]) == (409, code) and jobs(app.rt, "secret.rotate") == []


def test_a_readback_secret_is_re_harvested_not_rotated(app):
    c = app.client()
    r = c.post("/api/apps/withsec/credentials/made/rotate")
    assert r.status_code == 409 and jobs(app.rt, "secret.rotate") == []
    assert c.post("/api/apps/withsec/credentials/made/reharvest").status_code == 202
    assert len(jobs(app.rt, "secret.reharvest")) == 1
    assert c.post("/api/apps/withsec/credentials/pw/reharvest").status_code == 409




@pytest.mark.parametrize("path", ["credentials/pw/reveal", "credentials/pw/rotate", "credentials/made/reharvest",
                                  "credentials/verify"])  # fmt: skip
def test_a_post_without_csrf_is_403_and_without_a_session_401(app, path):
    setup_admin(app)
    b = Browser(app)
    assert b.login().status_code == 200
    r = b.request("POST", f"/api/apps/withsec/{path}", csrf=False)
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed") and SECRET not in r.text
    assert app.client(token=False).post(f"/api/apps/withsec/{path}").status_code == 401
    assert jobs(app.rt, "secret.rotate") == [] and activity(app.rt, "secret.reveal") == []


def test_a_rotation_the_runner_refuses_leaves_no_audit_row(app, monkeypatch):
    def refuse(*a, **k):
        raise RuntimeError("no queue")

    monkeypatch.setattr(app.rt.runner, "submit", refuse)
    assert app.client().post("/api/apps/withsec/credentials/pw/rotate").status_code == 500
    assert activity(app.rt, "secret.rotate") == []


def test_a_rotation_with_undeployed_option_changes_is_409(app, monkeypatch):
    from stackhull.lifecycle import options

    monkeypatch.setattr(options, "has_pending", lambda rt, m: True)
    r = app.client().post("/api/apps/withsec/credentials/pw/rotate")
    assert (r.status_code, r.json()["code"]) == (409, "conflict") and jobs(app.rt, "secret.rotate") == []


def test_the_list_and_reveal_say_when_a_value_is_not_in_use(app):
    """WP-190: a generated value the app kept its own login over is flagged, never presented as working."""
    app.rt.secrets.mark("withsec.pw", False)
    got = {c["name"]: c for c in app.client().get("/api/apps/withsec/credentials").json()["credentials"]}
    assert got["pw"]["in_use"] is False and got["pw_hash"]["in_use"] is None  # unset: no state
    r = app.client().post("/api/apps/withsec/credentials/pw/reveal")
    assert r.status_code == 200 and r.json()["in_use"] is False


# -- verify (WP-192) ----------------------------------------------------------------------


def test_verify_queues_one_job_reuses_a_queued_one_and_carries_no_value(app, monkeypatch):
    from stackhull.lifecycle import credentials_verify as cv

    monkeypatch.setattr(cv, "has_verifier", lambda rt, app_id: app_id == "withsec")
    r = app.client().post("/api/apps/withsec/credentials/verify")
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    again = app.client().post("/api/apps/withsec/credentials/verify")
    assert again.json() == r.json()  # the queued one is reused
    every = app.client().post("/api/credentials/verify")
    assert every.status_code == 202 and every.json() != r.json()
    rows = jobs(app.rt, cv.KIND)
    assert len(rows) == 2 and [json.loads(x["params_json"]) for x in rows] == [
        {"app": "withsec", "manual": True}, {"manual": True}]  # the operator's Check: one fresh attempt
    assert all(x["app_id"] is None for x in rows)  # never makes the app look busy to a deploy
    assert SECRET not in json.dumps(rows) and SECRET not in r.text


def test_verify_refusals(app):
    assert app.client().post("/api/apps/nope/credentials/verify").status_code == 404
    r = app.client().post("/api/apps/withsec/credentials/verify")
    assert (r.status_code, r.json()["message"]) == (409, "withsec has no credential check")
    r = app.client().post("/api/apps/plain/credentials/verify")
    assert (r.status_code, r.json()["message"]) == (409, "plain is not installed")


def test_verify_is_refused_while_a_migration_runs(app, monkeypatch):
    from stackhull.lifecycle import credentials_verify as cv

    monkeypatch.setattr(cv, "has_verifier", lambda rt, app_id: app_id == "withsec")
    monkeypatch.setattr("stackhull.migrate.ledger.is_running", lambda *a, **k: True)
    for path in ("/api/apps/withsec/credentials/verify", "/api/credentials/verify"):
        r = app.client().post(path)
        assert r.status_code == 409 and r.json()["code"] == "migration_running", path
    assert jobs(app.rt, cv.KIND) == []


def test_the_list_carries_the_last_check_and_verified_at(app, monkeypatch):
    from types import SimpleNamespace

    from stackhull.lifecycle import credentials_verify as cv
    from stackhull.lifecycle.hooks import Verdict

    monkeypatch.setattr(cv, "has_verifier", lambda rt, app_id: app_id == "withsec")
    monkeypatch.setattr(cv, "run_phase", lambda ctx, a, ph: SimpleNamespace(ok=True, status="succeeded", value={
        "pw": Verdict("rejected", "login refused", 401), "made": Verdict("unknown", "unreachable")}))
    app.rt.runner.run_inline(cv.KIND, {"app": "withsec"}, actor="operator")
    r = app.client().get("/api/apps/withsec/credentials")
    assert r.json()["verifiable"] is True and SECRET not in r.text
    got = {c["name"]: c for c in r.json()["credentials"]}
    assert got["pw"]["in_use"] is False and got["pw"]["verified_at"]
    last = dict(got["pw"]["last_check"])
    assert isinstance(last.pop("job_id"), int)  # the row names the check that wrote it
    assert last | {"at": None} == {"verdict": "rejected", "reason": "login refused",
                                   "status": "4xx", "at": None}  # fmt: skip
    assert got["made"]["verified_at"] is None and got["made"]["last_check"]["verdict"] == "unknown"
    assert got["fixed"]["last_check"] is None and got["pw_hash"]["last_check"] is None
