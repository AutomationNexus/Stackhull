"""``POST /api/switches/{id}/rollback`` and ``/finalize``: re-auth, the typed phrase, the states, the job."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from _auth_helpers import Browser, freeze, setup_admin
from _switch_helpers import install_desk, running, switch_catalog

from stackhull.lifecycle import switch, switch_state

pytestmark = pytest.mark.usefixtures("cheap_hash")
SECRET = "synthetic-option-secret"
DIGEST = "b" * 64


@pytest.fixture
def api(bundled, tmp_path, monkeypatch):
    box = switch_catalog(bundled, tmp_path, monkeypatch)
    install_desk(bundled)
    running(box, "betterdesk")
    return Api(bundled)


def row(api, state, from_app="olddesk", to_app="newdesk"):
    """A switch row in ``state`` whose report carries raw fields the routes must never echo."""
    rt = api.rt
    sid = switch_state.create(rt.db, group="remote-desktop", from_app=from_app, to_app=to_app, job_id=None)
    switch_state.set_report(rt.db, sid, {
        "options": {"admin_password": SECRET}, "key_sha256": {"server/id_ed25519": DIGEST},
        "images": {"main": "example.com/x@sha256:" + "a" * 64}, "to_retained_path": "/srv/example/Newdesk",
    })  # fmt: skip
    switch_state.set_state(rt.db, sid, state)
    return sid


def jobs(api):
    out = []
    for j in api.rt.runner.list():
        r = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (j.id,)).fetchone()
        out.append((j.kind, json.loads(r["params_json"])))
    return out


def rollback(c, sid):
    return c.post(f"/api/switches/{sid}/rollback")


def finalize(c, sid, confirm=None):
    return c.post(f"/api/switches/{sid}/finalize", json={} if confirm is None else {"confirm": confirm})


def no_raw_report(r):
    assert SECRET not in r.text and DIGEST not in r.text and "sha256:" not in r.text
    assert "options" not in r.text and "key_sha256" not in r.text and "retained" not in r.text


# -- re-auth --------------------------------------------------------------------------------------------------


def test_without_a_session_both_routes_are_refused(api):
    sid = row(api, "parked")
    c = api.client(token=False)
    for r in (rollback(c, sid), finalize(c, sid, "FINALIZE olddesk")):
        assert r.status_code == 401
    assert jobs(api) == [] and switch_state.get(api.rt.db, sid).state == "parked"


def test_an_expired_reauth_is_refused_and_a_fresh_one_is_not(api, monkeypatch):
    setup_admin(api)
    sid = row(api, "parked")
    clock = freeze(monkeypatch)
    b = Browser(api)
    b.login()
    clock.advance(seconds=400)
    for path, body in ((f"/api/switches/{sid}/rollback", None), (f"/api/switches/{sid}/finalize",
                                                                   {"confirm": "FINALIZE olddesk"})):  # fmt: skip
        r = b.request("POST", path, json=body)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert jobs(api) == []
    b.login()  # a fresh login is a recent re-auth
    r = b.request("POST", f"/api/switches/{sid}/finalize", json={"confirm": "FINALIZE olddesk"})
    assert r.status_code == 202
    assert [k for k, _ in jobs(api)] == [switch.FINALIZE_KIND]


# -- the typed phrase -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("confirm", ["", "finalize olddesk", "FINALIZE", "FINALIZE olddesk now", "olddesk"])
def test_a_wrong_phrase_is_refused(api, confirm):
    sid = row(api, "parked")
    r = finalize(api.client(), sid, confirm)
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "FINALIZE olddesk" in r.json()["message"]
    assert jobs(api) == []


def test_a_missing_or_oversized_phrase_is_refused(api):
    sid = row(api, "parked")
    c = api.client()
    assert finalize(c, sid).status_code == 422
    assert c.post(f"/api/switches/{sid}/finalize").status_code == 422
    assert finalize(c, sid, "F" * 129).status_code == 422
    assert c.post(f"/api/switches/{sid}/finalize", json={"confirm": "FINALIZE olddesk", "app": "x"}).status_code == 422
    assert jobs(api) == []


def test_the_phrase_for_the_other_side_is_refused(api):
    c = api.client()
    parked = row(api, "parked")
    r = finalize(c, parked, "FINALIZE newdesk")  # while parked, olddesk's data is what goes
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    back = row(api, "rolled_back")
    r = finalize(c, back, "FINALIZE olddesk")  # once rolled back, newdesk's data is what goes
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "FINALIZE newdesk" in r.json()["message"]
    assert jobs(api) == []


# -- wrong states ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["interrupted", "running", "rolling_back", "failed", "finalized"])
def test_finalize_outside_parked_or_rolled_back_is_409(api, state):
    sid = row(api, state)
    r = finalize(api.client(), sid, "FINALIZE olddesk")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert jobs(api) == [] and switch_state.get(api.rt.db, sid).state == state


@pytest.mark.parametrize("state", ["finalized", "rolled_back", "running", "failed"])
def test_rollback_outside_parked_or_interrupted_is_409(api, state):
    sid = row(api, state)
    r = rollback(api.client(), sid)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert jobs(api) == []


def test_an_unknown_switch_is_404(api):
    c = api.client()
    assert rollback(c, 9999).status_code == 404
    assert finalize(c, 9999, "FINALIZE olddesk").status_code == 404


def test_rollback_when_from_is_installed_again_is_refused_by_the_job(api):
    # The route checks the row's state only; the job's preflight refuses an installed ``from`` (betterdesk is
    # installed in this fixture) before it stops or removes anything.
    rt = api.rt
    sid = row(api, "parked", from_app="betterdesk", to_app="cortendesk")
    r = rollback(api.client(), sid)
    assert r.status_code == 202
    kind, params = jobs(api)[0]
    rec = rt.runner.run_inline(kind, params, actor="operator")
    assert rec.status == "failed" and "installed again" in rec.error
    assert switch_state.get(rt.db, sid).state == "parked"


# -- the happy path -------------------------------------------------------------------------------------------


def test_rollback_queues_the_rollback_job_and_echoes_no_report(api):
    sid = row(api, "parked")
    r = rollback(api.client(), sid)
    assert r.status_code == 202 and set(r.json()) == {"job_id"}
    assert r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    no_raw_report(r)
    job = api.rt.runner.get(r.json()["job_id"])
    assert (job.kind, job.actor) == (switch.ROLLBACK_KIND, "operator")
    assert jobs(api) == [(switch.ROLLBACK_KIND, {"switch_id": sid})]


def test_an_interrupted_switch_can_be_rolled_back(api):
    sid = row(api, "interrupted")
    r = rollback(api.client(), sid)
    assert r.status_code == 202
    assert jobs(api) == [(switch.ROLLBACK_KIND, {"switch_id": sid})]


@pytest.mark.parametrize(("state", "side"), [("parked", "olddesk"), ("rolled_back", "newdesk")])
def test_finalize_queues_the_finalize_job_for_the_parked_side(api, state, side):
    sid = row(api, state)
    r = finalize(api.client(), sid, f"  FINALIZE {side} ")  # surrounding blanks are forgiven
    assert r.status_code == 202 and set(r.json()) == {"job_id"}
    no_raw_report(r)
    assert jobs(api) == [(switch.FINALIZE_KIND, {"switch_id": sid, "app": side})]
    assert switch_state.get(api.rt.db, sid).state == state  # the job does the work, not the route


def test_the_row_shows_the_rollback_outcome_redacted(api):
    rt = api.rt
    sid = row(api, "rolled_back")
    report = switch_state.get(rt.db, sid).report
    switch_state.set_report(rt.db, sid, {**report, "rollback_error": f"stop failed: password={SECRET}",
                                         "rollback_warnings": [f"relink olddesk: token={SECRET}"],
                                         "aliases_dropped": ["olddesk"]})  # fmt: skip
    r = api.client().get(f"/api/switches/{sid}")
    assert r.status_code == 200
    body = r.json()
    assert body["aliases_dropped"] == ["olddesk"] and body["rollback_error"].startswith("stop failed")
    assert len(body["rollback_warnings"]) == 1
    assert SECRET not in r.text and DIGEST not in r.text and "sha256:" not in r.text  # redacted, allowlisted
    assert "options" not in r.text and "key_sha256" not in r.text and "to_retained_path" not in r.text
