"""``/api/stalwart/upgrade``: the preflight, the typed phrases, the re-auth and the queued job."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, freeze, setup_admin

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.stalwart_upgrade import job as upgrade_job
from stackhull.apps.stalwart_upgrade import preflight as pf


def report(*refusals):
    return pf.Report(list(refusals), "/srv/config/Stalwart", 1000, 10**9, "amd64", "example.com")


REFUSED = pf.Refusal("not_installed", "Stalwart is not installed", "a fresh install takes 1.x directly")


@pytest.fixture
def api(cli, cheap_hash, monkeypatch):
    a = make_api(cli)
    a.pre = report()
    a.framework = []
    monkeypatch.setattr(pf, "preflight", lambda rt: a.pre)
    monkeypatch.setattr(gpf, "framework_refusals", lambda rt, provider: list(a.framework))
    return a


def post(api, path, **body):
    return api.client().post(path, json=body)


def queued(api):
    return [j for j in api.rt.runner.list(status="queued") if j.kind == su.KIND]


def params(api, job):
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()
    return json.loads(row["params_json"])


def test_the_preflight_shows_every_refusal_with_its_fix_and_the_phrases(api):
    api.pre = report(REFUSED)
    r = api.client().get("/api/stalwart/upgrade/preflight")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False and body["refusals"] == [REFUSED.__dict__]
    assert "data_dir" not in body and "/srv/config" not in r.text  # no host path
    assert body["phrase"] == su.PHRASE and body["rollback_phrase"] == su.ROLLBACK_PHRASE and body["last"] is None


def test_the_preflight_shows_the_newest_run(api):
    row = su.create(api.rt.db, None)
    su.update(api.rt.db, row, phase="verify", state="done", counts={"accounts": 1, "dkim": 0}, verdict="ok")
    last = api.client().get("/api/stalwart/upgrade/preflight").json()["last"]
    assert last["state"] == "done" and last["counts"] == {"accounts": 1, "dkim": 0}


def test_the_preflight_needs_a_login(api):
    assert api.client(token=False).get("/api/stalwart/upgrade/preflight").status_code == 401


def test_the_upgrade_needs_the_phrase(api):
    for body in ({"confirm": "yes"}, {"confirm": ""}):
        r = post(api, "/api/stalwart/upgrade", **body)
        assert r.status_code == 422 and su.PHRASE in r.json()["message"]
    assert post(api, "/api/stalwart/upgrade", confirm=su.PHRASE, extra=1).status_code == 422
    assert not queued(api)


def test_a_refused_preflight_is_409_with_every_fix(api):
    api.pre = report(REFUSED)
    r = post(api, "/api/stalwart/upgrade", confirm=su.PHRASE)
    assert r.status_code == 409
    assert r.json()["detail"]["refusals"][0]["fix"] == REFUSED.fix
    assert not queued(api)


def test_the_upgrade_queues_one_job_and_a_second_is_409(api):
    r = post(api, "/api/stalwart/upgrade", confirm=su.PHRASE)
    assert r.status_code == 202
    (job,) = queued(api)
    assert params(api, job) == {"action": "upgrade", "app": "stalwart", "to_generation": 1}
    assert job.kind == "app.generation_upgrade" and job.actor == "operator"
    r = post(api, "/api/stalwart/upgrade", confirm=su.PHRASE)
    assert r.status_code == 409 and r.json()["code"] == "job_conflict"


def test_the_rollback_needs_its_phrase_and_a_cutover(api):
    assert post(api, "/api/stalwart/upgrade/rollback", confirm=su.PHRASE).status_code == 422
    r = post(api, "/api/stalwart/upgrade/rollback", confirm=su.ROLLBACK_PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_roll_back"
    row = su.create(api.rt.db, None)
    su.update(api.rt.db, row, phase="migrate", state="failed", snapshot_id="20261121T000000Z-x")
    r = post(api, "/api/stalwart/upgrade/rollback", confirm=su.ROLLBACK_PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "before_cutover"
    su.update(api.rt.db, row, phase="verify", state="done")
    assert post(api, "/api/stalwart/upgrade/rollback", confirm=su.ROLLBACK_PHRASE).status_code == 202
    (job,) = queued(api)
    assert params(api, job) == {"action": "rollback", "app": "stalwart", "to_generation": 1}


def test_the_framework_checks_are_in_the_preflight_and_refuse_the_post(api):
    api.framework = [pf.Refusal("not_installed", "Stalwart is not installed", "nothing to upgrade")]
    body = api.client().get("/api/stalwart/upgrade/preflight").json()
    assert body["ok"] is False and [r["code"] for r in body["refusals"]] == ["not_installed"]
    assert body["arch"] == "amd64" and body["domain"] == "example.com"
    r = post(api, "/api/stalwart/upgrade", confirm=su.PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["refusals"][0]["code"] == "not_installed"
    assert not queued(api)


def test_a_finalized_upgrade_offers_no_rollback(api):
    from stackhull.apps.generation_upgrade import state

    row = su.create(api.rt.db, None)
    su.update(api.rt.db, row, phase="verify", state="done", snapshot_id="20261121T000000Z-x")
    state.mark_finalized(api.rt.db, row)
    r = post(api, "/api/stalwart/upgrade/rollback", confirm=su.ROLLBACK_PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "finalized"
    assert not queued(api)


def test_both_posts_need_a_recent_reauth_from_a_session(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.post("/api/stalwart/upgrade", {"confirm": su.PHRASE}).status_code == 202
    other = Browser(api)
    assert other.client.post("/api/stalwart/upgrade", json={"confirm": su.PHRASE}).status_code == 401
    assert other.client.post("/api/stalwart/upgrade/rollback", json={"confirm": su.ROLLBACK_PHRASE}).status_code == 401


def test_an_expired_reauth_is_403_and_queues_nothing(api, monkeypatch):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    r = b.post("/api/stalwart/upgrade", {"confirm": su.PHRASE})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    r = b.post("/api/stalwart/upgrade/rollback", {"confirm": su.ROLLBACK_PHRASE})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert queued(api) == []
    assert b.get("/api/stalwart/upgrade/preflight").status_code == 200  # reads need no re-auth


def test_the_routes_are_marked_sensitive(api):
    spec = api.app.openapi()["paths"]
    assert spec["/api/stalwart/upgrade"]["post"]["x-sensitive"] is True
    assert spec["/api/stalwart/upgrade/rollback"]["post"]["x-sensitive"] is True
    assert upgrade_job.LOCKS == ("app:stalwart", "network")


# ---- the Exchange routes ---------------------------------------------------------------


def test_the_exchange_routes_need_a_login(api):
    assert api.client(token=False).get("/api/stalwart/exchange").status_code == 401
    assert api.client(token=False).post("/api/stalwart/exchange", json={"enabled": True}).status_code == 401


def test_the_exchange_post_rejects_an_extra_field(api):
    assert post(api, "/api/stalwart/exchange", enabled=True, other=1).status_code == 422
