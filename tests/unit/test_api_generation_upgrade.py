"""``/api/apps/{app}/generation-upgrade``: the cheap state, the preflight and the three sensitive POSTs."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, freeze, setup_admin

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import KIND, Refusal, Report
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.generation_upgrade import state
from stackhull.apps.stalwart_upgrade import provider as sp

BASE = "/api/apps/stalwart/generation-upgrade"
REFUSED = Refusal("not_installed", "Stalwart is not installed", "a fresh install takes 1.x directly")


@pytest.fixture
def api(cli, cheap_hash, monkeypatch):
    a = make_api(cli)
    a.calls = []
    a.refusals = []

    def fake_run(rt, provider):
        a.calls.append(provider.app)
        return Report(list(a.refusals), 10, 1000, {"arch": "amd64"})

    monkeypatch.setattr(gpf, "run", fake_run)
    return a


def post(api, path, **body):
    return api.client().post(path, json=body)


def queued(api):
    return [j for j in api.rt.runner.list(status="queued") if j.kind == KIND]


def params(api, job):
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job.id,)).fetchone()
    return json.loads(row["params_json"])


def finished_row(api, *, finalized=False):
    row = su.create(api.rt.db, None)
    su.update(api.rt.db, row, phase="verify", state="done", snapshot_id="20261121T000000Z-x")
    if finalized:
        state.mark_finalized(api.rt.db, row)
    return row


def test_the_state_offers_the_hop_and_never_runs_the_preflight(api):
    body = api.client().get(BASE).json()
    assert body["app"] == "stalwart" and body["generation"] == 0
    assert body["hop"] == {"from_generation": 0, "to_generation": 1, "from_label": "Stalwart 0.15.5",
                           "to_label": "Stalwart 1.2.x"}
    assert body["phrase"] == su.PHRASE
    assert body["keeps"] and body["last_run"] is None and body["running_job_id"] is None
    assert body["loses"] and body["notes"] and body["notes_url"].startswith("https://")
    assert api.calls == []  # the expensive preflight never ran


def test_the_state_of_a_done_upgrade_offers_rollback_finalize_and_the_window(api):
    from stackhull.apps import generations

    generations.set_generation(api.rt.db, "stalwart", 1)
    row = finished_row(api)
    body = api.client().get(BASE).json()
    assert body["generation"] == 1 and body["hop"] is None  # nothing further is shipped
    run = body["last_run"]
    assert run["id"] == row and run["state"] == "done" and run["finished_at"]
    assert run["rollback_available"] is True and run["finalize_available"] is True
    assert 0 < run["window_remaining_seconds"] <= 7 * 86400 and run["needs_finalize"] is False
    assert run["rollback_phrase"] == su.ROLLBACK_PHRASE and run["rollback_warning"]
    assert api.calls == []


def test_the_state_shows_the_running_job(api):
    assert post(api, BASE, confirm=su.PHRASE).status_code == 202
    (job,) = queued(api)
    assert api.client().get(BASE).json()["running_job_id"] == job.id


def test_the_state_of_an_app_without_a_provider_has_a_null_hop(api):
    r = api.client().get("/api/apps/plex/generation-upgrade")
    assert r.status_code == 200
    body = r.json()
    assert body["hop"] is None and body["last_run"] is None and body["keeps"] == [] and body["phrase"] is None
    assert api.calls == []


def test_the_reads_need_a_login(api):
    assert api.client(token=False).get(BASE).status_code == 401
    assert api.client(token=False).get(BASE + "/preflight").status_code == 401


def test_the_preflight_is_the_full_report(api):
    api.refusals = [REFUSED]
    body = api.client().get(BASE + "/preflight").json()
    assert body["ok"] is False and body["refusals"] == [REFUSED.__dict__] and body["facts"] == {"arch": "amd64"}
    assert body["data_bytes"] == 10 and body["phrase"] == su.PHRASE and api.calls == ["stalwart"]
    assert api.client().get("/api/apps/plex/generation-upgrade/preflight").status_code == 404


def test_an_app_without_a_provider_is_404_on_every_post(api):
    for path, body in (("", {"confirm": "x"}), ("/rollback", {"confirm": "x"}), ("/finalize", {})):
        r = api.client().post(f"/api/apps/plex/generation-upgrade{path}", json=body)
        assert r.status_code == 404, path
    assert not queued(api)


def test_the_upgrade_needs_the_phrase(api):
    for body in ({"confirm": "yes"}, {"confirm": ""}):
        r = post(api, BASE, **body)
        assert r.status_code == 422 and su.PHRASE in r.json()["message"]
    assert post(api, BASE, confirm=su.PHRASE, extra=1).status_code == 422
    assert not queued(api)


def test_a_refused_preflight_is_409_with_every_fix(api):
    api.refusals = [REFUSED]
    r = post(api, BASE, confirm=su.PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["refusals"][0]["code"] == "not_installed"
    assert not queued(api)


def test_the_phrase_ignores_surrounding_whitespace_but_not_case(api):
    assert post(api, BASE, confirm="Upgrade Stalwart").status_code == 422
    assert post(api, BASE, confirm=f"  {su.PHRASE}  ").status_code == 202
    assert post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE.upper()).status_code == 422


def test_the_upgrade_queues_one_job_and_a_second_is_409(api):
    r = post(api, BASE, confirm=su.PHRASE)
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    (job,) = queued(api)
    assert params(api, job) == {"action": "upgrade", "app": "stalwart", "to_generation": 1}
    assert job.actor == "operator" and job.app_id == "stalwart"
    r = post(api, BASE, confirm=su.PHRASE)
    assert r.status_code == 409 and r.json()["code"] == "job_conflict"


def test_the_rollback_needs_its_phrase_and_a_cutover(api):
    assert post(api, BASE + "/rollback", confirm=su.PHRASE).status_code == 422
    r = post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_roll_back"
    finished_row(api)
    assert post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE).status_code == 202
    (job,) = queued(api)
    assert params(api, job)["action"] == "rollback"


def test_the_rollback_is_refused_after_a_finalize(api):
    finished_row(api, finalized=True)
    r = post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "finalized"
    assert api.client().get(BASE).json()["last_run"]["rollback_available"] is False
    assert not queued(api)


def test_the_finalize_is_refused_when_nothing_is_finalizable(api):
    r = api.client().post(BASE + "/finalize")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_finalize"
    row = su.create(api.rt.db, None)
    su.update(api.rt.db, row, phase="migrate", state="failed")
    assert api.client().post(BASE + "/finalize").json()["detail"]["code"] == "nothing_to_finalize"
    assert not queued(api)


def test_the_finalize_is_refused_when_already_finalized(api):
    finished_row(api, finalized=True)
    r = api.client().post(BASE + "/finalize")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "finalized"
    assert not queued(api)


def test_the_finalize_queues_a_job(api):
    finished_row(api)
    r = api.client().post(BASE + "/finalize")
    assert r.status_code == 202
    (job,) = queued(api)
    assert params(api, job) == {"action": "finalize", "app": "stalwart", "to_generation": 1}


def test_all_three_posts_need_a_recent_reauth_from_a_session(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.post(BASE, {"confirm": su.PHRASE}).status_code == 202
    other = Browser(api)
    for path, body in ((BASE, {"confirm": su.PHRASE}), (BASE + "/rollback", {"confirm": su.ROLLBACK_PHRASE}),
                       (BASE + "/finalize", {})):
        assert other.client.post(path, json=body).status_code == 401, path


def test_an_expired_reauth_is_403_and_queues_nothing(api, monkeypatch):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    for path, body in ((BASE, {"confirm": su.PHRASE}), (BASE + "/rollback", {"confirm": su.ROLLBACK_PHRASE}),
                       (BASE + "/finalize", {})):
        r = b.post(path, body)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), path
    assert queued(api) == []
    assert b.get(BASE).status_code == 200  # reads need no re-auth


def test_the_routes_are_sensitive_and_the_aliases_deprecated(api):
    spec = api.app.openapi()["paths"]
    for tail in ("", "/rollback", "/finalize"):
        path = "/api/apps/{app}/generation-upgrade" + tail
        assert spec[path]["post"]["x-sensitive"] is True
        assert not spec[path]["post"].get("deprecated")
    for path, verb in (("/api/stalwart/upgrade", "post"), ("/api/stalwart/upgrade/rollback", "post"),
                       ("/api/stalwart/upgrade/preflight", "get")):
        assert spec[path][verb]["deprecated"] is True
    assert sp.PROVIDER.app == "stalwart"


def test_the_running_job_is_found_past_fifty_newer_jobs(api):
    assert post(api, BASE, confirm=su.PHRASE).status_code == 202
    (job,) = queued(api)
    with api.rt.db.transaction() as conn:
        for _ in range(60):  # newer, unrelated jobs (the runner's default list limit is 50)
            conn.execute("INSERT INTO jobs(kind, app_id, status, progress, created_at, actor, log_path, params_json) "
                         "VALUES ('backup.create', 'plex', 'succeeded', 100, '2026-11-22T00:00:00Z', 'operator', "
                         "'x', '{}')")  # fmt: skip
    assert api.client().get(BASE).json()["running_job_id"] == job.id


def test_the_offered_hop_and_the_newest_run_come_from_their_own_providers(api, monkeypatch):
    from dataclasses import replace

    from stackhull.apps import generation_upgrade as gu
    from stackhull.apps import generations

    nxt = replace(sp.PROVIDER, from_generation=1, to_generation=2, from_label="Stalwart 1.2.x",
                  to_label="Stalwart 2", phrase="upgrade stalwart to 2", rollback_phrase="roll back stalwart 2",
                  keeps=("only the 1 -> 2 keeps",), loses=("the 1 -> 2 loss",), rollback_warning="the 1 -> 2 warning")
    monkeypatch.setitem(gu._PROVIDERS, ("stalwart", 1), nxt)
    generations.set_generation(api.rt.db, "stalwart", 1)
    finished_row(api)
    body = api.client().get(BASE).json()
    assert body["hop"]["from_generation"] == 1 and body["hop"]["to_generation"] == 2
    assert body["phrase"] == "upgrade stalwart to 2" and body["keeps"] == ["only the 1 -> 2 keeps"]
    assert body["loses"] == ["the 1 -> 2 loss"]
    run = body["last_run"]  # the done 0 -> 1 run: its own hop, phrase and warning
    assert (run["from_generation"], run["to_generation"]) == (0, 1)
    assert run["rollback_phrase"] == su.ROLLBACK_PHRASE and run["rollback_warning"] == sp.PROVIDER.rollback_warning
    assert run["rollback_available"] is True and run["finalize_available"] is True
    assert post(api, BASE + "/rollback", confirm="roll back stalwart 2").status_code == 422  # not the offered hop's
    assert post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE).status_code == 202
    (job,) = queued(api)
    assert params(api, job) == {"action": "rollback", "app": "stalwart", "to_generation": 1}


def test_a_row_backfilled_by_migration_2061_can_be_rolled_back_and_finalized(state_dir, cli, cheap_hash):
    from stackhull.apps import generations
    from stackhull.core.db import Database, load_migrations

    old = Database(state_dir.db)
    old.migrate([m for m in load_migrations() if m[0] <= 2051])
    with old.transaction() as conn:
        conn.execute(
            "INSERT INTO stalwart_upgrades(id, job_id, phase, state, snapshot_id, counts_json, images_json, "
            "verdict, created_at, updated_at) VALUES (7, 70, 'verify', 'done', '20261122T010000Z-stalwart-upgrade', "
            "'{\"accounts\": 2}', '{}', 'ok', '2026-11-22T00:00:00Z', '2026-11-22T02:00:00Z')")  # fmt: skip
    old.close()
    api = make_api(cli)  # the runtime migrates the rest (2061 backfills the row)
    generations.set_generation(api.rt.db, "stalwart", 1)
    run = api.client().get(BASE).json()["last_run"]
    assert run["id"] == 7 and run["state"] == "done" and run["phase"] == "verify"
    assert run["rollback_available"] is True and run["finalize_available"] is True
    assert post(api, BASE + "/rollback", confirm=su.ROLLBACK_PHRASE).status_code == 202


def test_an_installed_app_with_no_hop_is_409_no_upgrade_offered_and_an_unknown_one_404(api):
    from stackhull.lifecycle import records

    records.upsert_app(api.rt.db, "plex", options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(api.rt.db, "plex", 1)
    r = api.client().get("/api/apps/plex/generation-upgrade/preflight")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "no_upgrade_offered"
    assert "no generation upgrade is offered" in r.json()["message"]
    assert api.client().get("/api/apps/nonesuch/generation-upgrade/preflight").status_code == 404
    assert not queued(api)
