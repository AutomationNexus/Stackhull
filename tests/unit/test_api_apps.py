"""The ``apps`` routes."""

from __future__ import annotations

import pytest
from _api_helpers import make_api

from stackhull.lifecycle import records

APPS = {"base": {}, "web": {"requires": ["base"]}, "solo": {}}


@pytest.fixture
def api(cli):
    return make_api(cli, apps=APPS)


def install_rows(api, *ids):
    for app_id in ids:
        records.upsert_app(api.rt.db, app_id, options={}, exposure="lan", auth_mode="none")
        records.mark_installed(api.rt.db, app_id, 1)


def job(api, job_id):
    return api.rt.runner.get(job_id)


def test_list_apps_and_the_installed_filter(api):
    c = api.client()
    body = c.get("/api/apps").json()
    assert [a["id"] for a in body["apps"]] == ["base", "solo", "web"]
    assert set(body["apps"][0]) == {"id", "name", "group", "installed", "state", "unhealthy", "url", "lan_port",
                                   "update_available", "update_manual_only", "source", "has_icon", "switch",
                                   "install_exposure", "needs_domain", "lan_risks", "lan_risk_messages", "domain_risk_messages",
                                   "publish_legacy", "capabilities", "install_note"}  # the badges
    install_rows(api, "base")
    assert [a["id"] for a in c.get("/api/apps?installed=true").json()["apps"]] == ["base"]
    assert [a["id"] for a in c.get("/api/apps?installed=false").json()["apps"]] == ["solo", "web"]


def test_an_installed_app_without_a_definition_is_named(api):
    from stackhull.core.checks import run_checks
    from stackhull.lifecycle import drift

    install_rows(api, "ghost")  # the registry ships no definition for this id
    rows = {a["id"]: a for a in api.client().get("/api/apps?installed=true").json()["apps"]}
    assert rows["ghost"]["installed"] is True
    assert rows["ghost"]["state"] == "definition-missing"
    failed = run_checks(api.rt.check_context, phase="doctor", ids=[drift.DEFINITION_MISSING_CHECK])
    assert [(r.id, r.status) for r in failed] == [(drift.DEFINITION_MISSING_CHECK, "fail")]
    assert "ghost" in failed[0].summary and failed[0].hint


def test_get_app_adds_the_manifest_facts(api):
    body = api.client().get("/api/apps/web").json()
    assert (body["id"], body["name"], body["group"], body["requires"]) == (
        "web", "Web", "manage", ["base"],
    )
    assert body["installed"] is False and body["deployment"] is None
    assert body["containers"] == [] and body["last_job"] is None


def test_unknown_app_is_404_everywhere(api):
    c = api.client()
    assert c.get("/api/apps/nope").json()["code"] == "not_found"
    for tail in ("install/preview", "install", "remove/preview", "remove", "redeploy",
                 "restart", "start", "stop"):  # fmt: skip
        r = c.post(f"/api/apps/nope/{tail}")
        assert (r.status_code, r.json()["code"]) == (404, "not_found"), tail


def test_install_preview_lists_the_missing_requires_in_order(api):
    c = api.client()
    body = c.post("/api/apps/web/install/preview").json()
    assert {k: body[k] for k in ("app", "installed", "missing_requires", "order", "one_shot")} == {
        "app": "web", "installed": False, "missing_requires": ["base"], "order": ["base", "web"],
        "one_shot": [],
    }
    assert set(body) >= {"requires", "will_connect_to", "storage", "exposure", "auth"}
    install_rows(api, "base")
    assert c.post("/api/apps/web/install/preview").json()["missing_requires"] == []
    assert c.post("/api/apps/base/install/preview").json()["installed"] is True


def test_install_with_missing_requires_is_409_requires_missing(api):
    r = api.client().post("/api/apps/web/install")
    assert r.status_code == 409
    body = r.json()
    assert body["code"] == "requires_missing" and body["detail"] == {"missing": ["base"]}
    assert api.rt.runner.list() == []


def test_install_is_202_with_a_location_and_an_install_job(api):
    c = api.client()
    r = c.post("/api/apps/web/install", json={"with_requires": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    assert r.headers["location"] == f"/api/jobs/{job_id}"
    j = job(api, job_id)
    assert (j.kind, j.app_id, j.status, j.actor) == ("app.install", "web", "queued", "operator")
    r = c.post("/api/apps/base/install")  # no body: with_requires defaults to false
    assert r.status_code == 202


def test_a_one_shot_input_for_an_installed_app_is_409_and_not_stored(api):
    install_rows(api, "base")
    r = api.client().post("/api/apps/base/install", json={"secrets": {"claim": "synthetic-claim"}})
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert not api.rt.secrets.exists("base.claim")


def test_install_rejects_unknown_body_fields(api):
    r = api.client().post("/api/apps/base/install", json={"with_requires": True, "x": 1})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"


def test_remove_blocked_by_an_installed_dependent_is_409(api):
    install_rows(api, "base", "web")
    c = api.client()
    r = c.post("/api/apps/base/remove")
    assert r.status_code == 409
    assert r.json()["code"] == "has_dependents" and r.json()["detail"] == {"required_by": ["web"]}
    assert c.post("/api/apps/base/remove/preview").json()["required_by"] == ["web"]


def test_remove_is_202_with_a_remove_job(api):
    install_rows(api, "base", "web")
    r = api.client().post("/api/apps/web/remove")
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    assert r.headers["location"] == f"/api/jobs/{job_id}"
    assert job(api, job_id).kind == "app.remove"


def test_remove_preview_has_the_lines(api):
    body = api.client().post("/api/apps/solo/remove/preview").json()
    assert body["app"] == "solo" and body["required_by"] == []
    assert any(line.startswith("containers removed") for line in body["lines"])


@pytest.mark.parametrize("verb", ["redeploy", "restart", "start", "stop"])
def test_each_power_action_queues_its_job(api, verb):
    r = api.client().post(f"/api/apps/solo/{verb}")
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    assert r.headers["location"] == f"/api/jobs/{job_id}"
    j = job(api, job_id)
    assert (j.kind, j.app_id, j.actor) == (f"app.{verb}", "solo", "operator")


def test_list_apps_links_a_lan_app_has_a_port_and_no_url(api):
    install_rows(api, "base")  # the fixture installs as lan
    rows = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert rows["base"]["url"] is None and isinstance(rows["base"]["lan_port"], int)
    assert (rows["solo"]["url"], rows["solo"]["lan_port"]) == (None, None)  # not installed


# -- stop/restart preview the dependents and need a confirm --------------------------------------------


def put_link(api, consumer, provider):
    api.rt.db.connection().execute(
        "INSERT INTO links(consumer, capability, provider, mode, status) VALUES (?, 'indexer', ?, 'auto', 'ok')",
        (consumer, provider))  # fmt: skip


def queued(api):
    return [j.kind for j in api.rt.runner.list()]


@pytest.mark.parametrize("verb", ["stop", "restart"])
def test_stop_and_restart_with_a_link_consumer_are_409_until_confirmed(api, verb):
    install_rows(api, "solo", "web")
    put_link(api, "web", "solo")
    c = api.client()
    r = c.post(f"/api/apps/solo/{verb}")
    assert r.status_code == 409 and r.json()["code"] == "has_dependents"
    assert r.json()["detail"] == {"required_by": [], "linked_by": ["web"]}
    assert "web" in r.json()["message"] and queued(api) == []
    r = c.post(f"/api/apps/solo/{verb}?confirm=true")
    assert r.status_code == 202 and queued(api) == [f"app.{verb}"]


@pytest.mark.parametrize("verb", ["stop", "restart"])
def test_stop_and_restart_of_a_required_app_are_409(api, verb):
    install_rows(api, "base", "web")
    r = api.client().post(f"/api/apps/base/{verb}")
    assert r.status_code == 409 and r.json()["detail"]["required_by"] == ["web"]
    assert queued(api) == []


def test_dependents_preview_lists_required_and_linked(api):
    install_rows(api, "base", "web", "solo")
    put_link(api, "solo", "base")
    c = api.client()
    body = c.get("/api/apps/base/dependents").json()
    assert body == {"app": "base", "required_by": ["web"], "linked_by": ["solo"], "confirm_required": True}
    assert c.get("/api/apps/web/dependents").json()["confirm_required"] is False
    assert c.get("/api/apps/nope/dependents").status_code == 404


def test_an_inactive_link_is_not_a_dependent(api):
    install_rows(api, "solo", "web")
    put_link(api, "web", "solo")
    c = api.client()
    assert c.get("/api/apps/solo/dependents").json()["linked_by"] == ["web"]
    assert c.post("/api/apps/solo/stop").status_code == 409
    api.rt.db.connection().execute("UPDATE links SET mode = 'off', status = 'inactive'")
    body = c.get("/api/apps/solo/dependents").json()
    assert body["linked_by"] == [] and body["confirm_required"] is False
    assert c.post("/api/apps/solo/stop").status_code == 202


def test_a_link_to_an_app_that_is_not_installed_does_not_need_a_confirm(api):
    install_rows(api, "solo")
    put_link(api, "web", "solo")  # web is not installed
    assert api.client().get("/api/apps/solo/dependents").json()["confirm_required"] is False


@pytest.mark.parametrize("verb", ["stop", "restart"])
def test_an_app_with_no_dependents_needs_no_confirm(api, verb):
    install_rows(api, "web")
    assert api.client().post(f"/api/apps/web/{verb}").status_code == 202


@pytest.mark.parametrize("verb", ["start", "redeploy"])
def test_start_and_redeploy_are_unguarded(api, verb):
    install_rows(api, "base", "web")
    assert api.client().post(f"/api/apps/base/{verb}").status_code == 202


def test_list_apps_carries_the_store_badges(cli):
    api = make_api(cli, apps={"base": {}, "gpuapp": {"capabilities": ["gpu"], "install_note": "Needs 4 GiB of RAM."}})
    rows = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert rows["gpuapp"]["capabilities"] == ["gpu"]
    assert rows["gpuapp"]["install_note"] == "Needs 4 GiB of RAM."
    assert rows["base"]["capabilities"] == [] and rows["base"]["install_note"] is None


def test_a_running_app_with_an_unhealthy_container_is_flagged():
    from stackhull.lifecycle import status

    ok = {"Name": "a-main", "State": "running", "Health": "healthy"}
    sick = {"Name": "a-db", "State": "running", "Health": "unhealthy"}
    assert not status._sick([ok])
    assert status._sick([ok, sick])
    assert not status._sick([ok, sick], frozenset({"a-db"}))  # an essential: false sidecar is not judged
    assert not status._sick([{"Name": "a-db", "State": "exited", "Health": "unhealthy"}])
