"""WP-24 part b: the ``/api/updates`` routes and the update fields of ``/api/apps``."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin
from _lifecycle_helpers import write_app
from test_updates_check import NEW, OLD, deploy

from stackhull.core import activity
from stackhull.updates import check

ROUTES = [("GET", "/api/updates"), ("POST", "/api/updates/check"), ("PUT", "/api/updates/policy/a")]


@pytest.fixture
def api(cli, cheap_hash, tmp_path):
    root = tmp_path / "apps"
    write_app(root, "traefik")
    path = root / "traefik" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("group: manage", "group: builtin"), encoding="utf-8")
    api = make_api(cli, apps={"a": {}, "b": {}})
    deploy(api.rt, "a", {"main": ("example.test/a", "1", OLD)})
    return api


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def put_row(rt, app="a", container="main", **kw):
    row = {"app_id": app, "container": container, "image": "example.test/a", "tag": "1",
           "current_digest": OLD, "available_digest": None, "checked_at": "2026-01-01T00:00:00Z",
           "last_result": "up_to_date", "held_digest": None, "available_tag": None, "held_tag": None,
           **kw}  # fmt: skip
    with rt.db.transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO updates(app_id, container, image, tag, current_digest,"
                     " available_digest, checked_at, last_result, held_digest, available_tag, held_tag)"
                     " VALUES (:app_id, :container, :image, :tag, :current_digest, :available_digest,"
                     " :checked_at, :last_result, :held_digest, :available_tag, :held_tag)", row)


def test_list_has_the_row_fields_and_the_policy(api):
    put_row(api.rt, available_digest=NEW, last_result="available")
    put_row(api.rt, container="db", image="example.test/db", last_result="error:network")
    assert api.client().put("/api/updates/policy/a", json={"auto_update": False}).status_code == 200
    rows = api.client().get("/api/updates").json()
    assert [r["container"] for r in rows] == ["db", "main"]
    main = rows[1]
    assert main == {"app": "a", "container": "main", "image": "example.test/a", "tag": "1",
                    "current_digest": OLD, "available_digest": NEW, "checked_at": "2026-01-01T00:00:00Z",
                    "last_result": "available", "profile": "notify", "auto_update_app": False,
                    "auto_update_effective": False, "follows_release": False,
                    "quarantined_until": None, "held_digest": None, "current_tag": "1", "available_tag": None,
                    "available_version": None, "bump": None, "blocked_reason": None, "skipped_tag": None,
                    "held_tag": None, "tags_checked_at": None, "tags_error": None, "notice": None,
                    "release_notes_url": None, "notes_source": None, "risk": None, "ceiling": None,
                    "ceiling_exempt": None, "untested_tag": None, "untested_version": None,
                    "untested_bump": None, "untested_since": None, "above_ceiling": False, "sidecar": False}  # fmt: skip
    assert rows[0]["sidecar"] is True  # a container other than main is a helper of its app
    assert rows[0]["last_result"] == "error:network"  # one bad registry stays visible per row


def test_the_effective_toggle_follows_the_app_toggle(api):
    put_row(api.rt)
    assert api.client().put("/api/updates/policy/a", json={"auto_update": True}).status_code == 200
    row = api.client().get("/api/updates").json()[0]
    assert row["auto_update_app"] is True and row["auto_update_effective"] is True


def test_check_returns_202_and_coalesces(api):
    c = api.client()
    first = c.post("/api/updates/check", json={})
    again = c.post("/api/updates/check", json={"app": "a"})
    assert first.status_code == 202 and first.json()["job_id"] == again.json()["job_id"]
    assert first.headers["location"] == f"/api/jobs/{first.json()['job_id']}"
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [check.KIND]


def test_check_one_app_and_the_404s(api):
    c = api.client()
    assert c.post("/api/updates/check", json={"app": "a"}).status_code == 202
    assert c.post("/api/updates/check", json={"app": "nope"}).status_code == 404
    assert c.post("/api/updates/check", json={"app": "b"}).status_code == 404  # known, not installed
    assert c.post("/api/updates/check", json={"other": 1}).status_code == 422


def test_policy_writes_the_toggle_and_one_activity_row(api):
    r = api.client().put("/api/updates/policy/a", json={"auto_update": True})
    assert r.status_code == 200 and r.json() == {"app": "a", "auto_update": True, "profile": "safe"}
    assert api.rt.db.connection().execute("SELECT auto_update FROM apps WHERE id='a'").fetchone()[0] == 1
    rows = [x for x in activity.list_recent(api.rt.db, limit=50) if x.action == "updates.policy"]
    assert len(rows) == 1 and rows[0].target == "a" and rows[0].detail == {"profile": "safe"}
    api.client().put("/api/updates/policy/a", json={"auto_update": False})
    assert api.rt.db.connection().execute("SELECT auto_update FROM apps WHERE id='a'").fetchone()[0] == 0


def test_policy_for_traefik_is_409_and_unknown_is_404(api):
    c = api.client()
    r = c.put("/api/updates/policy/traefik", json={"auto_update": True})
    assert r.status_code == 409 and "Traefik follows the manager release" in r.json()["message"]
    assert c.put("/api/updates/policy/nope", json={"auto_update": True}).status_code == 404
    assert c.put("/api/updates/policy/b", json={"auto_update": True}).status_code == 404  # never installed
    assert c.put("/api/updates/policy/a", json={"auto_update": "maybe"}).status_code == 422


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[1:])
def test_a_mutation_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json={"auto_update": True})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_a_session_with_csrf_may_set_the_policy(browser):
    r = browser.request("PUT", "/api/updates/policy/a", json={"auto_update": True})
    assert r.status_code == 200


def test_a_held_offer_is_not_reported_as_available(api):
    put_row(api.rt, available_digest=NEW, held_digest=NEW, last_result="available")
    assert {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}["a"]["update_available"] is False
    put_row(api.rt, available_tag=NEW, held_tag=NEW, last_result="available")
    assert {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}["a"]["update_available"] is False


def test_the_apps_list_carries_update_available_and_source(api):
    apps = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert apps["a"]["update_available"] is False and apps["a"]["source"] == "bundled"
    put_row(api.rt, available_digest=NEW, last_result="available")
    assert {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}["a"]["update_available"] is True
    # an errored later check keeps the digest, so the badge stays (the pending-offer rule)
    put_row(api.rt, available_digest=NEW, last_result="error:network")
    assert {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}["a"]["update_available"] is True
    assert apps["b"]["update_available"] is False
