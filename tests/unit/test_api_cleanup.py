"""The image cleanup routes (admin, CSRF, host check, preview, apply)."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.core import activity
from stackhull.docker.controller import ImageSummary
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import cleanup, records

REPO = "example.com/a"
D0, D1, D2, D3 = ("sha256:" + c * 64 for c in "0123")
ROUTES = [("/api/system/cleanup/preview", {}), ("/api/system/cleanup/apply", {"preview_id": "x"})]


@pytest.fixture
def api(cli):
    api = make_api(cli, apps={"a": {}}, docker=FakeDocker())
    rt = api.rt
    records.upsert_app(rt.db, "a", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, "a", 1)
    for status, digest in (("superseded", D0), ("superseded", D1), ("active", D2)):
        records.insert_deployment(rt.db, "a", status=status, render_hash="h",
                                  image_refs={"main": {"repo": REPO, "tag": "1", "digest": digest}})  # fmt: skip
    for n, digest in (("old", D0), ("prev", D1), ("cur", D2)):
        rt.docker.add_image(n, ImageSummary(f"id-{n}", (), (f"{REPO}@{digest}",), "amd64", 10))
    rt.docker.add_image("old2", ImageSummary("id-old2", (), (f"{REPO}@{D3}",), "amd64", 25))
    return api


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


@pytest.mark.parametrize(("path", "body"), ROUTES)
def test_no_session_is_401(api, path, body):
    r = api.client(token=False).post(path, json=body)
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("path", "body"), ROUTES)
def test_a_session_without_csrf_is_403(browser, path, body):
    r = browser.post(path, body, csrf=False)
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_preview_lists_candidates_the_kept_images_and_the_left_alone_count(api):
    api.rt.docker.add_image("x", ImageSummary("id-x", ("docker.io/other/thing:1",), (), "amd64", 5))
    body = api.client().post("/api/system/cleanup/preview").json()
    assert set(body) == {"preview_id", "candidates", "kept_rollback", "left_alone", "expires_in"}
    assert [c["digest"] for c in body["candidates"]] == [D0, D3]
    assert set(body["candidates"][0]) == {"repo", "tag", "digest", "size", "reason"}
    assert body["kept_rollback"] == [{"app": "a", "digests": [D1, D2]}]  # newest superseded + active
    assert body["left_alone"] == 1 and body["expires_in"] == 600


def test_apply_returns_the_job_id_and_the_job_removes_the_previewed_images(api):
    c = api.client()
    pid = c.post("/api/system/cleanup/preview").json()["preview_id"]
    r = c.post("/api/system/cleanup/apply", json={"preview_id": pid})
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    assert api.rt.runner.cancel(r.json()["job_id"])  # nothing works the queue here: run it inline instead
    job = api.rt.runner.run_inline(cleanup.KIND, {"preview_id": pid}, actor="operator")
    assert job.status == "succeeded"
    assert [a.detail["deleted"] for a in activity.list_recent(api.rt.db, action=cleanup.KIND)] == [2]
    assert {i.id for i in api.rt.docker.list_images()} == {"id-prev", "id-cur"}


def test_an_unknown_or_expired_preview_is_404_not_found(api):
    now = [50.0]
    api.rt.cleanup_previews = cleanup.PreviewStore(lambda: now[0])
    c = api.client()
    assert c.post("/api/system/cleanup/apply", json={"preview_id": "nope"}).status_code == 404
    pid = c.post("/api/system/cleanup/preview").json()["preview_id"]
    now[0] += cleanup.PREVIEW_TTL
    r = c.post("/api/system/cleanup/apply", json={"preview_id": pid})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    assert not [x for x in api.rt.docker.calls if x.method == "remove_image"]


def test_apply_refuses_extra_fields_and_a_missing_id(api):
    c = api.client()
    assert c.post("/api/system/cleanup/apply", json={}).status_code == 422
    assert c.post("/api/system/cleanup/apply", json={"preview_id": "x", "force": True}).status_code == 422
