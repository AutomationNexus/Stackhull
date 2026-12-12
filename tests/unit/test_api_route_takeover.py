"""The install API's take_over_route / import options, the preview's route_takeovers and the undo route."""

from __future__ import annotations

import pytest
from _api_helpers import make_api

from stackhull.lifecycle import app_import, external_routes

URL = "https://192.0.2.1:8443"


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli, apps={"web": {}})


def add_route(api, host="web"):
    external_routes.create_route(api.rt, host, URL, trigger=False)


def test_preview_lists_the_stored_routes_the_app_could_take(api):
    c = api.client()
    assert c.post("/api/apps/web/install/preview").json()["route_takeovers"] == []
    add_route(api)
    assert c.post("/api/apps/web/install/preview").json()["route_takeovers"] == ["web"]


def test_take_over_route_must_be_a_stored_route_the_app_serves(api):
    c = api.client()
    r = c.post("/api/apps/web/install", json={"take_over_route": "web"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"][-1] == "take_over_route"
    add_route(api, "other")
    assert c.post("/api/apps/web/install", json={"take_over_route": "other"}).status_code == 422


def test_take_over_route_is_queued_with_the_job_params(api):
    add_route(api)
    r = api.client().post("/api/apps/web/install", json={"take_over_route": "web"})
    assert r.status_code == 202


def test_import_must_name_a_tar_in_the_imports_dir(api):
    c = api.client()
    r = c.post("/api/apps/web/install", json={"import": "../x.tar"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"][-1] == "import"
    (app_import.imports_dir(api.rt.paths.root) / "a.tar").write_bytes(b"x")
    assert c.post("/api/apps/web/install", json={"import": "a.tar"}).status_code == 202


def test_undo_without_a_takeover_is_409(api):
    r = api.client().post("/api/apps/web/takeover/undo")
    assert r.status_code == 409 and "no route takeover" in r.json()["message"]


@pytest.mark.parametrize("bad", ["a\x00.tar", "a\nb.tar", "a\x7f.tar", "a\x85.tar"])
def test_a_control_character_in_import_is_422(api, bad):
    r = api.client().post("/api/apps/web/install", json={"import": bad})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"][-1] == "import"


def test_import_needs_recent_reauth_but_a_plain_install_does_not(api, monkeypatch):
    from stackhull.api import errors
    from stackhull.api.routers import apps

    def refuse(request):
        raise errors.ApiError(errors.ErrorCode.REAUTH_REQUIRED, "password confirmation required")

    monkeypatch.setattr(apps, "require_recent_reauth", refuse)
    (app_import.imports_dir(api.rt.paths.root) / "a.tar").write_bytes(b"x")
    c = api.client()
    r = c.post("/api/apps/web/install", json={"import": "a.tar"})
    assert r.status_code == 403 and r.json()["code"] == "reauth_required"
    assert c.post("/api/apps/web/install", json={}).status_code == 202


def test_take_over_route_accepts_the_full_name_routes_list_prints(api, monkeypatch):
    """``cs routes list`` shows ``<label>.<edge.domain>``; that form names the same route."""
    from stackhull.lifecycle import route_takeover

    monkeypatch.setattr(route_takeover, "_domain", lambda rt: "example.com")
    add_route(api)
    c = api.client()
    assert c.post("/api/apps/web/install", json={"take_over_route": "Web.example.com."}).status_code == 202


def test_normalize_host_strips_only_the_edge_domain(monkeypatch):
    from stackhull.lifecycle import route_takeover

    monkeypatch.setattr(route_takeover, "_domain", lambda rt: "example.com")
    assert route_takeover.normalize_host(None, "ccflare.example.com") == "ccflare"
    assert route_takeover.normalize_host(None, "ccflare") == "ccflare"
    assert route_takeover.normalize_host(None, "a.b.example.com") == "a.b.example.com"
    assert route_takeover.normalize_host(None, "ccflare.example.org") == "ccflare.example.org"
    monkeypatch.setattr(route_takeover, "_domain", lambda rt: "")
    assert route_takeover.normalize_host(None, "ccflare.example.com") == "ccflare.example.com"
