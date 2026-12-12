"""``GET`` and ``PUT /api/apps/{id}/exposure`` (re-auth, the policy's 422s, the 261g acknowledgement, one job)."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, freeze, setup_admin

from stackhull.apps.registry import Registry
from stackhull.lifecycle import records


@pytest.fixture
def api(cli, cheap_hash):
    """The API on the bundled catalog; the shared test settings carry a domain."""
    built = make_api(cli, apps={})
    built.rt.registry = Registry.load()
    return built


def path(app_id):
    return f"/api/apps/{app_id}/exposure"


def put(api, app_id, body, **kw):
    return api.client(**kw).put(path(app_id), json=body)


def install(api, app_id, exposure, auth=None):
    m = api.rt.registry.get(app_id)
    records.upsert_app(api.rt.db, app_id, options={}, exposure=exposure, auth_mode=auth or m.auth.default)
    records.mark_installed(api.rt.db, app_id, 1)


def queued(api):
    q = "SELECT kind, app_id, actor, status, params_json FROM jobs ORDER BY id"
    return [{**dict(r), "params": json.loads(r["params_json"])} for r in api.rt.db.connection().execute(q)]


def errors(r):
    return {e["loc"][0]: e["msg"] for e in r.json()["detail"]["errors"]}


# -- auth ---------------------------------------------------------------------------------------


def test_no_token_session_csrf_or_fresh_reauth_is_refused(api, monkeypatch):
    install(api, "sonarr", "domain")
    assert put(api, "sonarr", {"exposure": "lan"}, token=False).status_code == 401
    assert api.client(token=False).get(path("sonarr")).status_code == 401
    setup_admin(api)
    clock = freeze(monkeypatch)
    b = Browser(api)
    b.login()
    r = b.request("PUT", path("sonarr"), csrf=False, json={"exposure": "lan"})
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")
    clock.advance(seconds=400)
    r = b.request("PUT", path("sonarr"), json={"exposure": "lan"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert b.request("GET", path("sonarr")).status_code == 200  # reading it is not sensitive
    assert queued(api) == []


def test_the_route_is_sensitive_and_answers_202(api):
    spec = api.app.openapi()
    put_op = spec["paths"][path("{app_id}")]["put"]
    assert put_op["x-sensitive"] is True and "202" in put_op["responses"]
    assert "x-sensitive" not in spec["paths"][path("{app_id}")]["get"]


# -- the view -----------------------------------------------------------------------------------


def test_the_view_says_where_the_app_is_and_what_each_move_would_do(api):
    install(api, "sonarr", "domain")
    r = api.client().get(path("sonarr"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["app"], body["exposure"], body["domain"]) == ("sonarr", "domain", True)
    assert [o["exposure"] for o in body["options"]] == ["internal", "lan", "domain"]
    by = {o["exposure"]: o for o in body["options"]}
    assert by["domain"]["current"] and by["domain"]["url"] == "https://sonarr.example.com"
    assert (by["lan"]["signin"], by["lan"]["auth_mode"], by["lan"]["lan_port"]) == ("own", "app", 8989)
    assert by["lan"]["refusal"] is None and by["lan"]["risks"] == []


def test_the_view_has_the_refusal_code_and_the_risk_sentences(api):
    install(api, "heimdall", "domain")
    body = api.client().get(path("heimdall")).json()
    # heimdall has no login of its own, so its manifest no longer allows a LAN port at all
    assert [o["exposure"] for o in body["options"]] == ["internal", "domain"]
    assert {o["exposure"]: o for o in body["options"]}["domain"]["signin"] == "cs"
    install(api, "seerr", "internal", auth="app")
    seerr = {o["exposure"]: o for o in api.client().get(path("seerr")).json()["options"]}
    assert seerr["domain"]["risks"] == ["first_visitor_admin"]
    assert "Anyone on the internet" in seerr["domain"]["messages"]["first_visitor_admin"]


def test_the_view_of_an_unknown_or_not_installed_app_is_refused(api):
    assert api.client().get(path("nope")).status_code == 404
    assert api.client().get(path("sonarr")).status_code == 409


# -- the move -----------------------------------------------------------------------------------


def test_a_valid_move_is_202_with_a_location_and_one_job(api):
    install(api, "sonarr", "domain")
    r = put(api, "sonarr", {"exposure": "lan"})
    assert r.status_code == 202, r.text
    job_id = r.json()["job_id"]
    assert r.headers["location"] == f"/api/jobs/{job_id}"
    assert [(j["kind"], j["app_id"], j["actor"], j["params"]) for j in queued(api)] == [
        ("edge.set_app", "sonarr", "operator", {"app": "sonarr", "exposure": "lan", "acknowledge": []})]
    assert records.get_app(api.rt.db, "sonarr").exposure == "domain"  # the job moves it, not the route


@pytest.mark.parametrize(("app_id", "src", "dst", "needle"), [
    ("heimdall", "domain", "lan", "is not allowed (allowed: internal, domain)"),  # the list refuses first
    ("prometheus", "internal", "lan", "is not allowed"),
    ("sonarr", "domain", "nowhere", "is not allowed"),
    ("sonarr", "domain", "domain", "is already on domain"),
])
def test_a_move_the_policy_refuses_is_a_422_on_exposure_and_queues_nothing(api, app_id, src, dst, needle):
    install(api, app_id, src)
    r = put(api, app_id, {"exposure": dst, "acknowledge": [app_id]})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert needle in errors(r)["exposure"]
    assert queued(api) == []


def test_the_domain_needs_a_domain(api):
    install(api, "prometheus", "internal")
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")
    r = put(api, "prometheus", {"exposure": "domain"})
    assert r.status_code == 422 and "needs a domain" in errors(r)["exposure"]
    assert queued(api) == []


def test_a_risky_landing_needs_the_acknowledgement_of_that_app(api):
    install(api, "seerr", "internal", auth="app")
    r = put(api, "seerr", {"exposure": "domain"})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    detail = r.json()["detail"]
    assert detail["apps"] == ["seerr"] and detail["risks"] == {"seerr": ["first_visitor_admin"]}
    assert "Anyone on the internet" in detail["messages"]["seerr"]["first_visitor_admin"]
    assert put(api, "seerr", {"exposure": "domain", "acknowledge": ["sonarr"]}).status_code == 422
    assert queued(api) == []
    r = put(api, "seerr", {"exposure": "domain", "acknowledge": ["seerr"]})
    assert r.status_code == 202
    assert queued(api)[0]["params"] == {"app": "seerr", "exposure": "domain", "acknowledge": ["seerr"]}


def test_an_acknowledgement_for_a_move_with_no_risk_is_ignored(api):
    install(api, "sonarr", "domain")
    assert put(api, "sonarr", {"exposure": "internal", "acknowledge": ["sonarr"]}).status_code == 202


def test_a_move_to_internal_that_closes_host_ports_needs_the_acknowledgement(api):
    """Plex publishes 64209 on a LAN port; an internal landing closes it, so the route asks first."""
    install(api, "plex", "lan")
    r = put(api, "plex", {"exposure": "internal"})
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    detail = r.json()["detail"]
    assert detail["apps"] == ["plex"] and detail["risks"] == {"plex": ["internal_ports_closed"]}
    assert "64209/tcp" in detail["messages"]["plex"]["internal_ports_closed"]
    assert queued(api) == []
    r = put(api, "plex", {"exposure": "internal", "acknowledge": ["plex"]})
    assert r.status_code == 202, r.text
    assert queued(api)[0]["params"] == {"app": "plex", "exposure": "internal", "acknowledge": ["plex"]}


def test_the_body_is_strict(api):
    install(api, "sonarr", "domain")
    for body in ({}, {"exposure": ""}, {"exposure": "lan", "auth": "app"}, {"exposure": "lan", "acknowledge": "sonarr"}):
        assert put(api, "sonarr", body).status_code == 422, body
    assert queued(api) == []


def test_an_unknown_or_not_installed_app_is_refused(api):
    assert put(api, "nope", {"exposure": "lan"}).status_code == 404
    assert put(api, "sonarr", {"exposure": "lan"}).status_code == 409
    assert queued(api) == []
