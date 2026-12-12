"""The multi-certificate API, the per-cert token, the assignment routes and the
``cert_domain`` wiring into the edge."""

from __future__ import annotations

import yaml
import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, freeze, setup_admin
from _cert_helpers import add_app

from stackhull.certs.preflight import TOKEN_SECRET
from stackhull.certs.store import CertStore
from stackhull.core.checks import CheckResult
from stackhull.lifecycle import edge
from stackhull.render.traefik import AppEdge, render_edge

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
MANAGER = ("172.30.0.1", 8800)


@pytest.fixture
def api(cli):
    api = make_api(cli, apps={"web": {}, "web2": {}, "stalwart": {}})
    api.rt.store.update("certs", {"challenge": "http01", "email": "ops@example.com",
                                  "consumers": ["stalwart"]}, actor="operator")  # fmt: skip
    for app_id in ("web", "web2"):
        add_app(api.rt, app_id)
    return api


def create(api, name="apps", base="apps.example.com", wildcard=False, challenge=None):
    body = {"name": name, "base_domain": base, "wildcard": wildcard}
    if challenge:
        body["challenge"] = challenge
    return api.client().post("/api/certs", json=body)


def set_domain(api, domain="example.com"):
    api.rt.store.update("edge", {"domain": domain, "domain_skipped": False}, actor="operator")


def edges(api):
    return {e.manifest.id: e for e in edge.edge_apps(api.rt)}


# --------------------------------------------------------------- POST /api/certs


def test_create_a_pending_named_certificate(api):
    r = create(api)
    assert r.status_code == 201, r.text
    row = r.json()
    assert (row["name"], row["base_domain"], row["wildcard"], row["status"]) == (
        "apps", "apps.example.com", False, "pending")
    assert "provider_ref" not in row  # the secret name is never in CertOut
    listed = api.client().get("/api/certs").json()
    assert [(c["name"], c["base_domain"]) for c in listed] == [("apps", "apps.example.com")]


def test_default_and_a_bad_name_are_refused_by_the_store(api):
    r = create(api, "default", "other.example.com")
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "default is reserved" in r.json()["message"]  # the store's own message
    r = create(api, "Bad_Name", "other.example.com")
    assert r.status_code == 422 and "lower-case name" in r.json()["message"]


def test_a_duplicate_and_a_wildcard_on_http01_are_refused(api):
    assert create(api).status_code == 201
    r = create(api)
    assert r.status_code == 422 and "already exists" in r.json()["message"]
    r = create(api, "wild", "wild.example.com", wildcard=True)
    assert r.status_code == 422 and "dns01_cloudflare" in r.json()["message"]


def test_create_needs_a_recent_reauth(api, cheap_hash, monkeypatch):
    setup_admin(api)
    clock = freeze(monkeypatch)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.post("/api/certs", {"name": "apps", "base_domain": "apps.example.com"}).status_code == 201
    clock.advance(seconds=301)
    r = b.post("/api/certs", {"name": "more", "base_domain": "more.example.com"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")


# --------------------------------------------------------------- DELETE /api/certs/{name}


def test_delete_refuses_default_and_an_assigned_certificate(api):
    assert create(api).status_code == 201
    assert api.client().put("/api/certs/assignments/web", json={"name": "apps"}).status_code == 204
    r = api.client().delete("/api/certs/apps")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert "still assigned" in r.json()["message"]
    r = api.client().delete("/api/certs/default")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert "reserved" in r.json()["message"]


def test_delete_an_unknown_certificate_is_404(api):
    r = api.client().delete("/api/certs/ghost")
    assert (r.status_code, r.json()["code"]) == (404, "not_found")


def test_delete_removes_the_row_and_uses_the_existing_edge_apply(api, monkeypatch):
    calls = []
    monkeypatch.setattr(edge, "trigger_apply", calls.append)
    assert create(api).status_code == 201
    assert api.client().delete("/api/certs/apps").status_code == 204
    assert CertStore(api.rt).row("apps") is None
    assert calls == [api.rt]
    assert "cert.remove" in api.client().get("/api/activity").text


# --------------------------------------------------------------- the assignment routes


def test_assignments_list_every_installed_domain_app_with_its_cert(api):
    assert create(api).status_code == 201
    assert api.client().put("/api/certs/assignments/web2", json={"name": "apps"}).status_code == 204
    body = api.client().get("/api/certs/assignments").json()
    assert body == [
        {"app": "web", "url": "https://web.example.com", "cert": "default"},
        {"app": "web2", "url": "https://web2.apps.example.com", "cert": "apps"},
    ]


def test_a_dangling_assignment_is_listed_on_default_as_the_edge_serves_it(api):
    # pairs with test_a_damaged_assignment_degrades_to_the_fallback: the edge serves this app on
    # edge.domain, so the table must not claim it is unlisted (which would read as not exposed)
    with api.rt.db.transaction() as conn:
        conn.execute("INSERT INTO cert_assignments(app_id, cert_name, updated_at)"
                     " VALUES ('web','ghost','2026-01-01T00:00:00Z')")
    assert edges(api)["web"].cert_domain is None
    body = api.client().get("/api/certs/assignments").json()
    assert body == [
        {"app": "web", "url": "https://web.example.com", "cert": "default"},
        {"app": "web2", "url": "https://web2.example.com", "cert": "default"},
    ]


def test_an_assignment_refuses_overlap_with_the_store_message(api):
    # a wildcard certificate first, then a same-base certificate, then the app that wildcard covers
    assert create(api, "wild", "wild.example.com", wildcard=True,
                  challenge="dns01_cloudflare").status_code == 201
    assert create(api, "plain", "wild.example.com").status_code == 201
    r = api.client().put("/api/certs/assignments/web", json={"name": "plain"})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "overlaps" in r.json()["message"] and "wild" in r.json()["message"]
    assert CertStore(api.rt).assigned("web") == "default"  # no row was written


def test_a_consumer_cannot_be_assigned_a_named_certificate(api):
    add_app(api.rt, "stalwart")
    assert create(api).status_code == 201
    r = api.client().put("/api/certs/assignments/stalwart", json={"name": "apps"})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "certificate consumer" in r.json()["message"]


def test_assigning_default_without_an_edge_domain_is_a_validation_error(api):
    set_domain(api, None)
    r = api.client().put("/api/certs/assignments/web", json={"name": "default"})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "no base domain" in r.json()["message"]


def test_an_unknown_app_and_an_unknown_certificate_are_refused(api):
    assert api.client().put("/api/certs/assignments/ghost", json={"name": "default"}).status_code == 404
    r = api.client().put("/api/certs/assignments/web", json={"name": "ghost"})
    assert r.status_code == 422 and "does not exist" in r.json()["message"]


def test_assignment_writes_activity_and_needs_csrf(api, cheap_hash):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert create(api).status_code == 201
    assert b.request("PUT", "/api/certs/assignments/web", json={"name": "apps"}, csrf=False).status_code == 403
    assert b.request("PUT", "/api/certs/assignments/web", json={"name": "apps"}).status_code == 204
    assert "cert.assign" in b.get("/api/activity").text


# --------------------------------------------------------------- the per-certificate token


def test_a_per_cert_token_is_stored_under_its_own_secret_and_never_returned(api, caplog):
    assert create(api).status_code == 201
    c = api.client()
    r = c.put("/api/certs/cloudflare-token?name=apps", json={"token": TOKEN})
    assert r.status_code == 204 and r.content == b""
    secret = f"{TOKEN_SECRET}.apps"
    assert api.rt.secrets.get(secret).reveal() == TOKEN
    assert CertStore(api.rt).row("apps")["provider_ref"] == secret
    seen = [c.get(p).text for p in ("/api/certs", "/api/certs/status", "/api/certs/assignments",
                                    "/api/settings", "/api/activity")]
    assert all(TOKEN not in t for t in seen) and TOKEN not in caplog.text
    assert "certs.token_set" in seen[-1] and secret not in seen[-1]


def test_the_default_token_is_unchanged_and_a_bad_name_is_refused(api):
    c = api.client()
    assert c.put("/api/certs/cloudflare-token", json={"token": TOKEN}).status_code == 204
    assert api.rt.secrets.get(TOKEN_SECRET).reveal() == TOKEN
    assert c.put("/api/certs/cloudflare-token?name=default", json={"token": TOKEN}).status_code == 422
    assert c.put("/api/certs/cloudflare-token?name=ghost", json={"token": TOKEN}).status_code == 404


# --------------------------------------------------------------- the widened routes


def test_an_existing_name_works_on_issue_renew_preflight_and_verify(api, monkeypatch):
    assert create(api).status_code == 201
    c = api.client()
    assert c.post("/api/certs/issue", json={"name": "apps"}).status_code == 202
    assert c.post("/api/certs/apps/renew", json={}).status_code == 202  # no names, so it is due
    assert c.get("/api/certs/apps/verify").json() == []
    names = []
    monkeypatch.setattr("stackhull.api.routers.certs.dns_preflight",
                        lambda rt, got: names.append(got) or [CheckResult("certs.dns", "ok", "fine")])
    assert c.post("/api/certs/preflight?name=apps").status_code == 200
    assert names == [()]


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/api/certs/issue"), ("POST", "/api/certs/ghost/renew"),
    ("GET", "/api/certs/ghost/verify"), ("POST", "/api/certs/preflight?name=ghost")])  # fmt: skip
def test_an_unknown_name_is_404_on_every_widened_route(api, method, path):
    r = api.client().request(method, path, json={"name": "ghost"} if method == "POST" else None)
    assert (r.status_code, r.json()["code"]) == (404, "not_found")


# --------------------------------------------------------------- the edge wiring


def test_an_assigned_app_renders_on_its_certificate_domain(api):
    assert create(api).status_code == 201
    assert api.client().put("/api/certs/assignments/web", json={"name": "apps"}).status_code == 204
    found = edges(api)
    assert found["web"].cert_domain == "apps.example.com"
    assert found["web2"].cert_domain is None
    files = render_edge(api.rt.settings, list(found.values()), MANAGER).files
    doc = yaml.safe_load({k.removeprefix("dynamic/"): v for k, v in files.items()}["web.yml"])
    assert doc["http"]["routers"]["app-web"]["rule"] == "Host(`web.apps.example.com`)"


def test_an_app_on_default_renders_byte_identically(api):
    found = list(edges(api).values())
    without = [AppEdge(e.manifest, e.exposure, e.auth_mode) for e in found]
    after = render_edge(api.rt.settings, found, MANAGER).files
    before = render_edge(api.rt.settings, without, MANAGER).files
    assert all(e.cert_domain is None for e in found)
    assert after == before


def test_a_damaged_assignment_degrades_to_the_fallback(api, caplog):
    with api.rt.db.transaction() as conn:
        conn.execute("INSERT INTO cert_assignments(app_id, cert_name, updated_at)"
                     " VALUES ('web','ghost','2026-01-01T00:00:00Z')")
    with caplog.at_level("WARNING"):
        found = edges(api)
    assert found["web"].cert_domain is None
    assert "certificate ghost has no base domain" in caplog.text
    files = render_edge(api.rt.settings, list(found.values()), MANAGER).files
    doc = yaml.safe_load({k.removeprefix("dynamic/"): v for k, v in files.items()}["web.yml"])
    assert doc["http"]["routers"]["app-web"]["rule"] == "Host(`web.example.com`)"


def test_a_missing_assignment_table_degrades_to_the_fallback(api, caplog):
    with api.rt.db.transaction() as conn:
        conn.execute("DROP TABLE cert_assignments")
    with caplog.at_level("WARNING"):
        found = edges(api)
    assert all(e.cert_domain is None for e in found.values())
    assert "assignment unreadable" in caplog.text
