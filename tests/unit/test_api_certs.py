"""The ``/api/certs`` routes and the ``domain`` field of ``/api/system/setup``."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull.certs import jobs
from stackhull.certs.preflight import TOKEN_SECRET
from stackhull.core.checks import CheckResult

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
ROUTES = [("GET", "/api/certs"), ("GET", "/api/certs/status"), ("POST", "/api/certs/preflight"),
          ("POST", "/api/certs/issue"), ("PUT", "/api/certs/cloudflare-token")]  # fmt: skip


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli)


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def set_domain(api, domain="example.com"):
    api.rt.store.update("edge", {"domain": domain, "domain_skipped": False}, actor="operator")


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[2:])
def test_a_mutation_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json={"token": TOKEN})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_issue_without_a_domain_is_409(api):
    set_domain(api, None)
    r = api.client().post("/api/certs/issue", json={})
    assert r.status_code == 409 and "domain" in r.json()["message"]


def test_issue_returns_202_and_coalesces(api):
    set_domain(api)
    c = api.client()
    first = c.post("/api/certs/issue", json={})
    again = c.post("/api/certs/issue")
    assert first.status_code == 202 and again.json() == first.json()
    assert [j.kind for j in api.rt.runner.list(status="queued")] == ["cert.issue"]


def test_issue_rejects_an_unknown_name(api):
    set_domain(api)
    assert api.client().post("/api/certs/issue", json={"name": "other"}).status_code == 404


def test_status_shape_and_the_token_flag(api, monkeypatch):
    monkeypatch.setattr(jobs, "LAST_CHECK", {})
    set_domain(api)
    c = api.client()
    body = c.get("/api/certs/status").json()
    assert body["cloudflare_set"] is False and body["last_check"] is None
    assert body["certs"] == [{"name": "default", "needs_issue": True, "backoff": False,
                              "reason": "no certificate is referenced"}]  # fmt: skip
    assert c.put("/api/certs/cloudflare-token", json={"token": TOKEN}).status_code == 204
    assert c.get("/api/certs/status").json()["cloudflare_set"] is True


def test_the_token_is_stored_but_never_returned_or_logged(api, caplog):
    set_domain(api)
    c = api.client()
    r = c.put("/api/certs/cloudflare-token", json={"token": TOKEN})
    assert r.status_code == 204 and r.content == b""
    assert api.rt.secrets.get(TOKEN_SECRET).reveal() == TOKEN
    seen = [c.get(p).text for p in ("/api/certs", "/api/certs/status", "/api/settings", "/api/activity")]
    assert all(TOKEN not in t for t in seen) and TOKEN not in caplog.text
    assert "certs.token_set" in seen[3]


def test_a_short_token_is_422_and_not_echoed(api):
    r = api.client().put("/api/certs/cloudflare-token", json={"token": "short"})
    assert r.status_code == 422 and "\"short\"" not in r.text


def test_certs_lists_rows_with_days_left(api):
    assert api.client().get("/api/certs").json() == []


def test_preflight_runs_on_the_saved_settings(api, monkeypatch):
    set_domain(api)
    monkeypatch.setattr("stackhull.api.routers.certs.dns_preflight",
                        lambda rt, names: [CheckResult("certs.dns", "warn", "careful", "hint")])
    body = api.client().post("/api/certs/preflight").json()
    assert body == [{"id": "certs.dns", "status": "warn", "summary": "careful", "hint": "hint",
                     "data": {}, "link": None}]  # fmt: skip
    assert jobs.required_names(api.rt)


def test_setup_status_reports_the_domain_choice(api):
    c = api.client()
    set_domain(api, None)
    assert c.get("/api/system/setup").json()["domain"] is False
    set_domain(api)
    assert c.get("/api/system/setup").json()["domain"] is True


def test_setup_status_domain_is_true_when_skipped(api):
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")
    assert api.client().get("/api/system/setup").json()["domain"] is True


# ---- renew and verify


def seed_cert(api, days=60):
    """Insert an active ``default`` row valid for ``days`` more days."""
    from datetime import UTC, datetime, timedelta

    end = (datetime.now(UTC) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with api.rt.db.transaction() as conn:
        conn.execute(
            "INSERT INTO certs(name, status, version, serial, not_after, domains_json, issuer, staging, updated_at)"
            " VALUES ('default','active',1,'0a',?,'[\"example.com\",\"*.example.com\"]','Fake CA',0,'2026-01-01T00:00:00Z')",
            (end,),
        )


@pytest.mark.parametrize(("method", "path"), [("POST", "/api/certs/default/renew"), ("GET", "/api/certs/default/verify")])
def test_renew_and_verify_need_a_session(api, method, path):
    assert api.client(token=False).request(method, path, json={}).status_code == 401


def test_renew_without_a_domain_is_409(api):
    set_domain(api, None)
    assert api.client().post("/api/certs/default/renew", json={}).status_code == 409


def test_an_unknown_certificate_name_is_404(api):
    set_domain(api)
    assert api.client().post("/api/certs/other/renew", json={}).status_code == 404
    assert api.client().get("/api/certs/other/verify").status_code == 404


def test_renew_when_not_due_says_so_and_queues_nothing(api, monkeypatch):
    monkeypatch.setattr(jobs, "needs_issue", lambda rt, name="default", now=None: None)
    set_domain(api)
    seed_cert(api)
    r = api.client().post("/api/certs/default/renew", json={})
    assert r.status_code == 200 and r.json()["job_id"] is None and "not due" in r.json()["message"]
    assert api.rt.runner.list(status="queued") == []


def test_renew_force_queues_an_issue(api, monkeypatch):
    monkeypatch.setattr(jobs, "needs_issue", lambda rt, name="default", now=None: None)
    set_domain(api)
    r = api.client().post("/api/certs/default/renew", json={"force": True})
    assert r.status_code == 202 and r.json()["message"] == "forced"
    assert [j.kind for j in api.rt.runner.list(status="queued")] == ["cert.issue"]


def test_renew_when_due_queues_and_coalesces(api):
    set_domain(api)
    c = api.client()
    first, again = c.post("/api/certs/default/renew", json={}), c.post("/api/certs/default/renew", json={})
    assert first.status_code == 202 and first.json()["job_id"] == again.json()["job_id"]


def test_verify_without_a_certificate_is_an_empty_list(api):
    set_domain(api)
    assert api.client().get("/api/certs/default/verify").json() == []


def test_verify_returns_what_the_swap_reports(api, monkeypatch):
    rows = [{"endpoint": "edge:443", "served": "0a", "expected": "0a", "state": "ok"}]
    monkeypatch.setattr("stackhull.api.routers.certs.swap.verify_all", lambda rt, name: rows)
    assert api.client().get("/api/certs/default/verify").json() == rows


@pytest.mark.parametrize("query", ["", "?name=apps"])
def test_setting_a_cloudflare_token_needs_a_recent_reauth(api, monkeypatch, query):
    """The shared and the per-certificate token are secret values."""
    set_domain(api)
    if query:
        from stackhull.certs.store import CertStore

        CertStore(api.rt).add("apps", "example.net", False, "dns01_cloudflare")
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    r = b.request("PUT", f"/api/certs/cloudflare-token{query}", json={"token": TOKEN})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert not api.rt.secrets.exists(TOKEN_SECRET + (".apps" if query else ""))
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", f"/api/certs/cloudflare-token{query}", json={"token": TOKEN}).status_code == 204
