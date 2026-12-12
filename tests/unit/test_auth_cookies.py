"""Cookie attributes, the sso/admin split and CSRF."""

from __future__ import annotations

import pytest
from _api_helpers import BRIDGE, make_api
from _auth_helpers import PANEL, PASSWORD, PROXY, USER, Browser, cookies_of, setup_admin, trust_proxy

pytestmark = pytest.mark.usefixtures("cheap_hash")


@pytest.fixture
def api(cli):
    api = make_api(cli)
    setup_admin(api)
    return api


def _panel(api, monkeypatch, **headers):
    trust_proxy(monkeypatch)
    api.rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    return Browser(api, base=BRIDGE, peer=PROXY, headers={**PANEL, **headers})


def _login(b):
    return b.request("POST", "/api/auth/login", json={"username": USER, "password": PASSWORD})


def test_admin_cookie_host_only_samesite_strict(api, monkeypatch):
    for b in (Browser(api), _panel(api, monkeypatch)):  # plain-HTTP loopback, forwarded HTTPS
        jar = cookies_of(_login(b))
        for name in ("cs_admin", "cs_csrf"):
            assert jar[name]["domain"] == "" and jar[name]["samesite"].lower() == "strict"
            assert jar[name]["secure"]
        assert jar["cs_admin"]["httponly"] and not jar["cs_csrf"]["httponly"]


def test_sso_cookie_only_for_an_https_login_on_the_panel_host(api, monkeypatch):
    jar = cookies_of(_login(_panel(api, monkeypatch)))
    assert jar["cs_sso"]["domain"] == ".example.com" and jar["cs_sso"]["samesite"].lower() == "lax"
    assert jar["cs_sso"]["httponly"] and jar["cs_sso"]["secure"]
    assert "cs_sso" not in cookies_of(_login(Browser(api)))  # loopback, no HTTPS
    assert "cs_sso" not in cookies_of(_login(_panel(api, monkeypatch, host="other.example.com")))
    assert "cs_sso" not in cookies_of(_login(_panel(api, monkeypatch, **{"x-forwarded-proto": "http"})))


def test_sso_cookie_rejected_outside_verify(api, monkeypatch):
    b = _panel(api, monkeypatch)
    sso = cookies_of(_login(b))["cs_sso"].value
    only_sso = Browser(api, base=BRIDGE, peer=PROXY, headers={**PANEL, "cookie": f"cs_sso={sso}"})
    assert only_sso.get("/api/apps").status_code == 401
    assert only_sso.get("/api/auth/verify").status_code == 200


def test_admin_cookie_not_accepted_by_verify(api, monkeypatch):
    b = _panel(api, monkeypatch)
    admin = cookies_of(_login(b))["cs_admin"].value
    only_admin = Browser(api, base=BRIDGE, peer=PROXY, headers={**PANEL, "cookie": f"cs_admin={admin}"})
    assert only_admin.get("/api/auth/verify").status_code == 401


def test_mutation_without_csrf_header_rejected(api):
    a, other = Browser(api), Browser(api)
    _login(a), _login(other)
    for headers in ({"x-csrf-token": ""}, {"x-csrf-token": "wrong"}, {"x-csrf-token": other.cookies["cs_csrf"]}):
        r = a.post("/api/auth/logout", csrf=False, headers=headers)
        assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")
    # the cookie must match too: a right header with another session's cookie fails
    a.cookies["cs_csrf"] = other.cookies["cs_csrf"]
    assert a.post("/api/auth/logout", csrf=False, headers={"x-csrf-token": a.cookies["cs_csrf"]}).status_code == 403
    assert other.post("/api/auth/logout").status_code == 204
    # the local token needs no CSRF header, and reads never do
    assert api.client().post("/api/system/doctor").status_code != 403
    assert Browser(api).get("/api/auth/setup").status_code == 200


def test_cross_site_origin_refused_on_login_and_setup(api):
    b = Browser(api)
    for path, body in (("/api/auth/login", {"username": USER, "password": PASSWORD}),
                       ("/api/auth/setup", {"token": "x", "username": USER, "password": PASSWORD})):
        r = b.request("POST", path, json=body, headers={"origin": "https://evil.example.net"})
        assert r.status_code == 403
    r = b.request("POST", "/api/auth/login", json={"username": USER, "password": PASSWORD},
                  headers={"origin": "http://127.0.0.1:8800"})
    assert r.status_code == 200


def test_logout_clears_the_cookies(api):
    b = Browser(api)
    _login(b)
    r = b.post("/api/auth/logout")
    assert r.status_code == 204 and b.cookies == {}
    assert Browser(api).get("/api/auth/session").status_code == 401
