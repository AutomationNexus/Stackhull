"""The re-auth window for sensitive actions."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin
from fastapi import Depends

from stackhull.api.app import api_routes
from stackhull.api.auth import require_recent_reauth

pytestmark = pytest.mark.usefixtures("cheap_hash")
BAD = "wrong-password-123"


@pytest.fixture
def api(cli):
    api = make_api(cli)
    setup_admin(api)
    app = api.app  # a test-only sensitive route, placed ahead of the SPA mount
    app.add_api_route("/api/_probe", lambda: {"ok": True}, methods=["POST"],
                      dependencies=[Depends(require_recent_reauth)])
    app.router.routes.insert(0, app.router.routes.pop())
    return api


def test_sensitive_routes_require_recent_reauth(api, monkeypatch):
    # the route walk: a route is tagged sensitive exactly when it carries the dependency
    for route in api_routes():
        tagged = bool((route.openapi_extra or {}).get("x-sensitive"))
        carries = any(d.call is require_recent_reauth for d in route.dependant.dependencies)
        assert tagged == carries, route.path
    clock = freeze(monkeypatch)
    b = Browser(api)
    b.login()
    assert b.post("/api/_probe").status_code == 200  # a fresh login counts as a re-auth
    clock.advance(seconds=299)
    assert b.post("/api/_probe").status_code == 200
    clock.advance(seconds=2)
    r = b.post("/api/_probe")
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert b.get("/api/auth/session").json()["reauth_valid_until"] is None
    assert b.post("/api/auth/reauth", {"password": BAD}).status_code == 401
    assert b.post("/api/_probe").status_code == 403  # a failed re-auth opens nothing
    r = b.post("/api/auth/reauth", {"password": PASSWORD})
    assert r.status_code == 200 and b.get("/api/auth/session").json()["reauth_valid_until"] == r.json()["reauth_valid_until"]
    assert b.post("/api/_probe").status_code == 200
    clock.advance(seconds=301)
    assert b.post("/api/_probe").status_code == 403


def test_the_local_token_passes_a_sensitive_route(api):
    assert api.client().post("/api/_probe").status_code == 200
    assert api.client(token=False).post("/api/_probe").status_code == 401


def test_password_change_revokes_the_other_logins(api):
    a, other = Browser(api), Browser(api)
    a.login(), other.login()
    r = a.post("/api/auth/password", {"current_password": BAD, "new_password": "another-fake-password-2"})
    assert r.status_code == 401
    r = a.post("/api/auth/password", {"current_password": PASSWORD, "new_password": "another-fake-password-2"})
    assert r.status_code == 204
    assert a.get("/api/auth/session").status_code == 200
    assert other.get("/api/auth/session").status_code == 401
    assert Browser(api).login("another-fake-password-2").status_code == 200
    assert Browser(api).login(PASSWORD).status_code == 401


def test_the_vpn_verify_job_needs_a_recent_reauth_from_a_panel_session(api, monkeypatch):
    clock = freeze(monkeypatch)
    b = Browser(api)
    b.login()
    clock.advance(seconds=301)
    r = b.post("/api/vpn/verify")
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")  # the panel's client opens its dialog
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post("/api/vpn/verify").status_code == 202
    r = api.client().post("/api/vpn/verify")  # `cs vpn verify` (the local token) passes the gate
    assert r.status_code == 409 and r.json()["code"] != "reauth_required"  # the first verify is still queued
