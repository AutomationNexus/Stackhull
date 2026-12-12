"""Only the allowlisted routes skip auth; the local token's rules."""

from __future__ import annotations

import re

from _api_helpers import BRIDGE, make_api
from fastapi.testclient import TestClient

from stackhull.api.app import api_routes, create_app
from stackhull.api.deps import PUBLIC_ROUTES

# Hardcoded on purpose (not PUBLIC_ROUTES): adding a public route must change this test.
VERIFY_LIKE = {("GET", "/api/auth/verify")}
EXPECTED_PUBLIC = {
    ("GET", "/api/health"),
    ("GET", "/api/health/ready"),  # a public route; the detail is for loopback, token and session callers (401 otherwise)
    ("GET", "/api/auth/setup"),
    ("POST", "/api/auth/setup"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/login/totp"),  # public route, but it needs the challenge cookie
    ("GET", "/api/auth/verify"),
    ("GET", "/.well-known/acme-challenge/{token}"),  # the last allowlist entry
}


def test_only_allowlisted_routes_skip_auth(cli):
    api = make_api(cli)
    client = api.client(token=False)
    open_routes = set()
    for route in api_routes():
        path = re.sub(r"\{[^}]+\}", "x", route.path)
        for method in route.methods - {"HEAD", "OPTIONS"}:
            r = client.request(method, path)
            if r.status_code != 401:
                open_routes.add((method, route.path))
            else:
                assert r.json()["code"] == "unauthorized"
    # verify is public by design but answers 401 without a valid cs_sso, so the probe above
    # cannot tell it from a protected route; test_auth_cookies proves cs_sso alone gets 200.
    open_routes |= {key for key in VERIFY_LIKE if key in PUBLIC_ROUTES}
    assert open_routes == EXPECTED_PUBLIC


def test_the_matrix_sees_the_part_a_routes():
    # The matrix above walks api_routes(); a route it lists but the app lacks answers 404 there.
    paths = {r.path for r in api_routes()}
    assert {"/api/health", "/api/system/info", "/api/system/doctor", "/api/activity"} <= paths
    assert {"/api/migrate/dry-run", "/api/migrate/dry-run/latest", "/api/migrate/dry-run/{report_id}",
            "/api/migrate/v1"} <= paths  # admin-session only, none of them public
    assert {"/api/network/addresses", "/api/network/ports", "/api/network/ports/check",
            "/api/apps/{app_id}/options/network", "/api/apps/{app_id}/options/network/preview",
            } <= paths  # admin-session only, none of them public
    assert {"/api/certs", "/api/certs/{name}", "/api/certs/assignments",
            "/api/certs/assignments/{app}"} <= paths  # named certificates, none public


def test_docs_are_not_exposed(cli):
    client = make_api(cli).client(token=False)
    for path in ("/docs", "/redoc", "/openapi.json"):
        r = client.get(path)
        assert r.status_code == 404 or r.headers["content-type"].startswith("text/html"), path
        assert "openapi" not in r.text[:300].lower()


def test_local_token_works_on_loopback(cli):
    assert make_api(cli).client().get("/api/system/info").status_code == 200


def test_wrong_or_missing_token_is_401_without_a_reason(cli):
    api = make_api(cli)
    for token in ("wrong-token", False):
        r = api.client(token=token).get("/api/system/info")
        assert r.status_code == 401
        assert r.json() == {
            "code": "unauthorized", "message": "authentication required", "detail": None,
        }


def test_same_token_on_the_bridge_listener_is_401(cli):
    api = make_api(cli)
    assert api.client(base=BRIDGE).get("/api/system/info").status_code == 401


def test_same_token_from_a_non_loopback_peer_is_401(cli):
    api = make_api(cli)
    assert api.client(peer=("192.168.1.9", 40000)).get("/api/system/info").status_code == 401


def test_a_changed_token_file_is_re_read(cli):
    api = make_api(cli)
    assert api.client().get("/api/system/info").status_code == 200
    new = "a-new-secret-value-1234567890"
    path = api.rt.paths.root / "local-token"
    path.write_text(new + "\n", encoding="utf-8")
    assert api.client().get("/api/system/info").status_code == 401
    assert api.client(token=new).get("/api/system/info").status_code == 200


def test_health_is_public_on_both_listeners(cli):
    api = make_api(cli)
    assert api.client(token=False).get("/api/health").status_code == 200
    assert api.client(base=BRIDGE, token=False).get("/api/health").status_code == 200


def test_ready_detail_is_not_public_on_the_bridge(cli):
    """Readiness is answered on loopback and to a signed-in caller; the bridge and the edge get a 401."""
    api = make_api(cli)
    loopback = api.client(token=False).get("/api/health/ready")
    assert loopback.status_code in (200, 503) and "version" in loopback.json()
    assert api.client(base=BRIDGE, token=False).get("/api/health/ready").status_code == 401
    edge = api.client(token=False).get("/api/health/ready", headers={"X-Forwarded-For": "203.0.113.9"})
    assert edge.status_code == 401
    assert api.client(token=True).get("/api/health/ready", headers={"X-Forwarded-For": "203.0.113.9"}).status_code in (200, 503)


def test_health_hides_the_version_from_anonymous_edge_and_bridge_callers(cli):
    api = make_api(cli)
    assert api.client(token=False).get("/api/health").json()["version"]  # loopback: the installer's poll
    for client, headers in (
        (api.client(base=BRIDGE, token=False), {}),
        (api.client(token=False), {"X-Forwarded-For": "203.0.113.9"}),
    ):
        r = client.get("/api/health", headers=headers)
        assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_runtime_not_ready_answers_503():
    client = TestClient(create_app(), base_url="http://127.0.0.1:8800", client=("127.0.0.1", 1))
    r = client.get("/api/system/info")
    assert r.status_code == 503
    assert r.json()["code"] == "unavailable"
