"""The external-routes API and ``cs routes``."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull.lifecycle import external_routes, records

BASE = "/api/edge/external-routes"
ROUTES = [("GET", BASE), ("POST", BASE), ("PUT", f"{BASE}/router"), ("DELETE", f"{BASE}/router")]


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli, apps={"web": {}})


def body(**over):
    return {"host": "router", "backend_url": "https://192.0.2.1:8443", "tls_verify": False, **over}


def aged(api, monkeypatch):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    return b


def test_no_session_is_401(api):
    for method, path in ROUTES:
        r = api.client(token=False).request(method, path, json={})
        assert r.status_code == 401 and r.json()["code"] == "unauthorized", path


def test_crud_round_trip(api):
    c = api.client()
    assert c.get(BASE).json() == []
    r = c.post(BASE, json=body())
    assert r.status_code == 201
    assert r.json() == {"host": "router", "fqdn": "router.example.com", "backend_url": "https://192.0.2.1:8443",
                        "tls_verify": False, "auth": "sso", "enabled": True, "source": "operator",
                        "pending": False, "conflict": None}  # fmt: skip
    r = c.put(f"{BASE}/router", json={"enabled": False, "backend_url": "http://nas.example.com:5000"})
    assert r.status_code == 200 and (r.json()["enabled"], r.json()["backend_url"]) == (False, "http://nas.example.com:5000")
    assert [x["host"] for x in c.get(BASE).json()] == ["router"]
    assert c.delete(f"{BASE}/router").status_code == 204
    assert c.get(BASE).json() == []


def test_errors_are_422_409_and_404(api):
    c = api.client()
    r = c.post(BASE, json=body(backend_url="http://127.0.0.1:80"))
    assert r.status_code == 422 and "127.0.0.1" not in r.text
    assert c.post(BASE, json=body(host="a.b")).status_code == 422
    assert c.post(BASE, json=body(extra=1)).status_code == 422
    assert c.post(BASE, json=body()).status_code == 201
    r = c.post(BASE, json=body())
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert c.post(BASE, json=body(host="cs")).status_code == 409
    assert c.put(f"{BASE}/router", json={"host": "other"}).status_code == 422
    assert c.put(f"{BASE}/router", json={"backend_url": "ftp://192.0.2.1"}).status_code == 422
    assert c.put(f"{BASE}/nope", json={"enabled": False}).status_code == 404
    assert c.delete(f"{BASE}/nope").status_code == 404


def test_a_route_on_an_app_host_is_listed_with_its_conflict(api):
    host = api.rt.registry.get("web").http_host
    with api.rt.db.transaction() as conn:
        conn.execute("INSERT INTO external_routes VALUES (?, 'http://192.0.2.9', 1, 'sso', 1, 'operator', 'x', 'x')",
                     (host,))  # fmt: skip
    records.upsert_app(api.rt.db, "web", options={}, exposure="domain", auth_mode="sso")
    records.mark_installed(api.rt.db, "web", 1)
    assert api.client().get(BASE).json()[0]["conflict"] == "web"
    with api.rt.db.transaction() as conn:
        conn.execute("UPDATE external_routes SET enabled = 0")
    assert api.client().get(BASE).json()[0]["conflict"] is None  # a disabled route serves nothing: no conflict


def test_a_new_backend_or_an_open_route_needs_a_recent_reauth(api, monkeypatch):
    b = aged(api, monkeypatch)
    for auth in ("none", "sso"):  # every create names a new backend target
        r = b.post(BASE, body(auth=auth))
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert external_routes.get_route(api.rt.db, "router") is None
    external_routes.create_route(api.rt, "router", "https://192.0.2.1:8443", tls_verify=False, auth="sso", enabled=True)
    for change in ({"auth": "none"}, {"backend_url": "http://192.0.2.7:80"}):
        r = b.request("PUT", f"{BASE}/router", json=change)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert b.request("PUT", f"{BASE}/router", json={"enabled": False}).status_code == 200
    assert b.request("PUT", f"{BASE}/router", json={"backend_url": "https://192.0.2.1:8443"}).status_code == 200
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", f"{BASE}/router", json={"auth": "none"}).status_code == 200
    assert b.request("DELETE", f"{BASE}/router").status_code == 204


# -- cs routes ------------------------------------------------------------------------------------


def test_cli_add_list_set_remove(api, cli, capsys):
    assert cli.run("routes", "add", "router", "https://192.0.2.1:8443", "--no-tls-verify") == 0
    out = capsys.readouterr().out
    assert "added router.example.com -> https://192.0.2.1:8443 [login sso, tls verify off, enabled, operator]" in out
    assert cli.run("routes", "set", "router", "--auth", "none", "--disable") == 0
    assert "login none" in capsys.readouterr().out
    assert cli.run("routes", "set", "router", "--enable") == 0
    assert "without the StackHull login" in capsys.readouterr().err
    assert cli.run("routes", "set", "router") == 2
    assert cli.run("routes", "list", "--json") == 0
    assert [r["host"] for r in json.loads(capsys.readouterr().out)] == ["router"]
    assert cli.run("routes", "remove", "router") == 0
    assert "removed external route router" in capsys.readouterr().out
    assert cli.run("routes", "list") == 0
    assert capsys.readouterr().out.strip() == "no external routes"


def test_cli_errors(api, cli, capsys):
    assert cli.run("routes", "add", "router", "http://127.0.0.1") == 2
    assert cli.run("routes", "add", "cs", "http://192.0.2.1") == 1
    assert cli.run("routes", "remove", "nope") == 1
    assert "no such external route" in capsys.readouterr().err
