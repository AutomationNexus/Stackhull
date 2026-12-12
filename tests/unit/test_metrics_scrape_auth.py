"""The scrape-only bearer is valid for exactly ``GET /api/metrics``, on both listeners."""

from __future__ import annotations

import re

import pytest
from _api_helpers import BRIDGE, LOOPBACK, make_api

from stackhull.api import auth as api_auth
from stackhull.api.app import api_routes
from stackhull.api.bridge import bridge_path_allowed
from stackhull.api.deps import PUBLIC_ROUTES

NAME = "metrics_scrape_token"
CONTAINER = ("172.30.5.5", 40000)
TRAEFIK = ("172.30.0.7", 40001)


@pytest.fixture(autouse=True)
def _reset_peers():
    yield
    api_auth.set_peer_source(None)


def _scrape_token(api) -> str:
    return api.rt.secrets.generate(NAME, kind="token").reveal()


def test_the_scrape_bearer_is_200_on_get_metrics_and_401_on_every_other_route(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    for base in (LOOPBACK, BRIDGE):  # a loopback peer on the bridge listener reaches the auth layer
        client = api.client(base=base, token=token)
        seen = 0
        for route in api_routes():
            path = re.sub(r"\{[^}]+\}", "x", route.path)
            for method in route.methods - {"HEAD", "OPTIONS"}:
                if (method, route.path) in PUBLIC_ROUTES:
                    continue
                r = client.request(method, path)
                if (method, route.path) == ("GET", "/api/metrics"):
                    assert r.status_code == 200, base
                    seen += 1
                else:
                    assert r.status_code == 401, (base, method, route.path)
        assert seen == 1
    # the loopback token is unchanged: it works on loopback and nowhere else
    assert api.client(base=LOOPBACK).get("/api/system/info").status_code == 200
    assert api.client(base=BRIDGE).get("/api/system/info").status_code == 401


def test_a_wrong_scrape_bearer_is_the_usual_401(cli):
    api = make_api(cli)
    _scrape_token(api)
    for base in (LOOPBACK, BRIDGE):
        for bad in ("wrong", "", "x" * 64):
            r = api.client(base=base, token=bad or False).get("/api/metrics")
            assert r.status_code == 401 and r.json()["code"] == "unauthorized", (base, bad)


def test_without_a_stored_secret_nothing_is_accepted_as_a_scrape_bearer(cli):
    api = make_api(cli)
    assert api.client(base=BRIDGE, token="anything").get("/api/metrics").status_code == 401


def test_the_bridge_scope_for_a_container(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    api_auth.set_peer_source(lambda: frozenset({TRAEFIK[0]}))
    none = api.client(base=BRIDGE, peer=CONTAINER, token=False)
    wrong = api.client(base=BRIDGE, peer=CONTAINER, token="wrong")
    right = api.client(base=BRIDGE, peer=CONTAINER, token=token)
    assert none.get("/api/metrics").status_code == 401
    assert wrong.get("/api/metrics").status_code == 401
    assert right.get("/api/metrics").status_code == 200
    assert right.get("/api/metrics?x=1").status_code == 200  # the path match ignores the query
    assert right.post("/api/metrics").status_code in (401, 403, 405)
    for path in ("/api/system/info", "/api/metrics/", "/api/metricsx"):
        assert right.get(path).status_code in (401, 403, 404), path  # never an answer
    assert bridge_path_allowed("GET", "/api/metrics") and not bridge_path_allowed("POST", "/api/metrics")


def test_the_scrape_bearer_never_gets_past_csrf_or_a_mutation(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    client = api.client(base=LOOPBACK, token=token)
    for method, path in (("POST", "/api/auth/logout"), ("POST", "/api/apps/x/start"), ("POST", "/api/apps/x/stop")):
        assert client.request(method, path).status_code == 401, (method, path)


def test_the_scrape_bearer_is_refused_from_the_edge_proxy_and_on_head(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    api_auth.set_peer_source(lambda: frozenset({TRAEFIK[0]}))
    edge = api.client(base=BRIDGE, peer=TRAEFIK, token=token)
    assert edge.get("/api/metrics").status_code == 401  # the public panel domain never takes the scrape token
    assert api.client(base=LOOPBACK, token=token).head("/api/metrics").status_code in (401, 404, 405)  # never 200


def test_only_the_metrics_route_pays_for_the_edge_peer_check(cli, monkeypatch):
    from stackhull.api import deps

    api = make_api(cli)
    token = _scrape_token(api)
    calls = []
    real = deps.trusted_peer
    monkeypatch.setattr(deps, "trusted_peer", lambda request: calls.append(1) or real(request))
    client = api.client(base=LOOPBACK, token=token)
    assert client.get("/api/system/info").status_code == 401
    assert client.post("/api/auth/logout").status_code == 401
    assert calls == []  # a non-metrics request never reaches the peer check
    assert client.get("/api/metrics").status_code == 200
    assert calls == [1]


def test_a_forwarded_request_never_takes_the_scrape_bearer_even_with_no_trusted_peer(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    api_auth.set_peer_source(lambda: frozenset())  # the peer cache knows no edge proxy (restart, failed inspect)
    client = api.client(base=LOOPBACK, token=token)
    assert client.get("/api/metrics").status_code == 200
    assert client.get("/api/metrics", headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 401
    assert client.get("/api/metrics", headers={"Forwarded": "for=203.0.113.9"}).status_code == 401


def test_head_with_the_scrape_bearer_from_a_container_peer_is_never_200(cli):
    api = make_api(cli)
    token = _scrape_token(api)
    api_auth.set_peer_source(lambda: frozenset({TRAEFIK[0]}))
    client = api.client(base=BRIDGE, peer=CONTAINER, token=token)
    assert client.head("/api/metrics").status_code in (401, 404, 405)
