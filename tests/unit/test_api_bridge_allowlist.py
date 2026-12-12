"""The bridge listener serves two paths to a peer that is not the edge proxy."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _api_helpers import BRIDGE, LOOPBACK, make_api
from starlette.testclient import WebSocketDisconnect

from stackhull.api import auth as api_auth
from stackhull.core import logsetup

CONTAINER = ("172.30.5.5", 40000)
TRAEFIK = ("172.30.0.7", 40001)
OPEN = ("/api/auth/verify", "/api/auth/verify?mode=strip", "/api/health", "/api/health/ready")


@pytest.fixture(autouse=True)
def _reset_peers():
    yield
    api_auth.set_peer_source(None)


def trust(*addresses):
    api_auth.set_peer_source(lambda: frozenset(addresses))


def bridge(cli, peer=CONTAINER):
    return make_api(cli).client(base=BRIDGE, peer=peer, token=False)


def test_allowlisted_requests_reach_the_app(cli):
    client = bridge(cli)
    trust(TRAEFIK[0])
    for path in OPEN:
        assert client.get(path).status_code != 403, path
    assert client.get("/api/health").status_code == 200  # the doctor probe: Host <gateway>:<port>


def test_everything_else_is_forbidden_for_a_container(cli):
    client = bridge(cli)
    trust(TRAEFIK[0])
    refused = [
        ("POST", "/api/health"), ("GET", "/api/system/info"), ("POST", "/api/auth/login"),
        ("GET", "/api/auth/setup"), ("GET", "/.well-known/acme-challenge/x"), ("GET", "/"),
        ("POST", "/api/auth/verify"), ("GET", "/api/healthz"),
    ]  # fmt: skip
    for method, path in refused:
        r = client.request(method, path)
        assert r.status_code == 403 and r.json()["code"] == "forbidden", (method, path)


def test_websocket_is_closed_with_1008(cli):
    client = bridge(cli)
    trust(TRAEFIK[0])
    with pytest.raises(WebSocketDisconnect) as err, client.websocket_connect("/api/jobs/stream"):
        pass
    assert err.value.code == 1008


def test_the_edge_proxy_and_loopback_pass_every_path(cli):
    api = make_api(cli)
    trust(TRAEFIK[0])
    proxy = api.client(base=BRIDGE, peer=TRAEFIK, token=False)
    local = api.client(base=LOOPBACK, token=False)
    for path in ("/api/system/info", "/api/auth/setup", "/.well-known/acme-challenge/x", "/"):
        assert proxy.get(path).status_code != 403, path
        assert local.get(path).status_code != 403, path
    assert proxy.post("/api/auth/login").status_code != 403


def test_a_container_never_reaches_the_auth_layer_with_the_local_token(cli):
    api = make_api(cli)
    assert api.client(base=BRIDGE, peer=CONTAINER).get("/api/system/info").status_code == 403


def test_a_loopback_tcp_peer_on_the_bridge_listener_is_left_to_the_auth_layer(cli):
    api = make_api(cli)  # test_api_auth_matrix pins this to 401: the local token is refused off loopback
    assert api.client(base=BRIDGE, token=False).get("/api/system/info").status_code == 401


def test_the_refusal_is_logged_without_query_or_cookie(cli, caplog):
    logsetup._seen.clear()  # warn_limited remembers earlier tests' keys
    client = bridge(cli)
    with caplog.at_level("WARNING"):
        client.get("/api/system/info?token=hunter2", headers={"Cookie": "cs_admin=sessionvalue"})
    text = " ".join(r.getMessage() for r in caplog.records if "bridge request refused" in r.getMessage())
    assert "GET /api/system/info from 172.30.5.5" in text
    assert "hunter2" not in text and "sessionvalue" not in text


def test_forced_refresh_is_bounded_and_picks_up_a_recreated_traefik(cli, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(api_auth, "time", SimpleNamespace(monotonic=lambda: now[0]))
    calls, peers = [], [frozenset()]
    api_auth.set_peer_source(lambda: calls.append(1) or peers[0])
    api = make_api(cli)
    api_auth.set_peer_source(lambda: calls.append(1) or peers[0])  # bind_runtime replaced it
    container = api.client(base=BRIDGE, peer=CONTAINER, token=False)
    recreated = api.client(base=BRIDGE, peer=TRAEFIK, token=False)

    for _ in range(20):
        assert container.get("/api/system/info").status_code == 403
    assert len(calls) == 2  # the 10 s refresh plus one forced refresh, not one per request

    now[0] += 2.5
    assert recreated.get("/api/system/info").status_code == 403  # Traefik not recreated yet
    assert len(calls) == 3  # one more forced refresh after 2 s, the 10 s window not yet over
    for _ in range(5):
        recreated.get("/api/system/info")
    assert len(calls) == 3

    peers[0] = frozenset({TRAEFIK[0]})  # Traefik came back on a new address
    now[0] += 2.5
    assert recreated.get("/api/system/info").status_code == 401  # through the allowlist, refused by auth
    assert len(calls) == 4


def _raw_call(path, app=None):
    """Call the middleware with a raw ASGI scope (TestClient normalises the path client-side)."""
    import asyncio

    from stackhull.api.bridge import BridgeAllowlist

    reached, sent = [], []

    async def inner(scope, receive, send):
        reached.append(scope["path"])

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request"}

    scope = {"type": "http", "method": "GET", "path": path, "client": CONTAINER,
             "headers": [(b"host", b"172.30.0.1:8800")], "server": ("172.30.0.1", 8800)}  # fmt: skip
    asyncio.run(BridgeAllowlist(inner)(scope, receive, send))
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    return status, reached


@pytest.mark.parametrize("path", [
    "/api/health/..", "/api/health/../job", "/api/health/../../", "/api/health/./..",
    "/api/health/../system/info",
    "/api/health//..", "/api/health/ready/../..",
])  # fmt: skip
def test_dot_segments_cannot_bypass_the_allowlist(cli, path):
    trust(TRAEFIK[0])
    status, reached = _raw_call(path)
    assert status == 403 and path not in reached, path


def test_the_raw_scope_still_serves_an_allowlisted_path(cli):
    trust(TRAEFIK[0])
    assert _raw_call("/api/health") == (None, ["/api/health"])  # reached the app, no answer from the middleware
    for path in ("/api/health/ready", "/api/auth/verify"):  # a query string is not part of scope["path"]
        status, _ = _raw_call(path)
        assert status is None, path

def test_the_logged_path_has_no_control_characters(cli, caplog):
    """The decoded path (what uvicorn puts in ``scope["path"]``) must not forge a log line or carry an escape."""
    logsetup._seen.clear()
    trust(TRAEFIK[0])
    with caplog.at_level("WARNING"):
        _raw_call("/api/system/info\nforged\x1b[31m")
    text = " ".join(r.getMessage() for r in caplog.records if "bridge request refused" in r.getMessage())
    assert "bridge request refused: GET /api/system/info from" in text  # the sanitised path
    assert "\n" not in text and "\x1b" not in text and "forged" not in text and "[31m" not in text
