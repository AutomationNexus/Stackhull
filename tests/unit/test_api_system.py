"""The ``system`` and ``activity`` routes."""

from __future__ import annotations

import threading
from importlib.metadata import version
from types import SimpleNamespace

import pytest
from _api_helpers import BRIDGE, make_api

from stackhull.core import activity

EDGE = ("172.30.0.5", 40000)  # a bridge peer the peer cache believes, i.e. the edge proxy


def test_health_is_public_and_unchanged(cli):
    r = make_api(cli).client(token=False).get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "version": version("stackhull")}


# -- readiness --------------------------------------------------------------------------


@pytest.fixture
def started_api(cli):
    """An app whose worker pool is started and whose scheduler reports alive; stopped afterwards."""
    api = make_api(cli)
    api.app.state.scheduler = SimpleNamespace(alive=True)
    api.rt.runner.start()
    try:
        yield api
    finally:
        api.rt.runner.stop(timeout=5)


def test_ready_is_200_when_healthy_with_only_the_documented_keys(started_api):
    r = started_api.client(token=False).get("/api/health/ready")
    assert r.status_code == 200
    body = r.json()
    assert body == {
        "status": "ready",
        "version": version("stackhull"),
        "checks": {"db": True, "workers": True, "scheduler": True},
    }  # fmt: skip
    assert set(body) == {"status", "version", "checks"}  # no counts, no paths, no error text


def test_ready_is_503_when_a_worker_is_not_alive(cli):
    api = make_api(cli)  # the pool was never started: workers_alive() is false
    api.app.state.scheduler = SimpleNamespace(alive=True)
    r = api.client(token=False).get("/api/health/ready")
    assert r.status_code == 503
    assert r.json()["status"] == "not_ready" and r.json()["checks"]["workers"] is False
    assert r.json()["checks"]["db"] is True


def test_ready_is_503_when_the_scheduler_is_stopped_or_missing(started_api):
    started_api.app.state.scheduler = SimpleNamespace(alive=False)
    assert started_api.client(token=False).get("/api/health/ready").json()["checks"]["scheduler"] is False
    del started_api.app.state.scheduler
    r = started_api.client(token=False).get("/api/health/ready")
    assert r.status_code == 503 and r.json()["checks"]["scheduler"] is False


def test_ready_is_503_before_the_runtime_exists():
    from fastapi.testclient import TestClient

    from stackhull.api.app import create_app

    client = TestClient(create_app(), base_url="http://127.0.0.1:8800", client=("127.0.0.1", 1))
    r = client.get("/api/health/ready")
    assert r.status_code == 503
    assert r.json() == {
        "status": "not_ready",
        "version": version("stackhull"),
        "checks": {"db": False, "workers": False, "scheduler": False},
    }  # fmt: skip


def test_liveness_stays_ok_while_readiness_is_503(cli):
    api = make_api(cli)  # no workers started
    ready = api.client(token=False).get("/api/health/ready")
    assert ready.status_code == 503
    live = api.client(token=False).get("/api/health")
    assert live.status_code == 200
    assert live.json() == {"status": "ok", "version": version("stackhull")}


def test_info_reports_both_listeners(cli):
    api = make_api(cli)
    info = api.client().get("/api/system/info").json()
    assert info["listeners"] == {
        "loopback": "127.0.0.1:8800", "bridge": "172.30.0.1:8800", "bridge_up": False,
    }
    assert info["version"] == version("stackhull")
    assert set(info) >= {"state_dir", "network", "apps_installed", "jobs_running",
                         "jobs_interrupted"}  # fmt: skip
    api.app.state.bridge_up = True
    api.app.state.port = 9100
    again = api.client().get("/api/system/info").json()["listeners"]
    assert again["bridge_up"] is True and again["loopback"] == "127.0.0.1:9100"
    assert again["bridge"] == "172.30.0.1:9100"


def test_info_without_a_network_has_no_bridge(cli):
    info = make_api(cli, network=False).client().get("/api/system/info").json()
    assert info["listeners"]["bridge"] is None


def test_info_reports_the_queue_depth_and_oldest_age(cli):
    api = make_api(cli)
    rt = api.rt
    empty = api.client().get("/api/system/info").json()
    assert empty["jobs_queued"] == 0 and empty["jobs_oldest_queued_s"] is None
    rt.runner.submit("jobs.prune", {}, actor="scheduler")  # no pool started: it stays queued
    info = api.client().get("/api/system/info").json()
    assert info["jobs_queued"] == 1
    assert isinstance(info["jobs_oldest_queued_s"], int) and info["jobs_oldest_queued_s"] >= 0


def test_info_matches_cs_status(cli):
    from stackhull.lifecycle import status

    api = make_api(cli)
    body = api.client().get("/api/system/info").json()
    expected = status.system_status(api.rt)
    assert {k: body[k] for k in expected} == expected


def test_doctor_returns_the_cs_doctor_json_shape(cli, capsys):
    import json

    api = make_api(cli)
    body = api.client().post("/api/system/doctor").json()
    cli.run("doctor", "--json")
    cli_doc = json.loads(capsys.readouterr().out)
    assert set(body) == set(cli_doc) == {"version", "checks", "summary"}
    assert [c["id"] for c in body["checks"]] == [c["id"] for c in cli_doc["checks"]]
    assert body["summary"] == cli_doc["summary"]
    assert {"id", "status", "summary", "hint", "data"} <= set(body["checks"][0])


def test_a_concurrent_doctor_run_is_a_409(cli):
    api = make_api(cli)
    assert api.app.state.doctor_lock.acquire(blocking=False)  # a run is "in progress"
    try:
        r = api.client().post("/api/system/doctor")
    finally:
        api.app.state.doctor_lock.release()
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert api.client().post("/api/system/doctor").status_code == 200  # released after a run


def test_doctor_releases_the_lock_when_a_check_raises(cli, monkeypatch):
    from stackhull.api.routers import system

    api = make_api(cli)
    monkeypatch.setattr(system, "run_checks", lambda *a, **k: 1 / 0)
    assert api.client().post("/api/system/doctor").status_code == 500
    assert api.app.state.doctor_lock.acquire(blocking=False)
    api.app.state.doctor_lock.release()


def test_activity_lists_newest_first_with_a_limit(cli):
    api = make_api(cli)
    for i in range(5):
        activity.record(api.rt.db, actor="operator", action=f"t.{i}", target="app", detail={"i": i})
    client = api.client()
    items = client.get("/api/activity", params={"limit": 3}).json()["items"]
    assert [row["action"] for row in items] == ["t.4", "t.3", "t.2"]
    assert set(items[0]) == {"id", "ts", "actor", "action", "target", "detail"}
    assert items[0]["detail"] == {"i": 4}
    assert client.get("/api/activity", params={"limit": 501}).status_code == 422
    assert client.get("/api/activity", params={"limit": 0}).status_code == 422
    assert len(client.get("/api/activity").json()["items"]) >= 5


def test_threads_can_call_routes_concurrently(cli):
    api = make_api(cli)
    client = api.client()
    results = []

    def call():
        results.append(client.get("/api/system/info").status_code)

    threads = [threading.Thread(target=call) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results == [200] * 4


def test_hardware_reports_the_setup_figures(cli):
    r = make_api(cli).client().get("/api/system/hardware")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"cpu_count", "memory", "disks", "gpu"}
    if body["memory"] is not None:  # Linux: the real host; Windows: /proc is missing and it is null
        assert body["memory"]["total"] >= body["memory"]["available"] >= 0


def edge_client(api, **headers):
    """A bridge client whose peer the cache believes (the edge proxy)."""
    return api.client(base=BRIDGE, peer=EDGE, token=False).get("/api/health", headers=headers)


def test_every_manager_answer_reached_over_https_carries_hsts(cli):
    from stackhull.api import auth as api_auth

    api = make_api(cli)
    api_auth.set_peer_source(lambda: frozenset({EDGE[0]}))  # the bridge peer is the edge
    https = {"X-Forwarded-Proto": "https"}
    try:
        for r in (edge_client(api, **https),
                  api.client(base=BRIDGE, peer=EDGE, token=False).get("/api/system/info", headers=https),
                  api.client(base=BRIDGE, peer=EDGE, token=False).get("/api/nope", headers=https)):
            assert r.headers["strict-transport-security"] == "max-age=31536000"  # an error answer too
            assert "includesubdomains" not in r.headers["strict-transport-security"].lower()
    finally:
        api_auth.set_peer_source(None)


def test_hsts_only_over_https_and_never_on_plain_http(cli):
    from stackhull.api import auth as api_auth

    api = make_api(cli)
    api_auth.set_peer_source(lambda: frozenset({EDGE[0]}))  # the bridge peer is the edge
    try:
        assert "strict-transport-security" not in edge_client(api).headers
        via_edge = edge_client(api, **{"X-Forwarded-Proto": "https"})
        assert via_edge.headers["strict-transport-security"] == "max-age=31536000"
        assert "includesubdomains" not in via_edge.headers["strict-transport-security"].lower()
        assert "strict-transport-security" not in edge_client(api, **{"X-Forwarded-Proto": "http"}).headers
    finally:
        api_auth.set_peer_source(None)
    assert "strict-transport-security" not in api.client(token=False).get(
        "/api/health", headers={"X-Forwarded-Proto": "https"}).headers  # an untrusted peer cannot claim https


def test_loopback_never_claims_https_and_never_reads_the_peer_list(cli):
    from stackhull.api import auth as api_auth

    api = make_api(cli)
    calls = []
    api_auth.set_peer_source(lambda: calls.append(1) or frozenset({EDGE[0]}))
    try:
        r = api.client(token=False).get("/api/health", headers={"X-Forwarded-Proto": "https"})
        assert "strict-transport-security" not in r.headers
        assert calls == []  # the loopback path never runs the Docker-backed peer lookup
    finally:
        api_auth.set_peer_source(None)


def test_health_detail_for_a_signed_in_caller_and_the_forwarded_header(cli, monkeypatch):
    from stackhull.api import deps

    api = make_api(cli)
    edge_hdr = {"Forwarded": "for=203.0.113.9"}
    assert api.client(token=False).get("/api/health", headers=edge_hdr).json() == {"status": "ok"}
    assert api.client(token=False).get("/api/health/ready", headers=edge_hdr).status_code == 401
    monkeypatch.setattr(deps, "admin_session", lambda request, rt: object())
    signed_in = {**edge_hdr, "Cookie": "cs_admin=session-value"}
    assert api.client(token=False).get("/api/health", headers=signed_in).json()["version"]
    assert api.client(token=False).get("/api/health/ready", headers=signed_in).status_code in (200, 503)


def test_health_detail_reads_no_session_without_the_admin_cookie(cli, monkeypatch):
    from stackhull.api import deps

    api = make_api(cli)
    calls = []
    monkeypatch.setattr(deps, "admin_session", lambda request, rt: calls.append(1) or None)
    headers = {"Forwarded": "for=203.0.113.9", "Cookie": "theme=dark; cs_csrf=x"}
    assert api.client(token=False).get("/api/health", headers=headers).json() == {"status": "ok"}
    assert api.client(token=False).get("/api/health/ready", headers=headers).status_code == 401
    assert calls == []  # a cookie that is not cs_admin never reaches the session store


def test_a_bare_app_without_a_token_cache_answers_401_not_500():
    from fastapi.testclient import TestClient

    from stackhull.api.app import create_app

    client = TestClient(create_app(), base_url="http://127.0.0.1:8800", client=("203.0.113.9", 1),
                        raise_server_exceptions=False)
    assert client.get("/api/health/ready").status_code == 401
