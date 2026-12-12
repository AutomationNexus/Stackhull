"""The ``system/setup`` routes (state, preflight, apply)."""

from __future__ import annotations

import time

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.api.routers import setup as setup_router
from stackhull.core import setup as core_setup
from stackhull.net.ipam import ULA_WARNING

ROUTES = [("GET", "/api/system/setup"), ("POST", "/api/system/setup/preflight"),
          ("POST", "/api/system/setup")]  # fmt: skip


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli, network=False)


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def _mutations(api):
    return [c for c in api.rt.docker.calls if c.method not in {
        "network_inspect", "network_subnets", "version", "info", "ping",
        "inspect_container"}]  # fmt: skip


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[1:])
def test_post_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json={})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_get_reflects_admin_storage_and_network(api, monkeypatch):
    state = api.client().get("/api/system/setup").json()
    assert state["admin"] is False and state["network"] is False
    setup_admin(api)
    monkeypatch.setattr(setup_router, "_storage_exists", lambda rt: True)
    api.rt.docker.network_create("cs", driver="bridge", enable_ipv6=False, ipam=[], labels={})
    api.rt.store.update("network", {"name": "cs"}, actor="operator")
    assert api.client().get("/api/system/setup").json() == {
        "admin": True, "storage": True, "network": True, "domain": False,
        "install_live": False}  # fmt: skip


def test_preflight_persists_nothing(api, browser):
    before = api.rt.settings.model_dump()
    body = {"config_root": "/srv/cs-test/config", "data_root": "/srv/cs-test/data", "v6_mode": "ula"}
    r = browser.post("/api/system/setup/preflight", body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ula_warning"] == ULA_WARNING
    assert {"config_root", "data_root"} <= set(out["defaults"])
    assert any(c["id"].startswith("storage.") for c in out["checks"])
    assert api.rt.settings.model_dump() == before
    assert _mutations(api) == []


def test_preflight_bad_value_is_422(browser):
    r = browser.post("/api/system/setup/preflight", {"config_root": "relative"})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"


class Summary:
    def lines(self):
        return ["done"]


def test_apply_enqueues_one_job_calling_run_setup(api, browser, monkeypatch):
    seen = []
    monkeypatch.setattr(core_setup, "run_setup", lambda rt, values, *, log: seen.append(values) or Summary())
    api.rt.runner.start()
    try:
        body = {"config_root": "/srv/c", "data_root": "/srv/d", "v6_mode": "off"}
        r = browser.post("/api/system/setup", {**body, "fix_ownership": False})
        assert r.status_code == 202
        job_id = r.json()["job_id"]
        for _ in range(100):
            if api.rt.runner.get(job_id).status in ("succeeded", "failed"):
                break
            time.sleep(0.05)
        assert api.rt.runner.get(job_id).status == "succeeded"
    finally:
        api.rt.runner.stop(timeout=5)
    assert api.rt.runner.get(job_id).kind == "system.setup"
    assert [v.model_dump(exclude_none=True) for v in seen] == [body]


def test_apply_again_after_the_network_exists_is_409(api, browser):
    api.rt.docker.network_create("cs", driver="bridge", enable_ipv6=False, ipam=[], labels={})
    api.rt.store.update("network", {"name": "cs"}, actor="operator")
    r = browser.post("/api/system/setup", {})
    assert r.status_code == 409 and r.json()["code"] == "already_configured"


def test_fix_ownership_runs_the_ownership_step_after_setup(api, browser, monkeypatch):
    calls = []
    monkeypatch.setattr(core_setup, "run_setup", lambda rt, values, *, log: Summary())
    monkeypatch.setattr(core_setup, "run_ownership", lambda ctx, params: calls.append(params))
    api.rt.runner.start()
    try:
        job_id = browser.post("/api/system/setup", {"fix_ownership": True}).json()["job_id"]
        for _ in range(100):
            if api.rt.runner.get(job_id).status in ("succeeded", "failed"):
                break
            time.sleep(0.05)
    finally:
        api.rt.runner.stop(timeout=5)
    assert api.rt.runner.get(job_id).status == "succeeded" and calls == [{}]
