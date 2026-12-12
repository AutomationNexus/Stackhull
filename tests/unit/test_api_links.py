"""The ``/api/links`` routes (acceptance item 6) and the ``test_link`` context fix."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _api_helpers import Api
from _links_helpers import LinkCtx, healthy, link_runtime, rows

from stackhull.core.jobs import JobRunner
from stackhull.links import reconcile

ALL = ("linkprov", "linkapi", "linkfile")


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    runtime.runner = JobRunner(runtime)  # not started: jobs stay queued
    runtime.store = SimpleNamespace(add_listener=lambda fn: None)
    reconcile.sync(LinkCtx(runtime))  # creates the rows
    yield runtime
    runtime.db.close()


@pytest.fixture
def c(rt):
    return Api(rt).client()


def link_id(rt, consumer="linkapi"):
    return next(r["id"] for r in rows(rt) if r["consumer"] == consumer)


def params_of(rt, job_id):
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return json.loads(row[0])


def set_status(rt, link, status):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = ? WHERE id = ?", (status, link))


def test_every_route_needs_the_admin_or_the_local_token(rt):
    anon = Api(rt).client(token=False)
    for method, path in [("GET", "/api/links"), ("GET", "/api/apps/linkapi/links"),
                         ("PUT", "/api/links/1/mode"), ("POST", "/api/links/1/test"),
                         ("POST", "/api/links/1/sync"), ("POST", "/api/links/1/take-over"),
                         ("POST", "/api/links/sync-all"), ("PUT", "/api/apps/linkapi/links/provider")]:
        assert anon.request(method, path, json={}).status_code == 401, path


def test_the_list_has_exactly_the_fields_and_a_hint_on_conflicts(rt, c):
    set_status(rt, link_id(rt), "conflict")
    got = c.get("/api/links").json()
    assert len(got) == 2 and all(set(r) == {"id", "consumer", "provider", "capability", "mode", "status",
                                            "last_sync", "last_error", "last_writes", "hint", "managed"} for r in got)
    by = {r["consumer"]: r for r in got}
    assert by["linkapi"]["hint"] == reconcile.HINT_TAKEOVER and by["linkfile"]["hint"] is None
    assert [r["id"] for r in c.get("/api/apps/linkprov/links").json()] == [r["id"] for r in got]
    assert [r["consumer"] for r in c.get("/api/apps/linkapi/links").json()] == ["linkapi"]
    assert c.get("/api/apps/nope/links").status_code == 404


def test_a_join_deferred_link_keeps_its_error_and_hints_a_redeploy_while_a_v1_deferral_has_none(rt, c):
    from stackhull.lifecycle.hooks import LINK_DEFERRED

    def mark(consumer, error):
        with rt.db.transaction() as conn:
            conn.execute("UPDATE links SET status = 'pending', last_error = ? WHERE consumer = ?", (error, consumer))

    mark("linkapi", reconcile.JOIN_DEFERRED)
    mark("linkfile", LINK_DEFERRED)
    by = {r["consumer"]: r for r in c.get("/api/links").json()}
    assert by["linkapi"]["last_error"] == reconcile.JOIN_DEFERRED
    assert by["linkapi"]["hint"] == reconcile.HINT_JOIN and "Redeploy" in by["linkapi"]["hint"]
    assert by["linkfile"]["hint"] is None


def test_sync_and_sync_all_queue_a_job_with_the_forced_flag(rt, c):
    link = link_id(rt)
    one = c.post(f"/api/links/{link}/sync", json={"force_secrets": True})
    assert one.status_code == 202 and one.headers["location"] == f"/api/jobs/{one.json()['job_id']}"
    assert params_of(rt, one.json()["job_id"]) == {"link_id": link, "force_keys": True}
    every = c.post("/api/links/sync-all")
    assert every.status_code == 202 and params_of(rt, every.json()["job_id"]) == {}
    one_app = c.post("/api/links/sync-all", json={"app": "linkapi"})
    assert one_app.status_code == 202 and params_of(rt, one_app.json()["job_id"]) == {"app": "linkapi"}
    assert c.post("/api/links/sync-all", json={"app": "nope"}).status_code == 404
    assert c.post("/api/links/999/sync").status_code == 404
    assert c.post(f"/api/links/{link}/sync", json={"other": 1}).status_code == 422


def test_mode_returns_a_job_for_off_and_auto_and_none_when_unchanged(rt, c):
    link = link_id(rt)
    assert c.put(f"/api/links/{link}/mode", json={"mode": "auto"}).json() == {"job_id": None}
    manual = c.put(f"/api/links/{link}/mode", json={"mode": "manual"})
    assert manual.status_code == 200 and manual.json() == {"job_id": None}
    again = c.put(f"/api/links/{link}/mode", json={"mode": "auto"})
    assert again.status_code == 202 and params_of(rt, again.json()["job_id"]) == {"link_id": link}


def test_a_queued_sync_makes_mode_and_take_over_409(rt, c):
    link = link_id(rt)
    set_status(rt, link, "conflict")
    assert c.post(f"/api/links/{link}/sync").status_code == 202
    for r in (c.put(f"/api/links/{link}/mode", json={"mode": "off"}), c.post(f"/api/links/{link}/take-over")):
        assert r.status_code == 409 and r.json()["code"] == "conflict"


def test_take_over_outside_a_conflict_is_409_and_inside_it_queues(rt, c):
    link = link_id(rt)
    assert c.post(f"/api/links/{link}/take-over").status_code == 409  # status ok
    set_status(rt, link, "exists-unmanaged")
    r = c.post(f"/api/links/{link}/take-over")
    assert r.status_code == 202 and params_of(rt, r.json()["job_id"]) == {"link_id": link, "takeover": True}
    assert c.post("/api/links/999/take-over").status_code == 404


def test_an_invalid_mode_or_provider_is_a_422_with_string_loc_items(rt, c):
    link = link_id(rt)
    bad = c.put(f"/api/links/{link}/mode", json={"mode": "sideways"})
    assert bad.status_code == 422 and bad.json()["code"] == "validation_error"
    assert bad.json()["detail"]["errors"][0]["loc"] == ["body", "mode"]
    assert c.put("/api/links/999/mode", json={"mode": "off"}).status_code == 404
    prov = c.put("/api/apps/linkapi/links/provider", json={"capability": "arr:tv", "provider": "linkprov"})
    assert prov.status_code == 422 and prov.json()["detail"]["errors"][0]["loc"] == ["body", "provider"]
    assert c.put("/api/apps/nope/links/provider", json={"capability": "x", "provider": "y"}).status_code == 404
    assert c.put("/api/apps/linkapi/links/provider", json={"capability": "x"}).status_code == 422


def test_provider_choice_queues_a_switch_and_is_null_when_unchanged(rt, c, monkeypatch):
    monkeypatch.setattr(reconcile, "set_provider", lambda *a, **k: 5 if a[3] == "new" else None)
    url = "/api/apps/linkapi/links/provider"
    r = c.put(url, json={"capability": "arr:tv", "provider": "new"})
    assert r.status_code == 202 and r.json() == {"job_id": 5}
    same = c.put(url, json={"capability": "arr:tv", "provider": "old"})
    assert same.status_code == 200 and same.json() == {"job_id": None}


def test_test_is_synchronous_and_writes_nothing(rt, c, monkeypatch):
    class Http:
        def get(self, path, **kw):
            return SimpleNamespace(status=200)

    real = reconcile.build_context

    def build(*a, **k):
        ctx = real(*a, **k)
        ctx.provider = SimpleNamespace(secret=ctx.provider.secret, http=Http())
        return ctx

    monkeypatch.setattr(reconcile, "build_context", build)
    r = c.post(f"/api/links/{link_id(rt)}/test")
    assert r.status_code == 200 and r.json() == {"ok": True, "message": "linkprov answered 200", "writes": 0, "checked": True}
    assert rt.runner.list(status="queued") == []
    assert c.post("/api/links/999/test").status_code == 404


def test_test_link_turns_an_unbuildable_context_into_a_result(rt, c, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("no context")

    monkeypatch.setattr(reconcile, "build_context", boom)
    out = reconcile.test_link(rt, link_id(rt))
    assert out == {"ok": False, "message": "linkprov could not be checked: RuntimeError", "writes": 0,
                   "checked": True}
    r = c.post(f"/api/links/{link_id(rt)}/test")
    assert r.status_code == 200 and r.json()["ok"] is False
