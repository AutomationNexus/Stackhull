"""The links panel contract over the links routes and reconciler."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _api_helpers import Api
from _links_helpers import LinkCtx, healthy, link_runtime, rows

from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import redeploy
from stackhull.lifecycle.hooks import HookResult, ManagedRef
from stackhull.links import reconcile

ALL = ("linkprov", "linkapi", "linkfile")


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    monkeypatch.setattr(redeploy, "restart_app", lambda ctx, app_id: None)
    runtime.runner = JobRunner(runtime)  # not started: jobs stay queued
    runtime.store = SimpleNamespace(add_listener=lambda fn: None)
    reconcile.sync(LinkCtx(runtime))
    yield runtime
    runtime.db.close()


@pytest.fixture
def c(rt):
    return Api(rt).client()


def link_id(rt, consumer="linkapi"):
    return next(r["id"] for r in rows(rt) if r["consumer"] == consumer)


def row_of(rt, link):
    return next(r for r in rows(rt) if r["id"] == link)


def set_status(rt, link, status):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET status = ? WHERE id = ?", (status, link))


def test_the_matrix_and_the_per_app_list(rt, c):
    every = c.get("/api/links").json()
    assert sorted((r["consumer"], r["provider"]) for r in every) == [("linkapi", "linkprov"), ("linkfile", "linkprov")]
    assert all(r["mode"] == "auto" and r["status"] == "ok" for r in every)
    assert {r["consumer"] for r in c.get("/api/apps/linkprov/links").json()} == {"linkapi", "linkfile"}
    assert [r["consumer"] for r in c.get("/api/apps/linkfile/links").json()] == ["linkfile"]


def test_mode_off_deletes_only_the_managed_refs(rt, c, monkeypatch):
    link = link_id(rt)
    assert json.loads(row_of(rt, link)["managed_refs_json"]) == [
        {"kind": "indexer", "id": "1", "name": "Linkprov (CS)"}]
    seen = []

    def phase(ctx, app, name, **kw):
        seen.append((app, name, [r.id for r in kw["link"].managed_refs]))
        return HookResult(True, "ok")

    monkeypatch.setattr(reconcile, "run_phase", phase)
    job = c.put(f"/api/links/{link}/mode", json={"mode": "off"}).json()["job_id"]
    assert job is not None
    reconcile._job(LinkCtx(rt), {"link_id": link, "unlink": True})
    assert seen == [("linkapi", "unlink_arr_tv", ["1"])]  # only what StackHull recorded is handed to the unlink hook
    got = row_of(rt, link)
    assert (got["mode"], got["status"], got["managed_refs_json"]) == ("off", "inactive", "[]")
    other = row_of(rt, link_id(rt, "linkfile"))
    assert (other["mode"], other["status"]) == ("auto", "ok")  # the other link is untouched


def test_test_makes_zero_writes_in_either_app(rt, c, monkeypatch):
    class Http:
        calls = 0

        def get(self, path, **kw):
            Http.calls += 1
            return SimpleNamespace(status=200)

        def __getattr__(self, name):  # any write verb would fail the test
            raise AssertionError(f"write attempted: {name}")

    real = reconcile.build_context

    def build(*a, **k):
        ctx = real(*a, **k)
        ctx.provider = SimpleNamespace(secret=ctx.provider.secret, http=Http())
        return ctx

    monkeypatch.setattr(reconcile, "build_context", build)
    before = rows(rt)
    r = c.post(f"/api/links/{link_id(rt)}/test")
    assert r.status_code == 200 and r.json()["writes"] == 0 and r.json()["ok"] is True
    assert rows(rt) == before and rt.runner.list(status="queued") == []
    assert Http.calls == 1


def test_take_over_rules_and_the_recorded_ref(rt, c, monkeypatch):
    link = link_id(rt)
    for status in ("ok", "pending", "error", "inactive"):
        set_status(rt, link, status)
        assert c.post(f"/api/links/{link}/take-over").status_code == 409, status
    set_status(rt, link, "conflict")
    assert any(r["hint"] for r in c.get("/api/links").json())
    r = c.post(f"/api/links/{link}/take-over")
    assert r.status_code == 202
    monkeypatch.setattr(reconcile, "run_phase",
                        lambda *a, **k: HookResult(True, "ok", value=[ManagedRef("indexer", "7", "Linkprov (CS)")]))
    reconcile.sync(LinkCtx(rt), {"link_id": link}, takeover=True)
    assert json.loads(row_of(rt, link)["managed_refs_json"]) == [
        {"kind": "indexer", "id": "7", "name": "Linkprov (CS)"}]
    act = rt.db.connection().execute("SELECT detail_json FROM activity WHERE action = 'link.takeover'").fetchone()
    assert "Linkprov (CS)" in act[0]


def test_sync_all_takes_the_app_locks_in_sorted_order(rt, c):
    r = c.post("/api/links/sync-all")
    assert r.status_code == 202
    ctx = LinkCtx(rt)
    reconcile.sync(ctx)
    assert ctx.locks, "sync took no locks"
    assert all(list(names) == sorted(names) for names in ctx.locks)  # a pair is always taken sorted
    consumers = [n[0] for n in ctx.locks if len(n) == 2]
    assert consumers == sorted(consumers)  # consumers are walked in sorted order


def test_the_list_names_the_entries_mode_off_would_delete(rt, c):
    link = link_id(rt)
    got = next(r for r in c.get("/api/links").json() if r["id"] == link)
    assert got["managed"] == [{"kind": "indexer", "id": "1", "name": "Linkprov (CS)"}]
    with rt.db.transaction() as conn:
        conn.execute("UPDATE links SET managed_refs_json = '[]' WHERE id = ?", (link,))
    assert next(r for r in c.get("/api/apps/linkapi/links").json() if r["id"] == link)["managed"] == []
