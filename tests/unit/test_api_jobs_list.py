"""``GET /api/jobs`` filters (``kind``, ``actor``, ``before``) and ``JobRunner.list``."""

from __future__ import annotations

import time

import pytest
from _api_helpers import make_api
from _jobs_helpers import no_locks

from stackhull.core import jobs

KINDS = ("t.alpha", "t.beta", "a.b", "axb")


@pytest.fixture
def api(cli):
    for k in KINDS:
        jobs.register_kind(k, lambda ctx, params: None, locks=no_locks)
    api = make_api(cli)
    yield api
    for k in KINDS:
        jobs._KINDS.pop(k, None)


def seed(api):
    """Twelve rows with a fixed, mixed pattern; returns ``[(id, kind, actor, status, app)]``."""
    rows = []
    kinds = ["t.alpha", "t.beta", "a.b", "axb"]
    actors = ["operator", "scheduler", "system"]
    statuses = ["succeeded", "failed", "queued"]
    for i in range(12):
        kind, actor, status = kinds[i % 4], actors[i % 3], statuses[i % 3]
        app = "app-a" if i % 2 == 0 else None
        job_id, _ = api.rt.runner._insert(kind, {}, app, actor, status)
        rows.append((job_id, kind, actor, status, app))
    return rows


def ids(r):
    assert r.status_code == 200, r.text
    return [j["id"] for j in r.json()["jobs"]]


def test_kind_filter(api):
    rows = seed(api)
    want = [r[0] for r in reversed(rows) if r[1] == "t.alpha"]
    assert want and ids(api.client().get("/api/jobs?kind=t.alpha")) == want


def test_actor_filter(api):
    rows = seed(api)
    got = api.client().get("/api/jobs?actor=scheduler").json()["jobs"]
    assert got and {j["actor"] for j in got} == {"scheduler"}
    assert [j["id"] for j in got] == [r[0] for r in reversed(rows) if r[2] == "scheduler"]


def test_before_cursor_pages_without_gap_or_duplicate(api):
    rows = seed(api)
    c = api.client()
    everything = [r[0] for r in reversed(rows)]
    first = ids(c.get(f"/api/jobs?before={everything[3]}"))
    assert first == everything[4:]
    seen, before = [], None
    while True:
        url = "/api/jobs?limit=5" + (f"&before={before}" if before else "")
        page = ids(c.get(url))
        if not page:
            break
        assert page == sorted(page, reverse=True)
        seen += page
        before = page[-1]
    assert seen == everything


def test_filters_combine(api):
    rows = seed(api)
    c = api.client()
    # add a second wave so several rows share kind + actor + status + app
    for _ in range(3):
        for _ in range(4):
            rows.append((api.rt.runner._insert("t.alpha", {}, "app-a", "operator", "succeeded")[0],
                         "t.alpha", "operator", "succeeded", "app-a"))
        api.rt.runner._insert("t.beta", {}, "app-a", "operator", "succeeded")
    match = [r[0] for r in reversed(rows)
             if r[1:] == ("t.alpha", "operator", "succeeded", "app-a")]  # fmt: skip
    assert len(match) >= 12
    base = "/api/jobs?kind=t.alpha&actor=operator&status=succeeded&app_id=app-a"
    assert ids(c.get(base + "&limit=500")) == match
    cut = match[3]
    assert ids(c.get(f"{base}&before={cut}&limit=4")) == match[4:8]
    other = "/api/jobs?kind=t.alpha&status=succeeded"
    assert ids(c.get(other + "&actor=system&app_id=app-a")) == []
    assert ids(c.get(other + "&actor=operator&app_id=nope")) == []


def test_defaults_unchanged(api):
    rows = seed(api)
    c = api.client()
    assert ids(c.get("/api/jobs")) == [r[0] for r in reversed(rows)]
    assert ids(c.get("/api/jobs?limit=3")) == [r[0] for r in reversed(rows)][:3]


@pytest.mark.parametrize("query", [
    "actor=root", "kind=BAD%20KIND", "kind=", "before=0", "before=-3", "before=abc",
    "kind=x'%20OR%20'1'='1", "kind=" + "a" * 81, "before=9223372036854775808",
])  # fmt: skip
def test_invalid_parameters_are_422(api, query):
    seed(api)
    r = api.client().get(f"/api/jobs?{query}")
    assert r.status_code == 422 and "code" in r.json()


def test_before_int64_boundary_is_accepted(api):
    rows = seed(api)
    assert ids(api.client().get(f"/api/jobs?before={2**63 - 1}")) == [r[0] for r in reversed(rows)]


def test_unknown_wellformed_kind_is_empty(api):
    seed(api)
    r = api.client().get("/api/jobs?kind=no.such-kind")
    assert (r.status_code, r.json()) == (200, {"jobs": []})


def test_underscore_and_percent_are_not_wildcards(api):
    seed(api)
    c = api.client()
    assert ids(c.get("/api/jobs?kind=a_b")) == []
    assert ids(c.get("/api/jobs?kind=a.b")) != []
    assert c.get("/api/jobs?kind=a%25").status_code == 422


def test_runner_list_new_keywords(api):
    rows = seed(api)
    runner = api.rt.runner
    assert [j.id for j in runner.list(kind="t.beta")] == [r[0] for r in reversed(rows) if r[1] == "t.beta"]
    assert {j.actor for j in runner.list(actor="system")} == {"system"}
    cut = rows[5][0]
    assert [j.id for j in runner.list(before=cut)] == [r[0] for r in reversed(rows) if r[0] < cut]
    assert len(runner.list()) == 12 and len(runner.list(kind=None, actor=None, before=None)) == 12


def test_rare_kind_scan_is_fast(api):
    conn = api.rt.runner.db.connection()
    with api.rt.runner.db.transaction() as c:
        c.executemany(
            "INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path) "
            "VALUES (?,?,?,?,?,?,'')",
            [("t.beta", None, "{}", "succeeded", "2026-01-01T00:00:00Z", "system")] * 50_000,
        )
        c.execute("UPDATE jobs SET kind = 't.alpha' WHERE id = (SELECT MIN(id) FROM jobs)")
    del conn
    start = time.perf_counter()
    rows = api.rt.runner.list(kind="t.alpha")
    elapsed = time.perf_counter() - start
    print(f"rare-kind scan of 50000 rows: {elapsed * 1000:.1f} ms")
    assert len(rows) == 1
    assert elapsed < 0.05
