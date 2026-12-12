"""The 60-second stats history sampler and ``GET /api/system/stats/history``."""

from __future__ import annotations

import time

import pytest
from _api_helpers import make_api
from _proc_helpers import Reader

from stackhull.core import stats_history
from stackhull.core.db import Database
from stackhull.core.hoststats import HostStats
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.net.ports import APP_LABEL

PATH = "/api/system/stats/history"


@pytest.fixture
def api(cli):
    """A configured app whose registry knows web and alpha; the live endpoint keeps its own reader."""
    a = make_api(cli, apps={"web": {}, "alpha": {}})
    a.app.state.host_stats = HostStats(Reader(disks={}), sleep=lambda s: None)
    yield a


def _doc(usage=0, limit=0, rx=0, tx=0):
    return {
        "cpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0, "online_cpus": 1},
        "memory_stats": {"usage": usage, "limit": limit, "stats": {}},
        "networks": {"eth0": {"rx_bytes": rx, "tx_bytes": tx}},
    }


def _containers(rt):
    d = rt.docker
    for name, app in (("cs-web", "web"), ("cs-web-db", "web"), ("cs-alpha", "alpha")):
        d.add_container(name, labels={MANAGED_LABEL: "true", APP_LABEL: app})


def _seed(rt, *, hours=24, step=60, apps=("web", "alpha")):
    """Insert one host row and one row per app per ``step`` seconds across ``hours`` hours."""
    now = time.time()
    with rt.db.transaction() as conn:
        for i in range(0, hours * 3600, step):
            at = now - (hours * 3600) + i
            conn.execute(
                "INSERT INTO stats_host(at, cpu_percent, mem_used, mem_total) VALUES (?,?,?,?)",
                (at, 10.0, 50, 100),
            )
            for app in apps:
                conn.execute(
                    "INSERT INTO stats_container(at, app, cpu_percent, mem_used, mem_limit, "
                    "net_rx_bytes, net_tx_bytes) VALUES (?,?,?,?,?,?,?)",
                    (at, app, 5.0, 10, 20, 30, 40),
                )


# -- the sampler job -----------------------------------------------------------------------


def test_sample_inserts_host_and_aggregated_app_rows(api, monkeypatch):
    rt = api.rt
    rt.stats_history_host = HostStats(Reader(), sleep=lambda s: None)
    _containers(rt)
    rt.docker.script_stats("cs-web", _doc(usage=100, limit=4000, rx=10, tx=20))
    rt.docker.script_stats("cs-web-db", _doc(usage=50, limit=2000, rx=1, tx=2))
    rt.docker.script_stats("cs-alpha", _doc(usage=7, limit=1000))
    clock = [1000.0]
    monkeypatch.setattr(stats_history, "_clock", lambda: clock[0])

    assert stats_history.sample(rt) == {"host": 1, "apps": 2}
    conn = rt.db.connection()
    assert conn.execute("SELECT COUNT(*) FROM stats_host").fetchone()[0] == 1
    rows = {r["app"]: r for r in conn.execute("SELECT * FROM stats_container")}
    assert set(rows) == {"web", "alpha"}
    # the app's two containers aggregate onto one row (the table's key is (at, app))
    assert (rows["web"]["mem_used"], rows["web"]["mem_limit"]) == (150, 6000)
    assert (rows["web"]["net_rx_bytes"], rows["web"]["net_tx_bytes"]) == (11, 22)

    clock[0] += 60  # a second run a minute later adds a fresh set of rows
    assert stats_history.sample(rt) == {"host": 1, "apps": 2}
    assert conn.execute("SELECT COUNT(*) FROM stats_host").fetchone()[0] == 2
    per_app = dict(conn.execute("SELECT app, COUNT(*) FROM stats_container GROUP BY app").fetchall())
    assert per_app == {"web": 2, "alpha": 2}


def test_sample_without_proc_still_records_containers(api, monkeypatch):
    rt = api.rt
    rt.stats_history_host = HostStats(Reader(proc=False), sleep=lambda s: None)  # no /proc, as on Windows
    _containers(rt)
    monkeypatch.setattr(stats_history, "_clock", lambda: 1000.0)
    assert stats_history.sample(rt) == {"host": 0, "apps": 2}
    assert rt.db.connection().execute("SELECT COUNT(*) FROM stats_host").fetchone()[0] == 0


def test_a_failed_docker_list_leaves_a_gap_instead_of_re_stamping_stale_rows(api, monkeypatch):
    rt = api.rt
    rt.stats_history_host = HostStats(Reader(), sleep=lambda s: None)
    _containers(rt)
    for name in ("cs-web", "cs-web-db", "cs-alpha"):
        rt.docker.script_stats(name, _doc(usage=100, limit=4000))
    clock = [1000.0]
    monkeypatch.setattr(stats_history, "_clock", lambda: clock[0])
    assert stats_history.sample(rt) == {"host": 1, "apps": 2}

    # The cache keeps the previous round when the container list fails; recording it now would chart
    # yesterday's figures as this minute's. The sampler must leave container rows alone instead.
    rt.docker.fail_next("list_containers", OSError("daemon restart"))
    clock[0] += 60
    assert stats_history.sample(rt) == {"host": 1, "apps": 0}
    conn = rt.db.connection()
    assert conn.execute("SELECT COUNT(*) FROM stats_host").fetchone()[0] == 2  # the host half still records
    assert conn.execute("SELECT COUNT(*) FROM stats_container").fetchone()[0] == 2  # web + alpha, one round only
    assert conn.execute("SELECT MAX(at) FROM stats_container").fetchone()[0] == 1000.0


def test_prune_drops_expired_rows_and_keeps_the_newest_cap(api, monkeypatch):
    rt = api.rt
    rt.stats_history_host = HostStats(Reader(proc=False), sleep=lambda s: None)  # this run adds no host row
    now = 100 * 24 * 3600.0
    monkeypatch.setattr(stats_history, "_clock", lambda: now)
    day = 24 * 3600
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO stats_host(at, mem_used, mem_total) VALUES (?,?,?)",
                     (now - 8 * day, 1, 100))  # older than 7 days: dropped
        for i in range(6):
            conn.execute("INSERT INTO stats_host(at, mem_used, mem_total) VALUES (?,?,?)",
                         (now - i * 60, 2, 100))  # fmt: skip
        conn.execute(
            "INSERT INTO stats_container(at, app, mem_used, mem_limit, net_rx_bytes, net_tx_bytes) "
            "VALUES (?,?,?,?,?,?)", (now - 2 * day, "web", 1, 1, 0, 0))  # fmt: skip
        conn.execute(
            "INSERT INTO stats_container(at, app, mem_used, mem_limit, net_rx_bytes, net_tx_bytes) "
            "VALUES (?,?,?,?,?,?)", (now - 60, "web", 1, 1, 0, 0))  # fmt: skip
    monkeypatch.setattr(stats_history, "HOST_CAP", 3)
    monkeypatch.setattr(stats_history, "CONTAINER_CAP", 1)

    stats_history.sample(rt)

    conn = rt.db.connection()
    host_ats = [r["at"] for r in conn.execute("SELECT at FROM stats_host ORDER BY at DESC")]
    assert host_ats == [now, now - 60, now - 120]  # the cap keeps the newest three
    container_ats = [r["at"] for r in conn.execute("SELECT at FROM stats_container ORDER BY at DESC")]
    assert container_ats == [now - 60]  # the two-day row expired, the cap keeps the newest one


# -- the endpoint --------------------------------------------------------------------------


def test_history_on_a_fresh_db_is_empty(api):
    body = api.client().get(PATH).json()
    assert body["range"] == "1h" and body["host"] == []
    assert body["apps"] == [] and body["note"] is None
    assert api.client(token=False).get(PATH).status_code == 401
    assert api.client().get(PATH, params={"range": "2h"}).status_code == 422


def test_history_is_bucket_averaged_to_at_most_240_points(api):
    _seed(api.rt, hours=24, step=60)  # 1440 rows per series over the last day
    body = api.client().get(PATH, params={"range": "24h"}).json()
    bucket = 362  # ceil(86400 / (MAX_POINTS - 1))
    assert 0 < len(body["host"]) <= stats_history.MAX_POINTS
    assert {p["at"] % bucket for p in body["host"]} == {0}  # bucket-aligned timestamps
    assert all(p["mem_percent"] == 50.0 and p["cpu_percent"] == 10.0 for p in body["host"])
    web = next(a for a in body["apps"] if a["app"] == "web")
    assert 0 < len(web["points"]) <= stats_history.MAX_POINTS
    assert {p["at"] % bucket for p in web["points"]} == {0}


def test_history_app_filter_and_notes(api):
    _seed(api.rt, hours=2, step=60)
    c = api.client()

    one = c.get(PATH, params={"range": "1h", "app": "alpha"}).json()
    assert [a["app"] for a in one["apps"]] == ["alpha"]

    # 7d omits app history entirely; asking for an app over it explains why
    wide = c.get(PATH, params={"range": "7d"}).json()
    assert "apps" not in wide and wide["note"] is None
    wide_app = c.get(PATH, params={"range": "7d", "app": "web"}).json()
    assert "apps" not in wide_app and "24 hours" in wide_app["note"]

    # 24h is the widest range that still serves app history
    day = c.get(PATH, params={"range": "24h", "app": "web"}).json()
    assert [a["app"] for a in day["apps"]] == ["web"] and day["note"] is None

    # an app the registry no longer knows is dropped
    unknown = c.get(PATH, params={"range": "1h", "app": "ghost"}).json()
    assert unknown["apps"] == []


def test_history_survives_a_new_database_connection(api, monkeypatch):
    rt = api.rt
    rt.stats_history_host = HostStats(Reader(proc=False), sleep=lambda s: None)
    _containers(rt)
    monkeypatch.setattr(stats_history, "_clock", lambda: 1000.0)
    stats_history.sample(rt)

    reopened = Database(rt.paths.db)
    try:
        reopened.migrate()
        assert reopened.connection().execute(
            "SELECT COUNT(*) FROM stats_container"
        ).fetchone()[0] == 2
    finally:
        reopened.close()
