"""The container stats sampler and the ``system``/``apps`` stats routes."""

from __future__ import annotations

import threading

import pytest
from _api_helpers import make_api
from _proc_helpers import Reader

from stackhull.core.hoststats import HostStats
from stackhull.docker import stats as cstats
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.fake import FakeDocker
from stackhull.docker.stats import StatsSampler, cpu_percent, parse
from stackhull.net.ports import APP_LABEL


def doc(total=0, system=0, usage=0, limit=0, inactive=0, key="inactive_file"):
    return {
        "cpu_stats": {"cpu_usage": {"total_usage": total}, "system_cpu_usage": system, "online_cpus": 2},
        "memory_stats": {"usage": usage, "limit": limit, "stats": {key: inactive}},
        "networks": {"eth0": {"rx_bytes": 10, "tx_bytes": 20}, "eth1": {"rx_bytes": 1, "tx_bytes": 2}},
        "blkio_stats": {"io_service_bytes_recursive": [
            {"op": "Read", "value": 100}, {"op": "Write", "value": 50}, {"op": "Read", "value": 5},
        ]},
    }  # fmt: skip


def daemon(*names, app="web"):
    d = FakeDocker()
    for n in names:
        d.add_container(n, labels={MANAGED_LABEL: "true", APP_LABEL: app})
    return d


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def sampler_threads() -> set[threading.Thread]:
    """The live sampler threads of this process.

    Another test's sampler (an API test that polled a stats route) may still be idling out (it
    ends ``IDLE`` seconds after its last poll), so a test compares against what ran before it.
    """
    return {t for t in threading.enumerate() if t.name == "cs-stats"}


def test_parse_leaves_the_page_cache_out_of_memory():
    row = parse(doc(usage=1000, limit=4000, inactive=400))
    assert (row["memory_used"], row["memory_limit"], row["memory_percent"]) == (600, 4000, 15.0)
    old = parse(doc(usage=1000, limit=4000, inactive=100, key="total_inactive_file"))  # cgroup v1
    assert old["memory_used"] == 900
    assert (row["net_rx_bytes"], row["net_tx_bytes"]) == (11, 22)
    assert (row["block_read_bytes"], row["block_write_bytes"]) == (105, 50)


def test_parse_page_cache_matches_the_docker_cli():
    v1 = doc(usage=1000, limit=4000)
    v1["memory_stats"]["stats"] = {"total_inactive_file": 300, "inactive_file": 100}
    assert parse(v1)["memory_used"] == 700  # cgroup v1: the hierarchical count, as `docker stats`
    assert parse(doc(usage=100, limit=4000, inactive=400))["memory_used"] == 100  # cache not below usage: kept


def test_cpu_percent_needs_two_samples():
    assert cpu_percent(None, (200, 1000, 2)) is None
    assert cpu_percent((100, 500, 2), (200, 1000, 2)) == 40.0
    assert cpu_percent((100, 500, 2), (200, 500, 2)) is None  # the host counter did not move


def test_tick_caches_one_row_per_running_container_and_cpu_comes_from_two_samples():
    d = daemon("cs-web", "cs-web-db")
    d.add_container("cs-off", status="exited", labels={MANAGED_LABEL: "true", APP_LABEL: "web"})
    d.add_container("other", labels={})  # not managed: never sampled
    clock = Clock()
    s = StatsSampler(d, clock=clock)
    d.script_stats("cs-web", doc(total=100, system=500))
    s.tick()
    rows = list(s._cache.values())
    assert sorted(r["name"] for r in rows) == ["cs-web", "cs-web-db"]
    assert {r["name"]: r["cpu_percent"] for r in rows} == {"cs-web": None, "cs-web-db": None}
    clock.now += 5
    d.script_stats("cs-web", doc(total=200, system=1000))
    s.tick()
    row = s._cache["cs-web"]
    assert row["cpu_percent"] == 40.0 and row["app"] == "web"
    assert [c.args["container"] for c in d.calls if c.method == "stats"].count("cs-off") == 0
    s.stop()


def test_loop_samples_every_interval_and_goes_to_sleep_after_the_idle_minute():
    d = daemon("cs-web")
    clock = Clock()

    def wait(seconds):
        clock.now += seconds
        return False

    s = StatsSampler(d, clock=clock, wait=wait)
    s._polled = clock()
    s._loop()  # runs here: it ends by itself when nobody polled for IDLE seconds
    ticks = [c for c in d.calls if c.method == "list_containers"]
    assert len(ticks) == int(cstats.IDLE // cstats.INTERVAL) + 1  # t = 0, 5, ... 60
    assert s._thread is None and s._cache == {} and s._at is None


def test_at_most_four_stats_calls_run_at_once():
    names = [f"cs-web-{i}" for i in range(10)]
    d = daemon(*names)
    lock, state = threading.Lock(), {"calls": 0, "now": 0, "max": 0}
    full, crowded = threading.Event(), threading.Event()  # WORKERS calls in flight / more than that

    def held():
        with lock:
            state["calls"] += 1
            first = state["calls"] <= cstats.WORKERS
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
            if state["now"] >= cstats.WORKERS:
                full.set()
            if state["now"] > cstats.WORKERS:
                crowded.set()
        if first:
            # The first WORKERS calls return only once all of them are in, so they overlap for certain.
            # They then stay in briefly, so a pool that allowed more would start a further call. A
            # correct pool never sets ``crowded``: this wait can only miss a bug, never fail a run.
            full.wait(10)
            crowded.wait(0.05)
        with lock:
            state["now"] -= 1
        return doc()

    for n in names:
        d.script_stats(n, held)
    StatsSampler(d).tick()
    assert full.is_set(), f"never {cstats.WORKERS} stats calls at once (at most {state['max']})"
    assert 1 < state["max"] <= cstats.WORKERS


def test_a_failing_container_does_not_drop_the_others():
    d = daemon("cs-web", "cs-web-db")
    d.script_stats("cs-web", lambda: (_ for _ in ()).throw(RuntimeError("gone")))
    s = StatsSampler(d)
    s.tick()
    assert list(s._cache) == ["cs-web-db"]


def test_poll_starts_the_thread_lazily_and_stop_leaves_none_behind():
    d = daemon("cs-web")
    before, sampled = sampler_threads(), threading.Event()

    def wait(seconds):  # the sampler's own wait, plus a signal: a round of samples is cached
        sampled.set()
        return s._halt.wait(seconds)

    s = StatsSampler(d, wait=wait)
    assert not s.running and sampler_threads() <= before
    s.poll()  # the first poll starts the thread...
    started = sampler_threads() - before
    assert s.running and len(started) == 1
    (thread,) = started
    assert sampled.wait(10), "the sampler thread never finished its first round"
    rows, age = s.poll()  # ...and a later poll returns what it sampled
    assert [r["name"] for r in rows] == ["cs-web"] and age is not None and age >= 0
    s.stop()
    assert not s.running and not thread.is_alive()
    assert sampler_threads() <= before
    s.poll()  # a stopped sampler never restarts
    assert not s.running
    assert sampler_threads() <= before


@pytest.fixture
def api(cli):
    a = make_api(cli, apps={"web": {}, "alpha": {}})
    a.app.state.host_stats = HostStats(Reader(disks={}), sleep=lambda s: None)
    yield a
    if a.app.state.stats_sampler is not None:
        a.app.state.stats_sampler.stop()


def _seed(api):
    d = api.rt.docker
    for n, app in (("cs-web", "web"), ("cs-web-db", "web"), ("cs-alpha", "alpha")):
        d.add_container(n, labels={MANAGED_LABEL: "true", APP_LABEL: app})
    s = cstats.sampler_for(api.app, d)
    s.tick()
    return s


def test_system_stats_shape(api):
    _seed(api)
    body = api.client().get("/api/system/stats").json()
    assert set(body) == {"host", "containers", "age_seconds"}
    assert body["host"]["available"] is True and body["host"]["cpu_percent"] == 50.0
    assert sorted(c["name"] for c in body["containers"]) == ["cs-alpha", "cs-web", "cs-web-db"]
    assert body["age_seconds"] is not None
    assert {d["name"] for d in body["host"]["disks"]} <= {"config", "data", "state", "backup"}


def test_system_stats_without_proc_and_before_any_sample(api):
    api.app.state.host_stats = HostStats(Reader(proc=False))
    body = api.client().get("/api/system/stats").json()
    assert body["host"]["available"] is False and body["host"]["memory"] is None
    assert body["containers"] == [] and body["age_seconds"] is None


def test_app_stats_filters_to_the_app_and_rejects_unknown(api):
    _seed(api)
    c = api.client()
    rows = c.get("/api/apps/web/stats").json()["containers"]
    assert sorted(r["name"] for r in rows) == ["cs-web", "cs-web-db"]
    assert c.get("/api/apps/nope/stats").status_code == 404
    assert api.client(token=False).get("/api/apps/web/stats").status_code == 401


def test_shutdown_stops_the_sampler_thread(api):
    from stackhull.api import lifespan

    before = sampler_threads()
    s = _seed(api)
    api.client().get("/api/system/stats")  # a poll starts the thread
    started = sampler_threads() - before
    assert s.running and len(started) == 1
    (thread,) = started
    lifespan._stop(api.app, None)
    assert not s.running and not thread.is_alive()
    assert sampler_threads() <= before
