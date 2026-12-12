"""WP-339a: GET /api/metrics, the daemon's own health as Prometheus text."""

from __future__ import annotations

import re
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from _api_helpers import BRIDGE, make_api
from _auth_helpers import PASSWORD, USER, Browser, setup_admin

from stackhull import __version__
from stackhull.api.app import api_routes
from stackhull.api.deps import PUBLIC_ROUTES
from stackhull.api.routers import metrics as metrics_router
from stackhull.api.sse import StreamLimiter
from stackhull.core import redaction
from stackhull.core.scheduler import Interval, Scheduler

CT = "text/plain; version=0.0.4; charset=utf-8"
FAMILIES = [
    "cs_build_info", "cs_process_open_fds", "cs_process_threads", "cs_db_connections", "cs_jobs",
    "cs_jobs_oldest_queued_seconds", "cs_jobs_failed_24h", "cs_scheduler_alive",
    "cs_scheduler_lag_seconds", "cs_sse_job_subscribers", "cs_log_streams", "cs_shell_sessions",
]


@pytest.fixture
def api(cli):
    return make_api(cli)


def _iso(delta: timedelta) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _seed(api, status, created=None, finished=None, error=None, app_id=None):
    created = created or _iso(timedelta(0))
    with api.rt.db.transaction() as conn:
        conn.execute(
            "INSERT INTO jobs (kind, app_id, status, created_at, finished_at, actor, error, log_path) "
            "VALUES ('backup', ?, ?, ?, ?, 'system', ?, 'x.log')",
            (app_id, status, created, finished, error),
        )


def _samples(body: str) -> dict[str, float]:
    out = {}
    for line in body.splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.rpartition(" ")
            out[name] = float(value)
    return out


def _get(api):
    return api.client().get("/api/metrics")


def test_all_families_with_help_and_type_before_samples(api, monkeypatch):
    r = _get(api)
    assert r.status_code == 200 and r.headers["content-type"] == CT
    lines = r.text.splitlines()
    for fam in FAMILIES:
        if fam == "cs_process_open_fds" and not metrics_router.fds_readable():
            continue
        h = [i for i, ln in enumerate(lines) if ln.startswith(f"# HELP {fam} ")]
        t = [i for i, ln in enumerate(lines) if ln == f"# TYPE {fam} gauge"]
        s = [i for i, ln in enumerate(lines) if re.match(rf"{fam}(\{{| )", ln)]
        assert len(h) == 1 and len(t) == 1 and s, fam
        assert h[0] < t[0] < min(s)
    monkeypatch.setattr(metrics_router, "fds_readable", lambda: False)
    body = _get(api).text
    assert "cs_process_open_fds" not in body
    assert "cs_process_threads" in body


def test_auth(api):
    assert ("GET", "/api/metrics") not in PUBLIC_ROUTES
    assert api.client(token=False).get("/api/metrics").status_code == 401
    assert api.client(token="wrong").get("/api/metrics").status_code == 401
    assert api.client(base=BRIDGE).get("/api/metrics").status_code == 401  # token off loopback
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.get("/api/metrics").status_code == 200
    assert PASSWORD and USER


def test_db_connections_count_live_threads_only(api):
    db = api.rt.db
    ready, stop = threading.Barrier(4), threading.Event()

    def work():
        db.connection()
        ready.wait()
        stop.wait()

    threads = [threading.Thread(target=work) for _ in range(3)]
    for t in threads:
        t.start()
    ready.wait()
    live = db.open_connections()
    stop.set()
    for t in threads:
        t.join()
    assert live >= 3
    assert db.open_connections() < live  # dead owners are not counted before any sweep


def test_job_gauges_match_seeded_rows(api):
    s = _samples(_get(api).text)
    assert s['cs_jobs{status="queued"}'] == 0 and s['cs_jobs{status="running"}'] == 0
    assert s["cs_jobs_oldest_queued_seconds"] == 0 and s["cs_jobs_failed_24h"] == 0
    _seed(api, "queued", created=_iso(-timedelta(seconds=100)))
    _seed(api, "queued")
    _seed(api, "running")
    _seed(api, "failed", finished=_iso(-timedelta(hours=1)))
    _seed(api, "failed", finished=_iso(-timedelta(hours=25)))
    _seed(api, "succeeded", finished=_iso(-timedelta(hours=1)))
    s = _samples(_get(api).text)
    assert s['cs_jobs{status="queued"}'] == 2 and s['cs_jobs{status="running"}'] == 1
    assert 95 <= s["cs_jobs_oldest_queued_seconds"] <= 130
    assert s["cs_jobs_failed_24h"] == 1


def test_no_secret_or_app_id_in_the_body(api):
    redaction.register_secret_value("metrics-secret-value-1")
    _seed(api, "failed", finished=_iso(-timedelta(hours=1)), error="boom metrics-secret-value-1",
          app_id="secretapp")
    body = _get(api).text
    assert "metrics-secret-value-1" not in body and "secretapp" not in body
    assert set(re.findall(r'(\w+)="', body)) == {"version", "status"}
    assert f'cs_build_info{{version="{__version__}"}} 1' in body


def test_scheduler_gauges(api):
    assert _samples(_get(api).text)["cs_scheduler_alive"] == 0
    now = datetime(2026, 6, 1, 12, 0).astimezone()
    clock = SimpleNamespace(now=lambda: now)
    s = Scheduler(SimpleNamespace(settings=SimpleNamespace(), store=SimpleNamespace(add_listener=lambda f: None)),
                  clock=clock)
    assert s.lag_seconds(now) == 0.0
    s.register("a", Interval(60), lambda rt: None)
    s._entries["a"].next = now.timestamp() - 42  # an overdue entry
    s._entries["b"] = type(s._entries["a"])("b", Interval(60), lambda rt: None, next=now.timestamp() + 5)
    assert s.lag_seconds(now) == pytest.approx(42)
    api.app.state.scheduler = SimpleNamespace(alive=True, lag_seconds=lambda n: 7.0)
    got = _samples(_get(api).text)
    assert got["cs_scheduler_alive"] == 1 and got["cs_scheduler_lag_seconds"] == 7


def test_streams_and_shells(api):
    s = _samples(_get(api).text)
    assert s["cs_sse_job_subscribers"] == 0 and s["cs_log_streams"] == 0 and s["cs_shell_sessions"] == 0
    lim = StreamLimiter()
    assert lim.count() == 0
    release = lim.acquire("k")
    assert lim.count() == 1
    release()
    assert lim.count() == 0
    api.app.state.log_streams.acquire("k1")
    api.app.state.shell_sessions = SimpleNamespace(live=lambda: [object(), object()])
    s = _samples(_get(api).text)
    assert s["cs_log_streams"] == 1 and s["cs_shell_sessions"] == 2


def test_label_escaping_and_trailing_newline(api):
    assert metrics_router.escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert _get(api).text.endswith("\n")


def test_route_registered_and_in_schema():
    assert "/api/metrics" in {r.path for r in api_routes()}
    import json

    from stackhull.api.openapi import SCHEMA_PATH

    assert "/api/metrics" in json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["paths"]
