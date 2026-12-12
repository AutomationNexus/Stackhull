"""The container log SSE route and its stream plumbing."""

from __future__ import annotations

import asyncio
import gc
import json
import threading
import time

import pytest
from _api_helpers import make_api

from stackhull.api import sse
from stackhull.core import journal, redaction
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.net.ports import APP_LABEL


@pytest.fixture
def api(cli):
    a = make_api(cli, apps={"web": {}, "alpha": {}})
    d = a.rt.docker
    for n, app in (("cs-web", "web"), ("cs-web-db", "web"), ("cs-alpha", "alpha")):
        d.add_container(n, labels={MANAGED_LABEL: "true", APP_LABEL: app})
    d.add_container("stray", labels={APP_LABEL: "web"})  # not managed
    yield a
    redaction.reset()


def events(resp):
    out = []
    for block in resp.text.split("\n\n"):
        if block.startswith("data: "):
            out.append(json.loads(block[6:]))
    return out


def _until(cond, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


def get(api, **params):
    return api.client().get("/api/apps/web/logs", params=params)


def test_main_and_sidecar_lines_are_marked_by_stream(api):
    d = api.rt.docker
    d.add_log_lines("cs-web", ["hello"])
    d.add_log_lines("cs-web", ["oops"], stream="stderr")
    d.add_log_lines("cs-web-db", ["sidecar line"])
    got = events(get(api))
    assert [(e["type"], e.get("stream"), e.get("line")) for e in got] == [
        ("log", "stdout", "hello"), ("log", "stderr", "oops"), ("end", None, None),
    ]
    side = events(get(api, container="db"))
    assert side[0]["line"] == "sidecar line" and side[0]["truncated"] is False


def test_another_apps_container_or_raw_name_is_refused(api):
    d = api.rt.docker
    for param in ("alpha", "cs-alpha", "stray", "nope", "../x"):
        assert get(api, container=param).status_code == 404
    assert get(api).status_code == 200
    assert api.client().get("/api/apps/nope/logs").status_code == 404
    assert not [c for c in d.calls if c.method == "log_stream" and c.args["container"] != "cs-web"]


def test_tail_above_the_cap_is_clamped_not_refused(api):
    d = api.rt.docker
    r = get(api, tail=sse.TAIL_CAP + 1000)
    assert r.status_code == 200
    assert [c.args["tail"] for c in d.calls if c.method == "log_stream"] == [sse.TAIL_CAP]
    assert get(api, tail=-1).status_code == 422


def test_a_registered_secret_is_redacted_before_the_line_is_cut(api):
    redaction.register_secret_value("test-value-1234")
    api.rt.docker.add_log_lines("cs-web", ["token=test-value-1234 ok"])
    r = get(api)
    assert "test-value-1234" not in r.text and events(r)[0]["line"]


def test_a_long_line_is_cut_and_marked():
    cutter = sse.LineCutter()
    out = cutter.feed("stdout", b"x" * (sse.LINE_CAP * 2) + b"\nshort\n")
    assert out[0][2] is True and len(out[0][1]) <= sse.LINE_CAP + 64
    assert out[1] == ("stdout", "short", False)


def test_the_ninth_stream_gets_429_and_a_closed_one_frees_a_slot(api):
    lim = api.app.state.log_streams
    held = [lim.acquire("operator") for _ in range(sse.MAX_STREAMS)]
    assert all(held)
    r = get(api)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited" and r.json()["detail"] == {"limit": sse.MAX_STREAMS}
    held[0]()
    held[0]()  # idempotent
    assert get(api).status_code == 200
    _until(lambda: lim.acquire("operator") is not None)  # the finished stream released its slot too


def test_a_stream_error_ends_with_an_error_event_without_the_cause(api):
    api.rt.docker.fail_next("log_stream", RuntimeError("secret detail"))
    got = events(get(api))
    assert got == [{"type": "error", "message": "the container log could not be read"}]


def test_disconnect_closes_the_stream_and_joins_the_worker(api):
    d = api.rt.docker
    d.add_log_lines("cs-web", ["first"])
    released = []

    async def run():
        agen = sse.log_events(lambda: d.log_stream("cs-web", tail=10, follow=True),
                              lambda: released.append(1), heartbeat=0.05)
        first = await asyncio.wait_for(agen.__anext__(), 5)
        assert b'"first"' in first
        assert await asyncio.wait_for(agen.__anext__(), 5) == sse.PING  # idle follow: heartbeat
        await agen.aclose()

    asyncio.run(run())
    _until(lambda: released == [1])
    assert d.log_streams[-1][1].closed
    _until(lambda: not any(t.name.startswith("hull-logs") for t in threading.enumerate()))


def test_a_stream_dropped_before_its_first_step_frees_its_slot():
    lim = sse.StreamLimiter(1)
    agen = sse.log_events(lambda: None, lim.acquire("s"))  # the client left before the first byte
    del agen
    gc.collect()
    assert lim.acquire("s") is not None


class _Empty:
    def __iter__(self):
        return iter(())

    def close(self):
        pass


def test_closing_a_stream_never_blocks_the_event_loop():
    gate, released = threading.Event(), []

    def opener():  # the daemon answers late: the worker is still inside the call when the client leaves
        gate.wait(10)
        return _Empty()

    async def run():
        agen = sse.log_events(opener, lambda: released.append(1), heartbeat=0.05)
        assert await asyncio.wait_for(agen.__anext__(), 5) == sse.PING
        t0 = time.monotonic()
        await agen.aclose()
        return time.monotonic() - t0

    try:
        assert asyncio.run(run()) < 1
    finally:
        gate.set()
    _until(lambda: released == [1])
    _until(lambda: not any(t.name.startswith("hull-logs") for t in threading.enumerate()))


class _Late:
    def __init__(self, gate):
        self.gate = gate

    def __iter__(self):
        self.gate.wait(10)
        yield "stdout", b"late\n"

    def close(self):
        pass


def test_a_line_read_after_the_client_left_is_dropped_quietly(recwarn):
    gate = threading.Event()

    async def run():
        agen = sse.log_events(lambda: _Late(gate), lambda: None, heartbeat=0.05)
        assert await asyncio.wait_for(agen.__anext__(), 5) == sse.PING
        await agen.aclose()

    asyncio.run(run())  # the loop is closed when the worker reads its next line
    gate.set()
    _until(lambda: not any(t.name.startswith("hull-logs") for t in threading.enumerate()))
    gc.collect()
    assert not [w for w in recwarn if "never awaited" in str(w.message)]


# -- the daemon log route, since and grep ---------------------------------------------

class _JProc:
    """A fake ``journalctl`` for the route: scripted stdout, then EOF."""

    def __init__(self, lines, *, returncode=0):
        self.stdout = iter([line if isinstance(line, bytes) else line.encode() for line in lines])
        self._rc, self.returncode, self.terminated = returncode, None, False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.terminated = True

    def wait(self, timeout=None):
        self.returncode = self._rc
        return self.returncode


def _entry(message, **fields):
    return json.dumps({"MESSAGE": message, **fields}).encode() + b"\n"


@pytest.fixture
def jlog(monkeypatch):
    """Install a fake journalctl; returns a function that scripts entries and records argv."""
    def install(lines, *, returncode=0):
        calls = []

        def fake_popen(argv, **kwargs):
            calls.append(argv)
            return _JProc(lines, returncode=returncode)

        monkeypatch.setattr(journal, "JOURNALCTL", "/usr/bin/journalctl")
        monkeypatch.setattr(journal, "_POPEN", fake_popen)
        monkeypatch.setattr(journal, "available", lambda: True)
        return calls

    return install


def syslogs(api, **params):
    return api.client().get("/api/system/logs", params=params)


def test_daemon_logs_stream_entries_with_ts_and_priority(api, jlog):
    jlog([
        _entry("one", __REALTIME_TIMESTAMP="1700000000000000", PRIORITY="6"),
        _entry("two", __REALTIME_TIMESTAMP="1700000001000000", PRIORITY="4"),
        _entry("three", __REALTIME_TIMESTAMP="1700000002000000", PRIORITY="3"),
    ])  # fmt: skip
    got = events(syslogs(api, source="daemon", tail=3))
    logs = [e for e in got if e["type"] == "log"]
    assert [e["line"] for e in logs] == ["one", "two", "three"]
    assert all(e["stream"] == "daemon" for e in logs)
    assert [e["priority"] for e in logs] == [6, 4, 3]
    assert all(isinstance(e["ts"], str) and e["ts"].endswith("+00:00") for e in logs)
    assert got[-1] == {"type": "end"}


def test_daemon_frames_redact_then_cut_and_tolerate_the_message_forms(api, jlog):
    redaction.register_secret_value("test-secret-5678")
    jlog([
        _entry("token=test-secret-5678 ok", PRIORITY="6"),
        _entry("<4>" + "x" * (sse.LINE_CAP * 2), PRIORITY="4"),
        _entry([104, 105]),  # journald's byte-list form for non-UTF-8 data
        b"not json\n",
    ])  # fmt: skip
    got = events(syslogs(api))
    logs = [e for e in got if e["type"] == "log"]
    assert "test-secret-5678" not in json.dumps(got)
    assert logs[0]["line"] == "token=**** ok"
    assert logs[1]["truncated"] is True and len(logs[1]["line"]) <= sse.LINE_CAP
    assert logs[1]["line"].startswith("x")  # the <4> prefix was stripped
    assert logs[2]["line"] == "hi" and logs[2]["priority"] is None


def test_source_is_daemon_only_and_the_argv_is_exact(api, jlog):
    calls = jlog([_entry("x")])
    events(syslogs(api, source="daemon", tail=3, since=60, follow=True))
    assert calls[-1] == [
        "/usr/bin/journalctl", "--unit", "stackhull.service", "--output=json",
        "--no-pager", "--lines=3", "--follow", "--since=-60s",
    ]  # fmt: skip
    assert syslogs(api, source="job").status_code == 422


def test_the_daemon_stream_shares_the_session_limiter(api, jlog):
    jlog([_entry("x")])
    lim = api.app.state.log_streams
    held = [lim.acquire("operator") for _ in range(sse.MAX_STREAMS)]
    assert all(held)
    r = syslogs(api)
    assert r.status_code == 429 and r.json()["detail"] == {"limit": sse.MAX_STREAMS}
    held[0]()
    assert syslogs(api).status_code == 200
    _until(lambda: lim.acquire("operator") is not None)  # the finished stream freed its slot


def test_unavailable_host_sends_one_fixed_error_and_frees_the_slot(api, monkeypatch):
    monkeypatch.setattr(journal, "available", lambda: False)
    lim = api.app.state.log_streams
    got = events(syslogs(api))
    assert got == [{"type": "error", "message": "the daemon log is not available on this host"}]
    assert "/" not in got[0]["message"] and "journalctl" not in got[0]["message"]
    _until(lambda: lim.acquire("operator") is not None)


def test_a_journalctl_that_exits_nonzero_before_any_entry_is_the_same_error(api, jlog):
    jlog([], returncode=1)
    got = events(syslogs(api))
    assert got == [{"type": "error", "message": "the daemon log is not available on this host"}]


def test_grep_is_a_plain_substring_applied_after_redaction(api, jlog, caplog):
    redaction.register_secret_value("sekret-value-9")
    jlog([
        _entry("token=sekret-value-9 ok"),
        _entry("see a.*b"),
        _entry("see aXXb"),
    ])  # fmt: skip
    # a grep equal to the secret finds nothing: the text it matches against is already masked
    assert events(syslogs(api, grep="sekret-value-9")) == [{"type": "end"}]
    got = events(syslogs(api, grep=".*"))
    assert [e["line"] for e in got if e["type"] == "log"] == ["see a.*b"]
    assert syslogs(api, grep="x" * 201).status_code == 422
    assert len([e for e in events(syslogs(api)) if e["type"] == "log"]) == 3  # empty = no filter
    assert "sekret-value-9" not in syslogs(api, grep="sekret-value-9").text


def test_the_grep_value_is_in_no_cs_log_record(api, jlog, caplog):
    """Route level only: TestClient never runs uvicorn's access logger; test_logsetup covers that one."""
    jlog([_entry("one")])
    with caplog.at_level("DEBUG"):
        syslogs(api, grep="NotASecret42")
        get(api, grep="NotASecret42")
    ours = [r for r in caplog.records if r.name.startswith("stackhull")]
    assert not any("NotASecret42" in r.getMessage() for r in ours)


def test_grep_on_the_container_route_keeps_only_matching_lines(api):
    api.rt.docker.add_log_lines("cs-web", ["alpha one", "beta two", "alpha three"])
    got = events(get(api, grep="alpha"))
    assert [e["line"] for e in got if e["type"] == "log"] == ["alpha one", "alpha three"]
    assert all("ts" not in e for e in got)


def test_a_client_disconnect_closes_the_journal_stream(api, monkeypatch):
    closed, gate = [], threading.Event()

    class Stream:
        def __iter__(self):
            yield "daemon", b"first\n", {"ts": None, "priority": None}
            gate.wait(5)

        def close(self):
            closed.append(1)
            gate.set()

    monkeypatch.setattr(journal, "available", lambda: True)
    monkeypatch.setattr(journal, "open_journal", lambda **kw: Stream())
    from stackhull.api.routers import system

    async def run():
        agen = sse.log_events(lambda: system._open_daemon_log(5, None, True), lambda: None, heartbeat=0.05)
        deadline = time.monotonic() + 10
        while True:  # a busy runner may yield heartbeat PINGs before the first log frame
            assert time.monotonic() < deadline, "no log frame"
            frame_ = await asyncio.wait_for(agen.__anext__(), 5)
            if frame_ != sse.PING:
                break
        assert b"first" in frame_
        await agen.aclose()

    asyncio.run(run())
    _until(lambda: len(closed) >= 1)  # the reaper closes on both passes, so one or two


def test_since_is_bounded_and_reaches_docker_and_journalctl(api, jlog):
    d = api.rt.docker
    d.add_log_lines("cs-web", ["hello"])
    assert get(api, since=-1).status_code == 422
    assert get(api, since=2_592_001).status_code == 422
    before = int(time.time())
    get(api, since=60)
    seen = [c.args["since"] for c in d.calls if c.method == "log_stream"]
    assert seen and before - 60 <= seen[-1] <= int(time.time()) - 59
    calls = jlog([_entry("x")])
    events(syslogs(api, since=60))
    assert "--since=-60s" in calls[-1]


def test_container_frames_are_byte_identical_without_the_new_parameters(api):
    api.rt.docker.add_log_lines("cs-web", ["hello"])
    expected = (
        sse.frame({"type": "log", "stream": "stdout", "line": "hello", "truncated": False})
        + sse.frame({"type": "end"})
    )
    assert get(api).content == expected


def test_both_log_routes_exist_and_are_in_the_schema():
    from stackhull.api import app as app_module
    from stackhull.api.openapi import SCHEMA_PATH

    paths = {r.path for r in app_module.api_routes()}
    assert {"/api/system/logs", "/api/apps/{app_id}/logs"} <= paths
    assert '"/api/system/logs"' in SCHEMA_PATH.read_text(encoding="utf-8")
