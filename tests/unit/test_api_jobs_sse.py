"""The ``jobs`` routes and the SSE stream."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest
from _api_helpers import LOOPBACK, PEER, make_api
from fastapi.testclient import TestClient

from stackhull.api import sse
from stackhull.core import jobs
from stackhull.core.jobs import JobEvent

LOG_LINE = len("2026-01-01T00:00:00Z ")  # a stored line is "<timestamp> <message>"


@pytest.fixture
def api(cli):
    api = make_api(cli)
    gates = {"go": threading.Event(), "started": threading.Event()}
    api.gates = gates

    def talk(ctx, params):
        for word in params.get("words", ["one", "two", "three"]):
            ctx.log(word)

    def slow(ctx, params):
        ctx.log("one")
        gates["started"].set()
        assert gates["go"].wait(10)
        ctx.log("two")
        ctx.log("three")

    jobs.register_kind("t.talk", talk, locks=lambda p, r: [])
    jobs.register_kind("t.slow", slow, locks=lambda p, r: [])
    yield api
    gates["go"].set()
    for kind in ("t.talk", "t.slow"):
        jobs._KINDS.pop(kind, None)


def parse(body: str):
    """Split an event stream into ``(id, data)`` pairs and the comment lines."""
    events, comments = [], []
    for block in body.split("\n\n"):
        if not block.strip():
            continue
        eid, data = None, None
        for line in block.splitlines():
            if line.startswith(":"):
                comments.append(line)
            elif line.startswith("id: "):
                eid = int(line[4:])
            elif line.startswith("data: "):
                data = json.loads(line[6:])
        if data is not None:
            events.append((eid, data))
    return events, comments


def messages(events):
    """The log messages of a parsed stream, timestamps stripped."""
    return [d["line"][LOG_LINE:] for _, d in events if d["type"] == "log"]


def run_talk(api, **params):
    return api.rt.runner.run_inline("t.talk", params, actor="operator").id


def watching_client(api, needle: bytes, seen: threading.Event) -> TestClient:
    """A client like ``api.client()`` that sets ``seen`` once a body chunk holding ``needle`` reaches it.

    The test client hands a response over only when it ends, so a test that must act while a
    stream is still open watches what the app sends instead.
    """

    async def app(scope, receive, send):
        async def spy(message):
            await send(message)
            if message["type"] == "http.response.body" and needle in message.get("body", b""):
                seen.set()

        await api.app(scope, receive, spy)

    return TestClient(app, base_url=LOOPBACK, client=PEER,
                      headers={"Authorization": f"Bearer {api.token}"}, raise_server_exceptions=False)  # fmt: skip


# -- plain routes -----------------------------------------------------------------------------


def test_list_and_get_jobs(api):
    first, second = run_talk(api), run_talk(api)
    c = api.client()
    listed = c.get("/api/jobs").json()["jobs"]
    assert [j["id"] for j in listed] == [second, first]
    assert set(listed[0]) == {"id", "kind", "app_id", "status", "progress", "created_at",
                              "started_at", "finished_at", "actor", "error"}  # fmt: skip
    assert [j["id"] for j in c.get("/api/jobs?limit=1").json()["jobs"]] == [second]
    assert c.get("/api/jobs?status=failed").json()["jobs"] == []
    assert c.get(f"/api/jobs/{first}").json()["status"] == "succeeded"
    assert c.get("/api/jobs?limit=0").status_code == 422
    assert c.get("/api/jobs?status=bogus").status_code == 422


def test_unknown_job_is_404(api):
    c = api.client()
    for r in (c.get("/api/jobs/99"), c.post("/api/jobs/99/cancel"), c.get("/api/jobs/99/events")):
        assert (r.status_code, r.json()["code"]) == (404, "not_found")


def test_cancel_a_queued_job(api):
    job_id = api.rt.runner.submit("t.talk", {}, actor="operator")
    r = api.client().post(f"/api/jobs/{job_id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"


def test_cancel_a_finished_job_is_409_not_cancellable(api):
    job_id = run_talk(api)
    r = api.client().post(f"/api/jobs/{job_id}/cancel")
    assert r.status_code == 409 and r.json()["code"] == "not_cancellable"


def test_cancel_a_job_running_in_another_process_is_409(api):
    job_id, _ = api.rt.runner._insert("t.talk", {}, None, "operator", "running")
    r = api.client().post(f"/api/jobs/{job_id}/cancel")
    assert r.status_code == 409 and r.json()["code"] == "not_cancellable"


# -- the stream -------------------------------------------------------------------------------


def test_a_finished_job_replays_the_whole_log_then_the_terminal_status(api):
    job_id = run_talk(api)
    r = api.client().get(f"/api/jobs/{job_id}/events")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["cache-control"] == "no-store"
    events, _ = parse(r.text)
    assert messages(events) == ["one", "two", "three"]
    assert events[-1][1] == {"type": "status", "status": "succeeded"}
    assert sum(d["type"] == "status" for _, d in events) == 1
    ids = [i for i, d in events if d["type"] == "log"]
    assert ids == sorted(ids) and ids[-1] == api.rt.runner.read_log(job_id)[1]


def test_last_event_id_resumes_after_that_line(api):
    job_id = run_talk(api)
    c = api.client()
    ids = [i for i, d in parse(c.get(f"/api/jobs/{job_id}/events").text)[0] if i]
    r = c.get(f"/api/jobs/{job_id}/events", headers={"Last-Event-ID": str(ids[0])})
    events, _ = parse(r.text)
    assert messages(events) == ["two", "three"]
    assert events[-1][1]["status"] == "succeeded"
    bad = c.get(f"/api/jobs/{job_id}/events", headers={"Last-Event-ID": "junk"})
    assert messages(parse(bad.text)[0]) == ["one", "two", "three"]


def test_a_live_job_streams_with_no_gap_or_duplicate(api):
    runner, result = api.rt.runner, {}
    worker = threading.Thread(
        target=lambda: runner.run_inline("t.slow", {}, actor="operator"), daemon=True
    )
    worker.start()
    assert api.gates["started"].wait(10)
    hub = sse.hub_for(api.app, runner)

    def stream():
        result["body"] = api.client().get("/api/jobs/1/events").text

    reader = threading.Thread(target=stream, daemon=True)
    reader.start()
    deadline = time.monotonic() + 10
    while hub.count == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert hub.count == 1
    api.gates["go"].set()
    reader.join(10)
    worker.join(10)
    events, _ = parse(result["body"])
    assert messages(events) == ["one", "two", "three"]
    statuses = [d["status"] for _, d in events if d["type"] == "status"]
    assert statuses[-1] == "succeeded" and "failed" not in statuses
    assert hub.count == 0  # the stream unsubscribed


def test_a_heartbeat_is_sent_while_idle(api):
    api.app.state.sse_heartbeat = 0.05
    worker = threading.Thread(
        target=lambda: api.rt.runner.run_inline("t.slow", {}, actor="operator"), daemon=True
    )
    worker.start()
    assert api.gates["started"].wait(10)
    hub, pinged, result = sse.hub_for(api.app, api.rt.runner), threading.Event(), {}
    client = watching_client(api, sse.PING, pinged)

    def stream():
        result["body"] = client.get("/api/jobs/1/events").text

    reader = threading.Thread(target=stream, daemon=True)
    reader.start()
    # the job stays idle until the stream is open and its first heartbeat has reached the client
    assert pinged.wait(10), "no heartbeat reached the client while the job was idle"
    assert hub.count == 1
    api.gates["go"].set()
    reader.join(10)
    worker.join(10)
    assert "body" in result, "the stream did not end after the job finished"
    events, comments = parse(result["body"])
    assert ": ping" in comments
    assert messages(events) == ["one", "two", "three"]


def stream_of(api, job_id, **kw):
    runner = api.rt.runner
    return sse.job_events(runner, sse.hub_for(api.app, runner), job_id, **kw)


def running_job(api):
    return api.rt.runner._insert("t.talk", {}, None, "operator", "running")[0]


def test_lines_written_around_the_replay_boundary_appear_exactly_once(api):
    """A line (and its event) landing before, and one landing after, the replay read."""
    runner, job_id = api.rt.runner, running_job(api)
    runner._append_log(job_id, "early")
    real = runner.read_log
    calls = []

    def read_log(jid, *, offset=0):
        if not calls:  # first read = the replay: one line lands just before it...
            runner._append_log(job_id, "before-replay")
            runner._emit(JobEvent(job_id, "log", {"line": "before-replay", "offset": 0}))
        out = real(jid, offset=offset)
        if not calls:  # ...and one just after it, before the live phase starts
            runner._append_log(job_id, "after-replay")
            runner._emit(JobEvent(job_id, "log", {"line": "after-replay", "offset": 0}))
        calls.append(offset)
        return out

    runner.read_log = read_log

    async def run():
        frames = []
        agen = stream_of(api, job_id)
        frames.append(await agen.__anext__())  # status
        for _ in range(3):
            frames.append(await agen.__anext__())
        runner._set_status(job_id, "succeeded")
        frames.extend([f async for f in agen])
        return frames

    events, _ = parse(b"".join(asyncio.run(run())).decode())
    assert messages(events) == ["early", "before-replay", "after-replay"]
    assert events[-1][1] == {"type": "status", "status": "succeeded"}


def test_progress_events_are_forwarded(api):
    runner, job_id = api.rt.runner, running_job(api)

    async def run():
        agen = stream_of(api, job_id)
        frames = [await agen.__anext__()]
        runner._emit(JobEvent(job_id, "progress", {"pct": 40, "note": "half"}))
        frames.append(await agen.__anext__())
        runner._set_status(job_id, "succeeded")
        frames.extend([f async for f in agen])
        return frames

    events, _ = parse(b"".join(asyncio.run(run())).decode())
    assert (None, {"type": "progress", "pct": 40, "note": "half"}) in events


def test_an_overflowing_subscriber_is_closed_and_unsubscribed(api):
    runner, job_id = api.rt.runner, running_job(api)
    hub = sse.hub_for(api.app, runner)

    async def run():
        agen = stream_of(api, job_id, queue_size=2)
        first = await agen.__anext__()
        for n in range(5):
            runner._emit(JobEvent(job_id, "progress", {"pct": n, "note": None}))
        await asyncio.sleep(0.05)
        return first, [f async for f in agen]

    first, rest = asyncio.run(run())
    assert b'"running"' in first
    assert all(b'"succeeded"' not in f for f in rest)  # closed without a terminal status
    assert hub.count == 0
