"""Routing, retries, dedup, the rate limit and the never-block rule (fake clock, stub senders)."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

from stackhull import notify
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.notify import channels, dispatch
from stackhull.notify.transport import SendResult

HOOK = "https://discord.example.com/api/webhooks/42/TEST-webhook-token-not-real"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class World:
    """A runtime with a database and secrets, a fake clock and a recording stub sender."""

    def __init__(self, state_dir, monkeypatch):
        self.db = Database(state_dir.db)
        self.db.migrate()
        self.store = SecretStore(state_dir, self.db)
        self.edge = SimpleNamespace(domain="", panel_host="cs")
        self.rt = SimpleNamespace(db=self.db, secrets=self.store, settings=SimpleNamespace(edge=self.edge))
        self.clock, self.sent, self.results = Clock(), [], []
        stub = SimpleNamespace(send=self._send)
        monkeypatch.setattr(dispatch, "SENDERS", {k: stub for k in dispatch.SENDERS})
        self.d = dispatch.Dispatcher(self.rt, clock=self.clock, threaded=False)

    def _send(self, channel, secrets, message):
        self.sent.append((channel.id, message))
        if not self.results:
            return SendResult(True)
        out = self.results[0] if len(self.results) == 1 else self.results.pop(0)
        if isinstance(out, Exception):
            raise out
        return out

    def channel(self, cid="d1", events=("cert_failed",), *, enabled=True):
        channels.save(self.db, self.store, cid, "discord", {}, events, enabled=enabled,
                      secret_values={"webhook": HOOK})  # fmt: skip

    def emit(self, event, **data):
        self.d.sink(event, data)
        return self.d.step()

    def advance(self, seconds):
        self.clock.t += seconds
        return self.d.step()

    def failed_rows(self):
        return self.db.connection().execute("SELECT * FROM activity WHERE action = 'notify.failed'").fetchall()


@pytest.fixture
def w(state_dir, monkeypatch):
    world = World(state_dir, monkeypatch)
    yield world
    world.d.stop()
    world.db.close()


def test_routes_only_to_enabled_subscribed_channels(w):
    w.channel("on", ["cert_failed"])
    w.channel("off", ["cert_failed"], enabled=False)
    w.channel("other", ["backup_failed"])
    w.emit("cert_failed", name="default", job_id=1)
    assert [cid for cid, _ in w.sent] == ["on"]
    assert w.sent[0][1].title == "Certificate failed: default"


def test_unknown_events_and_no_channels_send_nothing(w):
    w.emit("cert_failed", name="default", job_id=1)
    w.channel()
    w.emit("not_an_event", job_id=1)
    assert w.sent == []


def test_retries_at_10_60_300_seconds_then_one_activity_row(w):
    w.channel()
    w.results = [SendResult(False, "http", 500)]
    w.emit("cert_failed", name="default", job_id=1)
    assert len(w.sent) == 1
    w.advance(9)
    assert len(w.sent) == 1
    w.advance(1)
    assert len(w.sent) == 2
    w.advance(59)
    assert len(w.sent) == 2
    w.advance(1)
    assert len(w.sent) == 3
    w.advance(299)
    assert len(w.sent) == 3 and w.failed_rows() == []
    w.advance(1)
    assert len(w.sent) == 4
    (row,) = w.failed_rows()
    assert (row["actor"], row["target"]) == ("system", "d1")
    assert json.loads(row["detail_json"]) == {"event": "cert_failed", "error_class": "http", "status": 500}
    w.advance(5000)
    assert len(w.sent) == 4 and len(w.failed_rows()) == 1  # nothing further, and no notification about it


def test_a_retry_that_succeeds_stops_retrying(w):
    w.channel()
    w.results = [SendResult(False, "timeout"), SendResult(True)]
    w.emit("cert_failed", name="default", job_id=1)
    w.advance(10)
    w.advance(5000)
    assert len(w.sent) == 2 and w.failed_rows() == []
    assert channels.get(w.db, "d1").last_result["ok"] is True


def test_a_config_error_is_not_retried(w):
    w.channel()
    w.results = [SendResult(False, "config")]
    w.emit("cert_failed", name="default", job_id=1)
    w.advance(5000)
    assert len(w.sent) == 1 and len(w.failed_rows()) == 1


def test_a_sender_that_raises_is_contained_and_retried(w, caplog):
    w.channel()
    w.results = [RuntimeError(f"boom {HOOK}")]
    w.emit("cert_failed", name="default", job_id=1)
    assert len(w.sent) == 1
    w.advance(10)
    assert len(w.sent) == 2
    assert "TEST-webhook-token-not-real" not in repr([tuple(r) for r in w.failed_rows()])


def test_dedup_per_event_keys(w):
    w.channel("d1", ["cert_failed", "update_applied", "cert_verify_failed", "health_failed", "update_available"])
    for _ in range(2):
        w.emit("cert_failed", name="default", job_id=1)
    assert len(w.sent) == 1
    w.emit("cert_failed", name="other", job_id=2)  # another cert
    assert len(w.sent) == 2
    w.advance(6 * 3600 + 1)
    w.emit("cert_failed", name="default", job_id=3)  # the 6 h window is over
    assert len(w.sent) == 3
    n = len(w.sent)
    w.emit("update_applied", app="a", container="main", job_id=7)
    w.emit("update_applied", app="a", container="main", job_id=7)
    w.emit("update_applied", app="a", container="main", job_id=8)
    assert len(w.sent) == n + 2  # once per job id
    n = len(w.sent)
    w.emit("cert_verify_failed", name="default", endpoint="edge:443", job_id=1)  # no version: job id is the key
    w.emit("cert_verify_failed", name="default", endpoint="edge:443", job_id=1)
    w.emit("cert_verify_failed", name="default", endpoint="edge:443", job_id=2)
    assert len(w.sent) == n + 2
    n = len(w.sent)
    for _ in range(3):
        w.emit("update_available", app="a", container="main", digest="sha256:" + "ab" * 32)
    w.emit("update_available", app="a", container="main", digest="sha256:" + "cd" * 32)
    assert len(w.sent) == n + 2  # once per new digest


def test_health_failed_repeats_only_after_an_hour(w):
    w.channel("d1", ["health_failed"])
    w.emit("health_failed", app="sonarr", container="cs-sonarr")
    w.advance(1800)
    w.emit("health_failed", app="sonarr", container="cs-sonarr")
    assert len(w.sent) == 1
    w.advance(1801)
    w.emit("health_failed", app="sonarr", container="cs-sonarr")
    assert len(w.sent) == 2


def test_a_reopened_daemon_episode_notifies_again_within_the_hour(w, monkeypatch):
    from stackhull.lifecycle import docker_watch

    docker_watch.reset()
    monkeypatch.setattr(notify, "SINKS", [w.d.sink])
    w.channel("d1", ["docker_unreachable"])
    try:
        docker_watch.note_down()  # the episode opens: one notification
        w.d.step()
        assert [m.title for _, m in w.sent] == ["Docker daemon is unreachable"]
        docker_watch.note_down()  # still the same episode: deduplicated, not a second message
        w.d.step()
        assert len(w.sent) == 1
        docker_watch.note_ok()  # the daemon answers, then is lost again inside the hour
        docker_watch.note_down()
        w.d.step()
        assert len(w.sent) == 2  # a new episode has its own key
        assert w.clock.t - 1000.0 < dispatch.events.HOUR
    finally:
        docker_watch.reset()


def test_rate_limit_drops_excess_and_the_next_send_says_how_many(w):
    w.channel("d1", ["job_failed"])
    for i in range(20):
        w.emit("job_failed", job_id=i)
    assert len(w.sent) == 20
    w.emit("job_failed", job_id=100)
    w.emit("job_failed", job_id=101)
    assert len(w.sent) == 20  # dropped, not queued
    w.advance(601)
    w.emit("job_failed", job_id=102)
    assert len(w.sent) == 21 and "2 notifications suppressed" in w.sent[-1][1].body
    w.emit("job_failed", job_id=103)
    assert "suppressed" not in w.sent[-1][1].body


def test_retries_do_not_count_against_the_rate_limit(w):
    w.channel("d1", ["job_failed"])
    w.results = [SendResult(False, "timeout"), SendResult(True)]
    w.emit("job_failed", job_id=1)
    w.advance(10)
    assert len(w.sent) == 2 and len(w.d._sent["d1"]) == 1


def test_send_test_is_synchronous_exempt_from_dedup_and_limited(w):
    w.channel()
    assert w.d.send_test("d1") == {"ok": True, "error_class": None, "status": None}
    assert w.d.send_test("d1")["ok"] is True  # no dedup
    row = w.db.connection().execute("SELECT * FROM activity WHERE action = 'notify.test'").fetchone()
    assert (row["actor"], row["target"]) == ("operator", "d1")
    for _ in range(18):
        w.d.send_test("d1")
    assert w.d.send_test("d1")["error_class"] == "rate_limited"
    with pytest.raises(channels.ChannelError):
        w.d.send_test("nope")


def test_a_test_send_failure_is_one_attempt_with_an_error_class(w):
    w.channel()
    w.results = [SendResult(False, "http", 404)]
    assert w.d.send_test("d1") == {"ok": False, "error_class": "http", "status": 404}
    w.advance(5000)
    assert len(w.sent) == 1 and w.failed_rows() == []


def test_panel_link_only_with_a_domain(w):
    w.channel()
    w.emit("cert_failed", name="a", job_id=1)
    w.edge.domain = "example.com"
    w.emit("cert_failed", name="b", job_id=2)
    assert w.sent[0][1].url is None and w.sent[1][1].url == "https://cs.example.com/"


def test_emit_returns_at_once_and_a_blocked_sender_never_blocks_the_caller(state_dir, monkeypatch):
    world = World(state_dir, monkeypatch)
    release, entered = threading.Event(), threading.Event()

    def slow(channel, secrets, message):
        entered.set()
        release.wait(10)
        return SendResult(True)

    monkeypatch.setattr(dispatch, "SENDERS", {k: SimpleNamespace(send=slow) for k in dispatch.SENDERS})
    d = dispatch.Dispatcher(world.rt)  # a real worker thread
    monkeypatch.setattr(notify, "SINKS", [d.sink])
    try:
        world.channel()
        notify.emit("cert_failed", name="default", job_id=1)
        assert entered.wait(5)
        notify.emit("cert_failed", name="other", job_id=2)  # the worker is stuck in the sender; still returns
        notify.emit("cert_failed", name="third", job_id=3)
    finally:
        release.set()
        d.stop()
        world.db.close()
    assert not d._thread.is_alive()


def test_a_broken_queue_never_raises(w):
    w.d._inbox = None  # any failure inside sink must stay inside
    w.d.sink("cert_failed", {"name": "x"})


def test_start_registers_the_sink_and_the_listener_and_stop_removes_them(state_dir, monkeypatch):
    world = World(state_dir, monkeypatch)
    listeners = []
    rt = SimpleNamespace(**vars(world.rt), runner=SimpleNamespace(add_listener=listeners.append))
    monkeypatch.setattr(notify, "SINKS", [])
    dispatch.start(rt)
    dispatch.start(rt)  # a restart replaces, it does not stack
    try:
        assert len(notify.SINKS) == 1 and len(listeners) == 2
        thread = dispatch._current._thread
    finally:
        dispatch.stop()
    assert notify.SINKS == [] and dispatch._current is None
    thread.join(5)
    assert not thread.is_alive()
    world.db.close()
