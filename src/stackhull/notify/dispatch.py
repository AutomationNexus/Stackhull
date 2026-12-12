"""Dispatch: queue, channel routing, dedup, rate limit and retries.

``Dispatcher.sink`` is appended to ``notify.SINKS``. It only enqueues; one worker thread does the
routing and the sends, so a slow or broken channel never blocks the emitting job. Dedup state,
rate-limit counters and pending retries are in memory (a restart may repeat one message).
A final failure writes one ``notify.failed`` activity row and nothing else: never a notification
about a notification.
"""

from __future__ import annotations

import heapq
import itertools
import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from types import ModuleType
from typing import Any

from stackhull import notify
from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.notify import channels, discord, events, ntfy, smtp, telegram
from stackhull.notify.transport import Message, SendResult

log = logging.getLogger(__name__)

RETRY_DELAYS = (10, 60, 300)
RATE_MAX = 20
RATE_WINDOW = 600
NO_RETRY = ("config", "secret_missing")  # retrying cannot fix these
SENDERS: dict[str, ModuleType] = {"ntfy": ntfy, "discord": discord, "telegram": telegram, "smtp": smtp}


class Dispatcher:
    """Routes events to subscribed channels on its own thread; ``clock`` is injectable."""

    def __init__(self, rt: Any, *, clock: Callable[[], float] = time.monotonic, threaded: bool = True) -> None:
        self.rt, self.clock = rt, clock
        self._cv = threading.Condition()
        self._rate = threading.Lock()  # the worker and a test send share the counters
        self._inbox: deque[tuple[str, dict[str, Any]]] = deque()
        self._timers: list[tuple[float, int, tuple[Any, ...]]] = []
        self._seq = itertools.count()
        self._seen: dict[str, float] = {}
        self._sent: dict[str, deque[float]] = {}
        self._suppressed: dict[str, int] = {}
        self._stop = False
        self._thread: threading.Thread | None = None
        if threaded:
            self._thread = threading.Thread(target=self._run, name="cs-notify", daemon=True)
            self._thread.start()

    # -- entry points ------------------------------------------------------------------------

    def sink(self, event: str, data: dict[str, Any]) -> None:
        """Enqueue as a ``notify.SINKS`` callable and return; never raises."""
        try:
            with self._cv:
                self._inbox.append((event, dict(data)))
                self._cv.notify()
        except Exception:
            log.exception("notification %s could not be queued", event)

    def stop(self) -> None:
        """Stop the worker thread; queued work and pending retries are dropped."""
        with self._cv:
            self._stop = True
            self._cv.notify()
        if self._thread:
            self._thread.join(timeout=5)

    def step(self) -> int:
        """Handle everything queued and every retry that is due; return how many items."""
        done = 0
        while True:
            with self._cv:
                if self._inbox:
                    item: tuple[Any, ...] = ("event", *self._inbox.popleft())
                elif self._timers and self._timers[0][0] <= self.clock():
                    item = heapq.heappop(self._timers)[2]
                else:
                    return done
            done += 1
            try:
                self._handle(item)
            except Exception:
                log.exception("notification dispatch failed")

    def send_test(self, channel_id: str, *, actor: str = "operator") -> dict[str, Any]:
        """One synchronous attempt: exempt from dedup, not from the rate limit."""
        ch = channels.get(self.rt.db, channel_id)
        if ch is None:
            raise channels.ChannelError("no such channel")
        if not self._allow(ch.id):
            result = SendResult(False, "rate_limited")
        else:
            msg = Message("StackHull test notification", "This is a test message.", "info", self._panel_url())
            result = self._send(ch, msg)
            channels.record_result(self.rt.db, ch.id, now_iso(), result.ok, result.error_class, result.status)
        out = {"ok": result.ok, "error_class": result.error_class, "status": result.status}
        activity.record(self.rt.db, actor=actor, action="notify.test", target=ch.id, detail=out)
        return out

    # -- worker ------------------------------------------------------------------------------

    def _run(self) -> None:
        while True:
            with self._cv:
                if self._stop:
                    return
                if not self._inbox and not (self._timers and self._timers[0][0] <= self.clock()):
                    wait = self._timers[0][0] - self.clock() if self._timers else None
                    self._cv.wait(timeout=None if wait is None else max(0.05, min(wait, 30)))
                    continue
            self.step()

    def _handle(self, item: tuple[Any, ...]) -> None:
        if item[0] == "event":
            self._route(item[1], item[2])
        else:
            self._attempt(item[1], item[2], item[3], item[4])

    def _panel_url(self) -> str | None:
        edge = self.rt.settings.edge
        return f"https://{edge.panel_host}.{edge.domain}/" if edge.domain else None

    def _fresh(self, event: str, fields: dict[str, str]) -> bool:
        spec, now = events.EVENTS[event], self.clock()
        key = f"{event}|{events.dedup_key(event, fields)}"
        if len(self._seen) > 2000:  # expired windows go; of the permanent keys the oldest half
            live = {k: t for k, t in self._seen.items() if t > now}
            self._seen = dict(list(live.items())[len(live) // 2:]) if len(live) > 1500 else live
        if self._seen.get(key, 0) > now:
            return False
        self._seen[key] = float("inf") if spec.window is None else now + spec.window
        return True

    def _route(self, event: str, data: dict[str, Any]) -> None:
        if event not in events.EVENTS or not self._fresh(event, events.payload(event, data)):
            return
        msg = events.build(event, data, self._panel_url())
        for ch in channels.all_channels(self.rt.db):
            if ch.enabled and event in ch.events:
                self._attempt(ch.id, event, msg, 0)

    def _allow(self, channel_id: str) -> bool:
        with self._rate:
            now, sent = self.clock(), self._sent.setdefault(channel_id, deque())
            while sent and sent[0] <= now - RATE_WINDOW:
                sent.popleft()
            if len(sent) >= RATE_MAX:
                self._suppressed[channel_id] = self._suppressed.get(channel_id, 0) + 1
                return False
            sent.append(now)
            return True

    def _send(self, ch: channels.Channel, msg: Message) -> SendResult:
        try:
            result = SENDERS[ch.kind].send(ch, channels.secret_values(self.rt.secrets, ch), msg)
            return result if isinstance(result, SendResult) else SendResult(False, "sender_error")
        except channels.ChannelError:
            return SendResult(False, "secret_missing")
        except Exception:
            log.exception("%s sender raised", ch.kind)  # redaction covers the log; no str(exc) kept
            return SendResult(False, "sender_error")

    def _attempt(self, channel_id: str, event: str, msg: Message, attempt: int) -> None:
        ch = channels.get(self.rt.db, channel_id)
        if ch is None or not ch.enabled:
            return
        if attempt == 0:  # retries of an accepted message do not count again
            if not self._allow(ch.id):
                return
            with self._rate:
                n = self._suppressed.pop(ch.id, 0)
            if n:
                msg = replace(msg, body=f"{msg.body}\n{n} notifications suppressed")
        result = self._send(ch, msg)
        channels.record_result(self.rt.db, ch.id, now_iso(), result.ok, result.error_class, result.status)
        if result.ok:
            return
        if result.error_class in NO_RETRY or attempt >= len(RETRY_DELAYS):
            activity.record(self.rt.db, actor="system", action="notify.failed", target=ch.id,
                            detail={"event": event, "error_class": result.error_class,
                                    "status": result.status})  # fmt: skip
            return
        with self._cv:
            due = self.clock() + RETRY_DELAYS[attempt]
            heapq.heappush(self._timers, (due, next(self._seq), ("send", ch.id, event, msg, attempt + 1)))
            self._cv.notify()


_current: Dispatcher | None = None


def start(rt: Any) -> None:
    """Startup hook: register the dispatcher as a sink and the ``job_failed`` listener."""
    global _current
    old, _current = _current, Dispatcher(rt)
    notify.SINKS[:] = [s for s in notify.SINKS if getattr(s, "__self__", None) is not old]
    notify.SINKS.append(_current.sink)
    rt.runner.add_listener(events.job_listener(rt.runner))
    if old:
        old.stop()


def stop() -> None:
    """Shutdown hook: stop the worker and retry thread and leave ``notify.SINKS``."""
    global _current
    old, _current = _current, None
    if old:
        notify.SINKS[:] = [s for s in notify.SINKS if getattr(s, "__self__", None) is not old]
        old.stop()


def send_test(rt: Any, channel_id: str, *, actor: str = "operator") -> dict[str, Any]:
    """Test one channel through the running dispatcher (its rate limit), or a throwaway one."""
    d = _current if _current is not None and _current.rt is rt else Dispatcher(rt, threaded=False)
    return d.send_test(channel_id, actor=actor)
