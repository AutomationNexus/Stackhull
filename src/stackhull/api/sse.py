"""Server-sent events for one job: replay the log, then stream live, no gaps or duplicates."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import threading
import weakref
from collections.abc import AsyncIterator, Callable
from typing import Any

from stackhull.core.jobs import JobEvent, JobRunner
from stackhull.core.redaction import redact

TERMINAL = ("succeeded", "failed", "cancelled", "interrupted")
HEARTBEAT = 15.0
QUEUE_SIZE = 1000
PING = b": ping\n\n"


class Subscriber:
    """One open stream: a bounded queue fed from job threads through the loop."""

    def __init__(self, job_id: int, loop: asyncio.AbstractEventLoop, size: int) -> None:
        self.job_id, self.loop = job_id, loop
        self.queue: asyncio.Queue[JobEvent] = asyncio.Queue(maxsize=size)
        self.overflowed = False

    def push(self, event: JobEvent) -> None:
        """Hand the event to the loop; safe from any thread."""
        try:
            self.loop.call_soon_threadsafe(self._put, event)
        except RuntimeError:  # the loop is closed: the stream is gone
            pass

    def _put(self, event: JobEvent) -> None:
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            self.overflowed = True


class EventHub:
    """Fans the runner's events out to subscribers; registered with the runner once."""

    def __init__(self, runner: JobRunner) -> None:
        self.runner = runner
        self._subs: set[Subscriber] = set()
        self._lock = threading.Lock()
        runner.add_listener(self._on_event)

    @property
    def count(self) -> int:
        """Open subscribers."""
        with self._lock:
            return len(self._subs)

    def subscribe(self, job_id: int, size: int = QUEUE_SIZE) -> Subscriber:
        """Start buffering ``job_id``'s events; call from the loop."""
        sub = Subscriber(job_id, asyncio.get_running_loop(), size)
        with self._lock:
            self._subs.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        """Stop buffering."""
        with self._lock:
            self._subs.discard(sub)

    def _on_event(self, event: JobEvent) -> None:
        with self._lock:
            subs = [s for s in self._subs if s.job_id == event.job_id]
        for sub in subs:
            sub.push(event)


def hub_for(app: Any, runner: JobRunner) -> EventHub:
    """Return the app's hub, creating it on first use (a runner never drops listeners)."""
    hub = getattr(app.state, "event_hub", None)
    if hub is None or hub.runner is not runner:
        hub = app.state.event_hub = EventHub(runner)
    return hub


def frame(payload: dict[str, Any], event_id: int | None = None) -> bytes:
    """One unnamed SSE event holding JSON."""
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}data: {json.dumps(payload)}\n\n".encode()


def _status(status: str) -> bytes:
    return frame({"type": "status", "status": status})


def _log_frames(runner: JobRunner, job_id: int, pos: int) -> tuple[list[bytes], int]:
    """Frames for the complete log lines after byte ``pos``, and the new position.

    Live and replayed lines both come from the file, so they carry the stored timestamp and
    can neither be missed nor repeated.
    """
    lines, end = runner.read_log(job_id, offset=pos)
    out = []
    for line in lines:
        pos += len(line.encode()) + 1  # the offset just after the line
        out.append(frame({"type": "log", "line": line}, pos))
    return out, end


async def job_events(
    runner: JobRunner, hub: EventHub, job_id: int, last_id: int = 0,
    *, heartbeat: float = HEARTBEAT, queue_size: int = QUEUE_SIZE,
) -> AsyncIterator[bytes]:  # fmt: skip
    """Yield the stream for a job: status, the log from ``last_id``, then live events."""
    sub = hub.subscribe(job_id, queue_size)
    try:
        status = runner.get(job_id).status
        if status not in TERMINAL:
            yield _status(status)
        frames, pos = _log_frames(runner, job_id, max(last_id, 0))
        for f in frames:
            yield f
        while status not in TERMINAL:
            if sub.overflowed:
                return  # the client resumes with Last-Event-ID
            event = None
            try:
                event = await asyncio.wait_for(sub.queue.get(), heartbeat)
            except TimeoutError:
                yield PING
                status = runner.get(job_id).status  # also covers a job run by another process
            if event is not None and event.type == "progress":
                yield frame({"type": "progress", **event.data})
                continue
            if event is not None and event.type == "status":
                status = event.data["status"]
                if status not in TERMINAL:
                    yield _status(status)
            frames, pos = _log_frames(runner, job_id, pos)
            for f in frames:
                yield f
        yield _status(status)  # the terminal status is always the last event
    finally:
        hub.unsubscribe(sub)


# -- container logs ---------------------------------------------------------------------

LINE_CAP = 16 * 1024  # a longer line is cut and marked ``truncated``
TAIL_CAP = 5000
MAX_STREAMS = 8  # open log streams per session
_SLACK = 1024  # kept past the cap so a secret straddling it is redacted whole before the cut
CONTAINER_ERROR = "the container log could not be read"
DAEMON_ERROR = "the daemon log is not available on this host"


class LineCutter:
    """Turns ``(stream, chunk)`` pieces into whole lines per stream, holding at most ``LINE_CAP + 1 KiB`` of each."""

    def __init__(self) -> None:
        self._buf: dict[str, tuple[bytearray, int]] = {}

    @staticmethod
    def _line(name: str, buf: bytearray, size: int) -> tuple[str, str, bool]:
        text = redact(bytes(buf).decode("utf-8", "replace").rstrip("\r"))  # redact first, then cut
        return name, text[:LINE_CAP], size > LINE_CAP or len(text) > LINE_CAP

    def feed(self, name: str, data: bytes) -> list[tuple[str, str, bool]]:
        """Return the lines completed by ``data`` as ``(stream, text, truncated)``."""
        buf, size = self._buf.get(name) or (bytearray(), 0)
        out = []
        *whole, rest = data.split(b"\n")
        for part in [*whole, None]:
            piece = rest if part is None else part
            size += len(piece)
            buf += piece[: max(LINE_CAP + _SLACK - len(buf), 0)]
            if part is not None:
                out.append(self._line(name, buf, size))
                buf, size = bytearray(), 0
        self._buf[name] = (buf, size)
        return out

    def flush(self) -> list[tuple[str, str, bool]]:
        """Return the unfinished last line of each stream."""
        out = [self._line(n, b, z) for n, (b, z) in self._buf.items() if b]
        self._buf.clear()
        return out


class StreamLimiter:
    """Counts open log streams per session."""

    def __init__(self, limit: int = MAX_STREAMS) -> None:
        self.limit, self._open, self._lock = limit, {}, threading.Lock()

    def acquire(self, key: str) -> Callable[[], None] | None:
        """Take a slot and return its idempotent release, or ``None`` when ``key`` is at the limit."""
        with self._lock:
            if self._open.get(key, 0) >= self.limit:
                return None
            self._open[key] = self._open.get(key, 0) + 1
        done = threading.Event()

        def release() -> None:
            if not done.is_set():
                done.set()
                with self._lock:
                    self._open[key] -= 1

        return release

    def count(self) -> int:
        """Open log streams across every session."""
        with self._lock:
            return sum(self._open.values())


def log_events(
    opener: Callable[[], Any], release: Callable[[], None], *, heartbeat: float = HEARTBEAT,
    error_message: str = CONTAINER_ERROR, grep: str = "",
) -> AsyncIterator[bytes]:  # fmt: skip
    """Yield a log as unnamed JSON events: ``log`` (stream, line, truncated), then ``end`` or ``error``.

    ``opener`` returns the stream: either an iterable of ``(name, chunk)`` or, for the daemon journal,
    of ``(name, chunk, extra)`` where ``extra`` is merged into each ``log`` frame. A worker thread
    reads it; on disconnect (or any end) the stream is closed and the worker joined, off the event
    loop, before the slot is released. ``grep`` (a plain substring) drops lines after redaction and
    the cut; it is applied to the redacted text and is never logged or echoed.
    """
    started: list[bool] = []
    gen = _log_events(opener, release, heartbeat, started, error_message=error_message, grep=grep)
    # a response dropped before its first step never runs the generator's ``finally``
    weakref.finalize(gen, lambda: started or release())
    return gen


def _reap(box: dict[str, Any], worker: threading.Thread, release: Callable[[], None]) -> None:
    try:
        for _ in range(2):  # a stream the worker opened while we were stopping is closed on the second pass
            if (stream := box.get("stream")) is not None:
                stream.close()
            worker.join(timeout=5)
    finally:
        release()


async def _log_events(
    opener: Callable[[], Any], release: Callable[[], None], heartbeat: float, started: list[bool],
    *, error_message: str = CONTAINER_ERROR, grep: str = "",
) -> AsyncIterator[bytes]:  # fmt: skip
    started.append(True)
    loop = asyncio.get_running_loop()
    q: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(maxsize=256)
    stop, box = threading.Event(), {}

    def put(item: tuple[str, Any]) -> bool:
        if stop.is_set():  # the client left; the loop may be gone too
            return False
        coro = q.put(item)
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, loop)
        except RuntimeError:  # the loop is closed
            coro.close()
            return False
        while not stop.is_set():
            try:
                fut.result(0.2)
                return True
            except concurrent.futures.TimeoutError:
                continue
            except Exception:
                return False
        fut.cancel()
        return False

    def emit(line: tuple[str, str, bool], extra: dict[str, Any] | None) -> bool:
        """Queue one redacted-and-cut line unless ``grep`` excludes it; safe to call from the worker."""
        if grep and grep not in line[1]:
            return True
        return put(("log", (line[0], line[1], line[2], extra)))

    def work() -> None:
        try:
            box["stream"] = stream = opener()
            if stop.is_set():
                return
            cutter = LineCutter()
            for item in stream:
                name, chunk = item[0], item[1]
                extra = item[2] if len(item) > 2 else None
                for line in cutter.feed(name, chunk):
                    if not emit(line, extra):
                        return
            for line in cutter.flush():
                emit(line, None)
            put(("end", None))
        except Exception:  # the source went away or answered badly; the cause is not sent
            put(("error", error_message))

    worker = threading.Thread(target=work, name="hull-logs", daemon=True)
    try:
        worker.start()
        while True:
            try:
                kind, value = await asyncio.wait_for(q.get(), heartbeat)
            except TimeoutError:
                yield PING
                continue
            if kind == "log":
                name, text, truncated, extra = value
                payload = {"type": "log", "stream": name, "line": text, "truncated": truncated}
                if extra:  # only these keys are ever copied from a source's extra
                    payload.update({k: extra[k] for k in ("ts", "priority") if k in extra})
                    payload["truncated"] = bool(truncated or extra.get("truncated"))
                yield frame(payload)
                continue
            yield frame({"type": kind, **({"message": value} if kind == "error" else {})})
            return
    finally:
        stop.set()
        # closing and joining can block (a daemon that answers late, the SDK feeders): never on the event loop
        threading.Thread(target=_reap, args=(box, worker, release), name="hull-logs-reap", daemon=True).start()
