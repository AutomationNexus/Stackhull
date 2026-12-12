"""Shell tickets, live sessions and their limits.

Everything here lives in memory: a ticket is never stored in the database or a log, and a restart
ends every shell. No keystroke or output byte is logged or audited; the session only counts them
as activity.
"""

from __future__ import annotations

import contextlib
import logging
import queue
import secrets
import threading
import time
from collections.abc import Callable
from typing import Any

from stackhull.core.db import now_iso

log = logging.getLogger(__name__)

TICKET_TTL = 30.0
MAX_TICKETS = 256
IDLE_LIMIT = 15 * 60.0  # no input from the browser
MAX_DURATION = 60 * 60.0
MAX_SESSIONS = 4
REVALIDATE = 30.0  # logout, expiry and the toggle are re-checked this often
LINGER_WAIT = 5.0  # how long a closed shell may still run before the close row says so
SWEEP_EVERY = 1.0
SHELL_ARGV = ("sh", "-c", "command -v bash >/dev/null && exec bash || exec sh")
REASONS = ("client", "idle", "max", "disabled", "logout", "error")


class Live:
    """One open shell: a reader thread (output), a writer thread (stdin, resize) and its limits."""

    def __init__(self, mgr: ShellSessions, meta: dict[str, str], *, check: Callable[[], str | None],
                 output: Callable[[bytes], bool], closed: Callable[[], None],
                 audit: Callable[[str, dict[str, Any]], None]) -> None:  # fmt: skip
        self.mgr, self.meta, self.reason = mgr, meta, None
        self._check, self._output, self._closed, self._audit = check, output, closed, audit
        self.started, self.started_at = mgr.clock(), now_iso()
        self.last_input, self.next_check = self.started, self.started + REVALIDATE
        self.tty: Any = None
        self._lock, self._finished, self._done = threading.Lock(), False, threading.Event()
        self._started = threading.Event()  # set once ``start`` has started the threads
        self._in: queue.Queue[Any] = queue.Queue(maxsize=256)
        self._threads = [threading.Thread(target=self._read, name="cs-shell-read", daemon=True),
                         threading.Thread(target=self._write, name="cs-shell-write", daemon=True)]  # fmt: skip

    def start(self, tty: Any) -> None:
        """Attach the exec, start the threads and write the ``shell.open`` row."""
        with self._lock:  # pairs with ``close``: exactly one of them sees the other
            closed = self.reason is not None
            if not closed:
                self.tty = tty
        if closed:  # closed while the exec was being created (shutdown, the toggle): never run it
            with contextlib.suppress(Exception):
                tty.close()
                if not tty.exited():
                    tty.hangup()
            return
        try:
            self._audit("shell.open", {**self.meta, "start": self.started_at})
            for t in self._threads:
                t.start()
        finally:
            self._started.set()

    def _read(self) -> None:
        try:
            while data := self.tty.recv():
                if not self._output(data):
                    return
            self.close("client")  # the shell exited
        except Exception:
            self.close("error")  # a no-op when the close was asked for

    def _write(self) -> None:
        while self.reason is None:
            try:
                item = self._in.get(timeout=1)
            except queue.Empty:
                continue
            try:
                if isinstance(item, bytes):
                    self.tty.send(item)
                elif item is not None:
                    self.tty.resize(*item)
            except Exception:
                self.close("error")

    def send(self, data: bytes) -> None:
        """Queue stdin; a browser that outruns the shell ends the session."""
        self.last_input = self.mgr.clock()
        self._put(data)

    def resize(self, rows: int, cols: int) -> None:
        """Queue a terminal resize."""
        self._put((rows, cols))

    def _put(self, item: Any) -> None:
        try:
            self._in.put_nowait(item)
        except queue.Full:
            self.close("error")

    def close(self, reason: str) -> None:
        """Ask the session to end (first reason wins); safe from any thread, any number of times."""
        with self._lock:
            if self.reason is not None:
                return
            self.reason, tty = reason, self.tty
        if tty is not None:  # not started yet: ``start`` closes it
            with contextlib.suppress(Exception):
                tty.close()
        with contextlib.suppress(queue.Full):
            self._in.put_nowait(None)
        with contextlib.suppress(Exception):
            self._closed()

    def due(self, now: float) -> str | None:
        """Return the reason this session must end now, or ``None``; re-validates every 30 s."""
        if now - self.last_input >= IDLE_LIMIT:
            return "idle"
        if now - self.started >= MAX_DURATION:
            return "max"
        if now >= self.next_check:
            self.next_check = now + REVALIDATE
            return self._check()
        return None

    def finish(self) -> None:
        """Join the threads, confirm the process exited, write ``shell.close`` and free the slot (once)."""
        with self._lock:
            first, self._finished = not self._finished, True
        if not first:
            self._done.wait(LINGER_WAIT + 15)  # the other caller is still at it
            return
        self.close("error")  # only if nobody gave a reason
        try:
            self._finish()
        finally:
            self.mgr._drop(self)
            self._done.set()

    def _finish(self) -> None:
        if self.tty is None:  # never started
            return
        self._started.wait(5)  # a close can land between the exec attaching and the threads starting
        for t in self._threads:
            if t is not threading.current_thread() and t.ident is not None:
                t.join(timeout=5)
        with contextlib.suppress(Exception):
            if not self.tty.exited():
                self.tty.hangup()  # a Docker TTY exec outlives its socket
        deadline, lingering = self.mgr.clock() + LINGER_WAIT, True
        while lingering and self.mgr.clock() < deadline:
            try:
                lingering = not self.tty.exited()
            except Exception:
                lingering = True
            if lingering:
                self.mgr.sleep(0.1)
        self._audit("shell.close", {**self.meta, "start": self.started_at, "end": now_iso(),
                                    "duration_s": round(self.mgr.clock() - self.started, 1),
                                    "reason": self.reason, "lingering": lingering})  # fmt: skip


class ShellSessions:
    """The ticket store and the live sessions; ``clock``/``sleep`` are injectable so tests never wait."""

    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, tick: float = SWEEP_EVERY) -> None:  # fmt: skip
        self.clock, self.sleep, self.tick = clock, sleep, tick
        self._lock = threading.Lock()
        self._tickets: dict[str, tuple[str, str, str, float]] = {}
        self._live: set[Live] = set()
        self._watcher: threading.Thread | None = None
        self._stop = threading.Event()

    # -- tickets

    def issue(self, session: str, app: str, container: str) -> str:
        """Mint a single-use ticket bound to this session, app and container; valid for 30 s."""
        ticket, now = secrets.token_urlsafe(32), self.clock()
        with self._lock:
            self._tickets = {t: v for t, v in self._tickets.items() if v[3] > now}
            if len(self._tickets) >= MAX_TICKETS:
                self._tickets.pop(next(iter(self._tickets)))
            self._tickets[ticket] = (session, app, container, now + TICKET_TTL)
        return ticket

    def redeem(self, ticket: str, session: str, app: str, container: str) -> bool:
        """Consume ``ticket`` (even a wrong one is spent) and say whether it was valid for this open."""
        with self._lock:
            entry = self._tickets.pop(ticket, None)
        return entry is not None and entry[3] > self.clock() and entry[:3] == (session, app, container)

    # -- sessions

    def admit(self, meta: dict[str, str], **hooks: Any) -> Live | None:
        """Reserve one of the four slots, or ``None`` when they are all taken."""
        with self._lock:
            if len(self._live) >= MAX_SESSIONS:
                return None
            live = Live(self, meta, **hooks)
            self._live.add(live)
            self._ensure_watcher()
        return live

    def _ensure_watcher(self) -> None:
        # The caller holds the lock.
        if self._watcher is None and self._live:
            self._watcher = threading.Thread(target=self._watch, name="cs-shell-watch", daemon=True)
            self._watcher.start()

    def _drop(self, live: Live) -> None:
        with self._lock:
            self._live.discard(live)

    def live(self) -> list[Live]:
        """Return the open sessions."""
        with self._lock:
            return list(self._live)

    def sweep(self) -> None:
        """Close every session past a limit (idle, maximum), or whose login or the toggle is gone."""
        now = self.clock()
        for live in self.live():
            if live.reason is None and (why := live.due(now)):
                live.close(why)

    def _watch(self) -> None:
        while not self._stop.wait(self.tick):
            try:
                self.sweep()
            except Exception:
                log.exception("shell session sweep failed")
            with self._lock:
                if not self._live:
                    self._watcher = None
                    return

    def close_all(self, reason: str) -> None:
        """End every session and wait for its threads (the toggle turned off, or shutdown)."""
        for live in self.live():
            live.close(reason)
            live.finish()
        with self._lock:
            watcher = self._watcher
        if watcher is not None:
            self._stop.set()
            watcher.join(timeout=5)
            self._stop.clear()
            # A stopped watcher never clears itself; a shell opened after (or during) this needs a new one.
            with self._lock:
                if self._watcher is watcher and not watcher.is_alive():
                    self._watcher = None
                self._ensure_watcher()
