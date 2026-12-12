"""The in-process scheduler: intervals and daily times, no catch-up (except an opt-in `Interval`).

Two clocks. An ``Interval`` means "this long after the last run", so it is timed on the monotonic clock
(``clock.mono()``, ``time.monotonic``): a clock step, an NTP correction or a manual ``date`` change does not move
it. ``Daily`` follows the host's wall clock (DST gap and fold handling) and is unchanged. On Linux the
monotonic clock does not count time spent suspended, so after a resume interval schedules carry on where they
were, with no burst; a schedule that must run at a wall time after a suspend has to be a ``Daily`` one (which
also has no catch-up). A clock with no ``mono`` falls back to ``now().timestamp()``.
"""

from __future__ import annotations

import logging
import random
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from stackhull.core import activity
from stackhull.core.jobs import JobConflict

log = logging.getLogger(__name__)

REEVALUATE_SECONDS = 300
CATCH_UP_DELAY = 300  # long enough for apps that are still starting after a boot
_NAME = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")
_HHMM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_LIVE = ("queued", "running")


@dataclass(frozen=True)
class Interval:
    """Every ``seconds``; the first run is one interval (plus ``offset``) after start.

    ``offset`` delays only the first run, so one schedule can start after another of the same interval.
    ``catch_up`` makes the first run follow the last scheduled job of the same name: when that is older than one
    interval (or there is none) the first run comes ``CATCH_UP_DELAY`` seconds after start instead, so a manager
    restarted more often than the interval still runs the schedule; a first run is never sooner than that delay
    (or the interval, when the interval is shorter).
    ``offset`` is added to the first run in every case.
    """

    seconds: float
    jitter: float = 0
    offset: float = 0
    catch_up: bool = False


@dataclass(frozen=True)
class Daily:
    """At host-local ``HH:MM``; a DST gap runs at the first valid minute, a fold runs once."""

    at: str
    jitter: float = 0

    def __post_init__(self) -> None:
        """Reject anything but ``HH:MM``."""
        if not _HHMM.match(self.at):
            raise ValueError(f"Daily time must be HH:MM, got {self.at!r}")


Trigger = Interval | Daily
TriggerSpec = Trigger | Callable[[Any], Trigger | None]


class UnknownSchedule(LookupError):
    """No schedule has that name."""


class ScheduleDisabled(RuntimeError):
    """The schedule's trigger is off in settings, so the scheduler never runs it."""


class SystemClock:
    """The real clock; ``now`` is timezone-aware in the host's local zone."""

    def now(self) -> datetime:
        """Return the current local time."""
        return datetime.now().astimezone()

    def mono(self) -> float:
        """Return monotonic seconds; interval schedules are timed on this."""
        return time.monotonic()


def _resolve(naive: datetime) -> float:
    """Epoch of a local wall time; a time inside a DST gap moves to the first valid minute."""
    for step in range(181):
        cand = naive + timedelta(minutes=step)
        ts = cand.timestamp()
        if datetime.fromtimestamp(ts) == cand:
            return ts
    return naive.timestamp()  # unreachable for real zones


def _next_daily(trigger: Daily, now: datetime) -> float:
    hh, mm = (int(x) for x in trigger.at.split(":"))
    today = now.astimezone().replace(tzinfo=None, hour=hh, minute=mm, second=0, microsecond=0)
    for day in range(3):
        ts = _resolve(today + timedelta(days=day))
        if ts > now.timestamp():
            return ts
    raise AssertionError("no future occurrence")  # pragma: no cover


def _describe(trigger: Trigger | None) -> dict[str, Any] | None:
    if trigger is None:
        return None
    if isinstance(trigger, Interval):
        return {"kind": "interval", "seconds": trigger.seconds, "jitter": trigger.jitter}
    return {"kind": "daily", "at": trigger.at, "jitter": trigger.jitter}


@dataclass
class _Entry:
    """One schedule.

    Exactly one of ``next`` (a ``Daily``, wall epoch) and ``next_mono`` (an ``Interval``, monotonic seconds)
    is set while enabled and started; both are ``None`` otherwise.
    """

    name: str
    spec: TriggerSpec
    action: Callable[[Any], int | None]
    trigger: Trigger | None = None
    next: float | None = None
    next_mono: float | None = None
    last_job: int | None = None


class Scheduler:
    """Runs registered actions on their triggers from one daemon thread."""

    def __init__(self, runtime: Any, *, clock: Any = None, rng: random.Random | None = None):
        self.runtime = runtime
        self.clock = clock or SystemClock()
        self.rng = rng or random.Random()
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False
        self._dirty = False
        self._reevaluated = float("-inf")  # monotonic seconds

    @property
    def alive(self) -> bool:
        """True while the loop thread has been started and is running."""
        thread = self._thread
        return thread is not None and thread.is_alive()

    def lag_seconds(self, now: datetime) -> float:
        """How late the most overdue wall-clock schedule is (0.0 when none); a snapshot, runs nothing."""
        stamp, mono = now.timestamp(), self._mono(now)
        with self._lock:
            walls = [self._wall(e, now, mono) for e in self._entries.values()]
        return max((stamp - w for w in walls if w is not None and w <= stamp), default=0.0)

    # -- registration ----------------------------------------------------------------------

    def register(self, name: str, trigger: TriggerSpec, action: Callable[[Any], int | None]) -> None:
        """Add a schedule; a bad or duplicate ``name`` raises ``ValueError``."""
        if not _NAME.match(name):
            raise ValueError(f"invalid schedule name {name!r}")
        with self._lock:
            if name in self._entries:
                raise ValueError(f"schedule {name!r} is already registered")
            entry = self._entries[name] = _Entry(name, trigger, action)
            if self._started:
                self._reschedule(entry, self.clock.now(), force=True)
        self._wake.set()

    def _mono(self, now: datetime) -> float:
        """Monotonic seconds from the clock; a clock without ``mono`` falls back to wall time."""
        mono = getattr(self.clock, "mono", None)
        return mono() if mono is not None else now.timestamp()

    @staticmethod
    def _wall(entry: _Entry, now: datetime, mono: float) -> float | None:
        """Return the entry's next run as a wall epoch (an interval's is derived for display)."""
        if entry.next_mono is not None:
            return now.timestamp() + (entry.next_mono - mono)
        return entry.next

    def next_runs(self) -> dict[str, datetime | None]:
        """Each schedule's next run (``None`` when disabled or not started)."""
        now = self.clock.now()
        mono = self._mono(now)
        with self._lock:
            walls = {n: self._wall(e, now, mono) for n, e in self._entries.items()}
        return {n: None if w is None else datetime.fromtimestamp(w).astimezone() for n, w in walls.items()}

    def entries(self) -> list[dict[str, Any]]:
        """Every schedule, sorted by name: trigger, next run, last job and whether it is live.

        A snapshot under the lock; it never calls an action. ``trigger`` is evaluated fresh, so a
        schedule switched off in settings shows ``enabled: false`` at once.
        """
        now = self.clock.now()
        mono = self._mono(now)
        with self._lock:
            out = []
            for name in sorted(self._entries):
                e = self._entries[name]
                trigger = self._trigger_of(e)
                wall = self._wall(e, now, mono)
                out.append({
                    "name": name, "enabled": trigger is not None, "trigger": _describe(trigger),
                    "next_run": None if wall is None
                    else datetime.fromtimestamp(wall).astimezone().isoformat(timespec="seconds"),
                    "last_job": e.last_job, "live": self._job_live(e.last_job),
                })  # fmt: skip
            return out

    def run_now(self, name: str, actor: str) -> int | None:
        """Call the schedule's action as a natural fire would and return its job id (or ``None``).

        The action is called unchanged, so its own guards and actor apply; the caller's ``actor``
        goes on one ``schedule.run`` activity row. The next natural run is left as it is. Raises
        ``UnknownSchedule``, ``ScheduleDisabled``, or ``JobConflict`` while the last job is live;
        an action that raises propagates and writes no row.
        """
        with self._lock:  # the same lock run_pending holds: one entry never runs twice at once
            entry = self._entries.get(name)
            if entry is None:
                raise UnknownSchedule(f"unknown schedule {name!r}")
            if self._trigger_of(entry) is None:
                raise ScheduleDisabled(f"schedule {name} is disabled")
            if self._job_live(entry.last_job):
                raise JobConflict(f"schedule {name}: job {entry.last_job} is still running")
            entry.last_job = job = entry.action(self.runtime)
        activity.record(self.runtime.db, actor=actor, action="schedule.run", target=name, detail={"job": job})
        return job

    # -- timing ----------------------------------------------------------------------------

    def _trigger_of(self, entry: _Entry) -> Trigger | None:
        if not callable(entry.spec):
            return entry.spec
        try:
            return entry.spec(self.runtime.settings)
        except Exception:
            log.exception("schedule %s: trigger failed", entry.name)
            return entry.trigger

    def _last_scheduled_run(self, name: str) -> float | None:
        """Epoch of the newest job the scheduler submitted under ``name``; ``None`` when there is none."""
        row = self.runtime.db.connection().execute(
            "SELECT MAX(created_at) AS at FROM jobs WHERE kind = ? AND actor = 'scheduler' "
            "AND status NOT IN ('interrupted', 'cancelled')", (name,)
        ).fetchone()
        if row is None or row["at"] is None:
            return None
        return datetime.fromisoformat(row["at"]).timestamp()

    def _first_delay(self, trigger: Interval, name: str, now: datetime) -> float:
        """Seconds until a first run, ``offset`` included: one interval, or less with ``catch_up``.

        With ``catch_up`` an overdue schedule runs ``CATCH_UP_DELAY`` after start; one that is not overdue runs when
        its interval since the last run is up, but never sooner than ``CATCH_UP_DELAY`` (or the interval, when
        shorter) after start (apps may still be starting) and never later than one interval (a last run stamped in
        the future, after a clock step back).
        """
        if not trigger.catch_up:
            return trigger.seconds + trigger.offset
        try:
            last = self._last_scheduled_run(name)
        except Exception:
            log.exception("schedule %s: last run unknown, using the normal first run", name)
            return trigger.seconds + trigger.offset
        soonest = min(CATCH_UP_DELAY, trigger.seconds)  # a short interval never waits longer than itself
        if last is None or now.timestamp() - last >= trigger.seconds:
            return soonest + trigger.offset
        left = last + trigger.seconds - now.timestamp()
        return min(trigger.seconds, max(soonest, left)) + trigger.offset

    def _compute(self, trigger: Trigger, now: datetime, *, first: bool = False, name: str = "") -> float:
        if isinstance(trigger, Interval):
            base = now.timestamp() + (self._first_delay(trigger, name, now) if first else trigger.seconds)
        else:
            base = _next_daily(trigger, now)
        return base + (self.rng.uniform(0, trigger.jitter) if trigger.jitter else 0)

    def _reschedule(self, entry: _Entry, now: datetime, *, force: bool = False, mono: float | None = None) -> None:
        trigger = self._trigger_of(entry)
        fresh = entry.next is None and entry.next_mono is None
        if trigger is None:
            entry.trigger, entry.next, entry.next_mono = None, None, None
        elif force or trigger != entry.trigger or fresh:
            due = self._compute(trigger, now, first=fresh, name=entry.name)
            entry.trigger = trigger
            if isinstance(trigger, Interval):  # the delay (jitter, offset included) rides on the monotonic clock
                base = self._mono(now) if mono is None else mono
                entry.next, entry.next_mono = None, base + (due - now.timestamp())
            else:
                entry.next, entry.next_mono = due, None

    def _job_live(self, job_id: int | None) -> bool:
        if job_id is None:
            return False
        try:
            return self.runtime.runner.get(job_id).status in _LIVE
        except KeyError:
            return False

    def run_pending(self, now: datetime) -> list[str]:
        """Run every due schedule once and return the names that ran."""
        ran: list[str] = []
        mono = self._mono(now)
        with self._lock:
            if self._dirty or mono - self._reevaluated >= REEVALUATE_SECONDS:
                self._dirty, self._reevaluated = False, mono
                for entry in self._entries.values():
                    if callable(entry.spec):
                        self._reschedule(entry, now, mono=mono)
            for entry in list(self._entries.values()):
                if entry.next_mono is not None:
                    if entry.next_mono > mono:
                        continue
                elif entry.next is None or entry.next > now.timestamp():
                    continue
                if self._job_live(entry.last_job):
                    log.info("schedule %s skipped: job %s still running", entry.name, entry.last_job)
                else:
                    ran.append(entry.name)
                    try:
                        entry.last_job = entry.action(self.runtime)
                    except JobConflict as exc:  # a twin is queued or running (one replayed after a restart, say)
                        log.info("schedule %s skipped: %s", entry.name, exc)
                    except Exception:
                        log.exception("schedule %s failed", entry.name)
                self._reschedule(entry, now, force=True, mono=mono)
        return ran

    # -- thread ----------------------------------------------------------------------------

    def start(self) -> None:
        """Compute the first runs and start the loop thread."""
        with self._lock:
            now = self.clock.now()
            self._started = True
            for entry in self._entries.values():
                self._reschedule(entry, now, force=True)
        self.runtime.store.add_listener(self._on_settings)
        self._thread = threading.Thread(target=self._loop, name="cs-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the loop and wait for it."""
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=10)
            self._thread = None

    def _on_settings(self, group: str, changed: list[str], actor: str) -> None:
        self._dirty = True
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            now = self.clock.now()
            mono = self._mono(now)
            try:
                self.run_pending(now)
            except Exception:
                log.exception("scheduler loop failed")
            with self._lock:
                left = []
                for e in self._entries.values():
                    if e.next_mono is not None:
                        left.append(e.next_mono - mono)
                    elif e.next is not None:
                        left.append(e.next - now.timestamp())
            wait = min([REEVALUATE_SECONDS, *left])
            self._wake.wait(max(0.05, wait))
            self._wake.clear()
