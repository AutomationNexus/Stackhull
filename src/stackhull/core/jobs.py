"""The job runner: persisted, logged, lock-taking, cancellable jobs (ARCH section 9)."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stackhull.core import activity, logctx, retention
from stackhull.core.db import Database, now_iso
from stackhull.core.locks import LockBusy, _try_lock, _unlock, acquire
from stackhull.core.paths import StatePaths
from stackhull.core.redaction import MASK, redact
from stackhull.storage.ownership import CancelToken, OwnershipCancelled

log = logging.getLogger(__name__)

ACTORS = ("operator", "scheduler", "system")
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$")
_FINISHED = ("succeeded", "failed", "cancelled", "interrupted")
_RETRY_FROM = ("failed", "cancelled", "interrupted")
# Kinds one may run again with the same params (recovery): each re-reads live state instead of replaying a
# decision, so a retry is a fresh attempt, never a stale one. The list is deliberately small: one-shot kinds
# (cleanup previews, migrations, secret rotation, switch/rollback/finalize, generation upgrade) stay out.
RETRIABLE = frozenset({
    "app.install", "app.remove", "app.redeploy", "app.restart", "app.start", "app.stop",
    "app.takeover_undo", "app.close_ports", "backup.run", "backup.restore", "backup.verify", "cert.issue",
    "edge.apply", "edge.reconcile", "edge.recover_move", "edge.set_app", "health.sweep", "links.sync",
    "system.drift_check", "update.apply", "update.check", "vpn.redeploy",
})  # fmt: skip
# A job kind that should never run longer than this is reported as overdue while it is still running (report only:
# nothing cancels it). The limits are deliberately generous and count only the time the job worked: time spent
# waiting for a lock is left out (``lock_wait_s``). A kind whose runtime grows with data size or link speed has no
# limit: installs, redeploys and update applies pull image layers; backups, verifies, restores and migrations read
# whole archives.
DEADLINES_S = {
    "health.sweep": 900, "links.sync": 900, "system.drift_check": 900,
    "cert.issue": 1500, "update.check": 1800, "edge.apply": 1800,
}
LOCK_WAIT = "waiting for lock "  # the job log line a lock wait starts with ...
LOCK_HELD = "got lock "  # ... and the one it ends with once the lock is held
# Kinds whose still-queued system rows survive a manager restart and run at the next start. Each re-reads live state
# and converges, so running it late is the same as running it on time. Only a scheduler or system row is replayed:
# an operator's row of any kind (a link switch or unlink, a forced certificate issue) is a decision made by someone
# who may no longer be there, so it is interrupted and shown to the operator instead. ``health.sweep`` stays out: a
# sweep run at start probes apps that are still booting, and its own schedule runs it again soon enough. A subset
# of ``RETRIABLE`` (a unit test enforces it); widening it is a one-line change.
REQUEUE_KINDS = frozenset({
    "cert.issue", "edge.apply", "edge.reconcile", "links.sync", "system.drift_check", "update.check",
})  # fmt: skip
REQUEUE_MAX_AGE_S = 1800  # a queued row older than this is stale intent: interrupted, never replayed
# new status -> the statuses it may be written from (the whole state machine)
_FROM = {
    "running": ("queued",),
    "cancelled": ("queued", "running"),
    "interrupted": ("queued", "running"),
    "succeeded": ("running",),
    "failed": ("running",),
}
# a lock wait inside ``JobContext.shielded`` ignores a cancel, so it is bounded instead (WP-221)
SHIELDED_LOCK_WAIT_S = 600.0
LOCK_ATTEMPTS = 3  # resolve -> acquire -> verify rounds before a job defers (WP-321c, WP-350)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)


class JobCancelled(Exception):
    """Raised at a step boundary when the job was cancelled."""


class JobConflict(RuntimeError):
    """A single-flight kind already has a queued or running job."""


@dataclass(frozen=True)
class JobEvent:
    """A change to a job: ``status``, ``log`` or ``progress`` (data shapes per type)."""

    job_id: int
    type: str
    data: dict[str, Any]


@dataclass(frozen=True)
class JobRecord:
    """One ``jobs`` row."""

    id: int
    kind: str
    app_id: str | None
    status: str
    progress: int
    created_at: str
    started_at: str | None
    finished_at: str | None
    actor: str
    error: str | None
    log_path: str


@dataclass(frozen=True)
class _Kind:
    fn: Callable[[JobContext, dict[str, Any]], Any]
    locks: Callable[[dict[str, Any], Any], list[str]]
    single_flight: bool
    quiet: bool = False


_KINDS: dict[str, _Kind] = {}
QUIET_KEEP_DAYS = 1  # a succeeded scheduler run of a quiet kind leaves nothing worth keeping longer


def register_kind(
    kind: str,
    fn: Callable[[JobContext, dict[str, Any]], Any],
    *,
    locks: Callable[[dict[str, Any], Any], list[str]],
    single_flight: bool = False,
    quiet: bool = False,
) -> None:
    """Register a job kind; a bad name or a duplicate raises ``ValueError``.

    ``quiet`` (WP-313): a succeeded run submitted by the scheduler writes no ``job.<kind>.start/end`` activity rows
    (a failed or cancelled one writes both after the fact; other actors always write them), and its job row is
    pruned after ``QUIET_KEEP_DAYS``. A run whose handler called ``ctx.mark_acted()`` (WP-312b) counts as an event:
    it writes both rows (the start row late, stamped with the job's start time) and keeps the normal retention. Self-rollback reads those rows, so only kinds in ``selfrollback.SAFE_JOBS``
    may be quiet (a unit test enforces it).
    """
    if not _KIND_RE.match(kind):
        raise ValueError(f"invalid job kind {kind!r}")
    if kind in _KINDS:
        raise ValueError(f"job kind {kind!r} is already registered")
    _KINDS[kind] = _Kind(fn, locks, single_flight, quiet)


def _open_log(path: Path) -> int:
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY, 0o600)


def _take_file_lock(path: Path) -> int | None:
    """Take a kernel lock on ``path`` (created 0600); ``None`` when someone holds it."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | _BINARY, 0o600)
    if _try_lock(fd):
        return fd
    os.close(fd)
    return None


def lock_wait_s(lines: list[str], now: datetime) -> float:
    """Return the seconds a job log shows the job waiting for a lock; a wait still open counts up to ``now``.

    Each line is ``<ISO time> <text>`` as ``JobContext.log`` writes it. A wait starts at a ``LOCK_WAIT`` line and ends
    at the next ``LOCK_HELD`` (or give-up) line; a line whose time does not parse is ignored.
    """

    def when(stamp: str) -> datetime | None:
        try:
            t = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            return None
        return t.replace(tzinfo=UTC) if t.tzinfo is None else t

    total, since = 0.0, None
    for line in lines:
        stamp, _, text = line.partition(" ")
        if since is None and text.startswith(LOCK_WAIT):
            since = when(stamp)
        elif since is not None and text.startswith((LOCK_HELD, "gave up " + LOCK_WAIT)) and (end := when(stamp)):
            total += max(0.0, (end - since).total_seconds())
            since = None
    if since is not None:
        total += max(0.0, (now - since).total_seconds())
    return total


class JobContext:
    """What a job function sees: log, steps, progress, cancel token, runtime."""

    def __init__(self, runner: JobRunner, job_id: int, cancel_token: CancelToken | None = None) -> None:
        self.job_id = job_id
        self.runtime = runner.runtime
        self.cancel_token = cancel_token or CancelToken()
        self.emitted: set[str] = set()
        self._runner = runner
        self.acted = False  # WP-312b: a quiet kind's handler sets it when the run changed something
        self._fd = _open_log(runner.log_path(job_id))
        try:
            self._offset = os.fstat(self._fd).st_size
        except BaseException:  # the descriptor is not yet owned by anything that closes it
            os.close(self._fd)
            raise
        self._last_progress = float("-inf")
        self._shield = 0

    def log(self, message: str) -> None:
        """Append timestamped, redacted lines to the job log and emit them."""
        for line in redact(message).splitlines() or [""]:
            data = f"{now_iso()} {line}\n".encode()
            os.write(self._fd, data)
            self._offset += len(data)
            self._runner._emit(JobEvent(self.job_id, "log", {"line": line, "offset": self._offset}))

    def mark_acted(self) -> None:
        """Say that this run changed something an operator must be able to trace (WP-312b).

        A quiet kind then keeps its ``job.<kind>.start/end`` activity rows and its job row and log for the normal
        retention; a run that never calls this stays silent and is pruned after ``QUIET_KEEP_DAYS``.
        """
        self.acted = True

    def check_cancel(self) -> None:
        """Raise ``JobCancelled`` if the job was cancelled (never inside ``shielded``)."""
        if self.cancel_token.cancelled and not self._shield:
            raise JobCancelled("cancelled")

    @contextmanager
    def shielded(self) -> Iterator[None]:
        """Run a block that must finish (a switch restore, WP-220a): its steps and lock waits ignore a cancel.

        The token stays set, so the first step after the block raises ``JobCancelled``. Blocks nest.
        """
        self._shield += 1
        try:
            yield
        finally:
            self._shield -= 1

    def step(self, name: str) -> None:
        """Log ``-- <name>``; steps are the only cancellation points."""
        self.log(f"-- {name}")
        self.check_cancel()

    @contextmanager
    def locked(self, *names: str) -> Iterator[None]:
        """Hold the named locks (canonical order) while waiting cancellably; none means no lock.

        A job that registers ``locks=[]`` takes its locks here, once per unit of work (WP-21). Inside
        ``shielded`` a cancel cannot end the wait, so it gives up with ``LockBusy`` after ``SHIELDED_LOCK_WAIT_S``.
        """
        with ExitStack() as stack:
            waited = False
            deadline = time.monotonic() + SHIELDED_LOCK_WAIT_S
            while names:
                try:
                    stack.enter_context(acquire(*names, timeout=1, owner=f"job:{self.job_id}",
                                                paths=self._runner.paths))  # fmt: skip
                    break
                except LockBusy:
                    if not waited:
                        self.log(f"{LOCK_WAIT}{', '.join(sorted(names))}")
                        waited = True
                    self.check_cancel()
                    if self._shield and time.monotonic() > deadline:
                        self.log(f"gave up waiting for lock {', '.join(sorted(names))} in a shielded step")
                        raise
            if waited:  # closes the wait in the log, so the overdue check can leave it out
                self.log(f"{LOCK_HELD}{', '.join(sorted(names))}")
            self.check_cancel()
            yield

    def run_locked(self, resolve: Callable[[], list[str]], body: Callable[[], Any], *, label: str,
                   verify: Callable[[], list[str]] | None = None) -> tuple[bool, Any]:  # fmt: skip
        """Resolve -> acquire -> verify the lock set, then run ``body`` holding it (WP-350, the WP-321c pattern).

        ``resolve`` derives the lock names from live state before the wait; that state can move while the job queues,
        so ``verify`` (default: ``resolve`` again) is re-read under the locks. A name it adds that is not held
        releases everything and retries, at most ``LOCK_ATTEMPTS`` rounds; the result is then ``(False, None)`` and
        ``body`` never ran (the caller defers, its phase untouched). Returns ``(True, body())`` otherwise.
        """
        check = verify or resolve
        for attempt in range(1, LOCK_ATTEMPTS + 1):
            names = resolve()
            with self.locked(*names):
                if new := sorted(set(check()) - set(names)):
                    self.log(f"{label}: {', '.join(new)} joined the lock set while waiting (attempt "
                             f"{attempt}/{LOCK_ATTEMPTS}); taking the locks again")  # fmt: skip
                    continue
                return True, body()
        self.log(f"{label}: deferred, the lock set kept changing for {LOCK_ATTEMPTS} attempts; nothing was started")
        return False, None

    def progress(self, pct: int, note: str | None = None) -> None:
        """Store the progress (at most once a second)."""
        if time.monotonic() - self._last_progress < 1:
            return
        self._last_progress = time.monotonic()
        with self._runner.db.transaction() as conn:
            conn.execute("UPDATE jobs SET progress = ? WHERE id = ?", (int(pct), self.job_id))
        note = redact(note) if note else note
        self._runner._emit(JobEvent(self.job_id, "progress", {"pct": int(pct), "note": note}))

    def close(self) -> None:
        """Close the log file."""
        os.close(self._fd)


# Scheduler and system work is background work: an operator click must never wait behind it (CORE-5).
_LOW_ACTORS = ("scheduler", "system")


def _replayable(row: Mapping[str, Any], now: datetime | None = None) -> bool:
    """Return whether a still-queued row may wait for the next start instead of being interrupted.

    The stored params are a redacted copy, so a row replays only when that copy is complete: no mask in it and it
    parses as JSON. The kind must be one of ``REQUEUE_KINDS``, the actor a scheduler or system one (an operator's
    row is never replayed, whatever its kind) and the row younger than ``REQUEUE_MAX_AGE_S``.
    """
    if row["kind"] not in REQUEUE_KINDS or row["actor"] not in _LOW_ACTORS:
        return False
    text = row["params_json"]
    if not isinstance(text, str) or MASK in text:
        return False
    try:
        if not isinstance(json.loads(text), dict):
            return False
        created = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    age = ((now or datetime.now(UTC)) - created).total_seconds()
    return 0 <= age < REQUEUE_MAX_AGE_S


class JobRunner:
    """Runs registered kinds in worker threads (daemon) or inline (CLI).

    Two lanes: ``operators`` submit to a high lane, the scheduler and system jobs to a low lane. The general
    workers take the high lane first, so an operator job starts before queued background work; one reserved
    worker takes the high lane only, so an operator job starts even while every general worker is parked on a
    lock.
    """

    def __init__(self, runtime: Any, *, workers: int = 2, reserved: int = 1) -> None:
        self.runtime = runtime
        self.db: Database = runtime.db
        self.paths: StatePaths = runtime.paths
        self._workers = workers
        self._reserved = reserved
        self._cond = threading.Condition()
        self._high: deque[int] = deque()
        self._low: deque[int] = deque()
        self._closing = False
        self._threads: list[threading.Thread] = []
        self._runner_fd: int | None = None
        self._listeners: list[Callable[[JobEvent], None]] = []
        self._running: dict[int, JobContext] = {}
        # WP-350: tokens of jobs a worker owns but whose context is not built yet (registered BEFORE the running flip)
        self._starting: dict[int, CancelToken] = {}
        # params stay in memory: the stored copy is redacted for display and may not round-trip
        self._pending: dict[int, tuple[str, dict[str, Any], str | None, str]] = {}

    # -- paths, events ---------------------------------------------------------------------

    def log_path(self, job_id: int) -> Path:
        """Return the job log path."""
        return self.paths.jobs / f"{job_id}.log"

    def add_listener(self, fn: Callable[[JobEvent], None]) -> None:
        """Register a callback for every ``JobEvent`` (called from the job's thread)."""
        self._listeners.append(fn)

    def _emit(self, event: JobEvent) -> None:
        for fn in list(self._listeners):
            try:
                fn(event)
            except Exception:
                log.exception("job listener failed")

    # -- submit / run ----------------------------------------------------------------------

    def _insert(self, kind: str, params: Mapping[str, Any], app_id: str | None, actor: str,
                status: str, take_lock: bool = False):  # fmt: skip
        spec = _KINDS.get(kind)
        if spec is None:
            raise ValueError(f"unknown job kind {kind!r}")
        if actor not in ACTORS:
            raise ValueError(f"invalid actor {actor!r}")
        params_json = redact(json.dumps(params, sort_keys=True))  # a Secret raises TypeError
        now = now_iso()
        with self.db.transaction() as conn:
            if spec.single_flight and conn.execute(
                "SELECT 1 FROM jobs WHERE kind = ? AND status IN ('queued','running')", (kind,)
            ).fetchone():
                raise JobConflict(f"a {kind} job is already queued or running")
            cur = conn.execute(
                "INSERT INTO jobs(kind, app_id, params_json, status, created_at, started_at, "
                "actor, log_path) VALUES (?,?,?,?,?,?,?,'')",
                (kind, app_id, params_json, status, now, now if status == "running" else None,
                 actor),
            )  # fmt: skip
            job_id = int(cur.lastrowid)
            conn.execute("UPDATE jobs SET log_path = ? WHERE id = ?", (f"jobs/{job_id}.log", job_id))
            # lock before commit so a sweep never sees a running row without a live lock
            fd = _take_file_lock(self.paths.jobs / f"{job_id}.lock") if take_lock else None
        return job_id, fd

    def submit(
        self, kind: str, params: Mapping[str, Any], *, app_id: str | None = None, actor: str
    ) -> int:
        """Queue a job for the worker pool and return its id."""
        job_id, _ = self._insert(kind, params, app_id, actor, "queued")
        self._pending[job_id] = (kind, dict(params), app_id, actor)
        with self._cond:
            (self._low if actor in _LOW_ACTORS else self._high).append(job_id)
            self._cond.notify_all()
        return job_id

    def run_inline(
        self, kind: str, params: Mapping[str, Any], *, app_id: str | None = None, actor: str,
        on_event: Callable[[JobEvent], None] | None = None,
    ) -> JobRecord:  # fmt: skip
        """Run a job in the calling thread through the same wrapper as a worker."""
        job_id, fd = self._insert(kind, params, app_id, actor, "running", take_lock=True)
        if on_event:
            self.add_listener(lambda e: on_event(e) if e.job_id == job_id else None)
        self._run(job_id, fd, kind, dict(params), app_id, actor)
        return self.get(job_id)

    def _run(self, job_id, lock_fd, kind, params, app_id, actor, token: CancelToken | None = None) -> None:
        with logctx.scope(job=job_id, kind=kind, app=app_id):  # WP-338: every log line says whose it is
            self._run_bound(job_id, lock_fd, kind, params, app_id, actor, token)

    def _run_bound(self, job_id, lock_fd, kind, params, app_id, actor, token: CancelToken | None = None) -> None:
        spec = _KINDS[kind]
        quiet = spec.quiet and actor == "scheduler"  # WP-313: only a succeeded scheduler run is silent
        ctx: JobContext | None = None
        status, error = "succeeded", None
        wrote_start = False
        try:
            ctx = JobContext(self, job_id, token)  # CORE-8: inside the try, so ENOSPC here still fails the job
            self._running[job_id] = ctx  # before the start row: a failing INSERT still logs, releases and finishes
            if not quiet:
                activity.record(self.db, actor=actor, action=f"job.{kind}.start", target=app_id,
                                detail={"job_id": job_id})  # fmt: skip
                wrote_start = True
            with ctx.locked(*spec.locks(params, self.runtime)):
                spec.fn(ctx, params)
        except (JobCancelled, OwnershipCancelled):
            status = "cancelled"
            if ctx is not None:
                ctx.log("cancelled")
        except Exception as exc:
            log.exception("job %s (%s) failed", job_id, kind)
            status, error = "failed", redact(f"{type(exc).__name__}: {exc}")[:500]
            if ctx is not None:
                ctx.log(f"failed: {error}")
        try:
            if not self._set_status(job_id, status, error=error, emitted=ctx.emitted if ctx else None):
                status = self.get(job_id).status
            silent = quiet and status == "succeeded" and not (ctx is not None and ctx.acted)
            if not silent:
                if not wrote_start:  # a quiet run that failed or acted, or a start that could not be written
                    # Should this INSERT raise after a succeeded run, the job stays succeeded (already written), the
                    # exception reaches the caller and the lock is still released by the finally below.
                    self._late_start(job_id, kind, app_id, actor)
                activity.record(self.db, actor=actor, action=f"job.{kind}.end", target=app_id,
                                detail={"job_id": job_id, "status": status})  # fmt: skip
        finally:
            self._running.pop(job_id, None)
            self._starting.pop(job_id, None)
            if ctx is not None:
                ctx.close()
            _unlock(lock_fd)

    def _late_start(self, job_id: int, kind: str, app_id: str | None, actor: str) -> None:
        """Append the ``job.<kind>.start`` row a quiet run skipped, stamped with the job's real start time.

        The row gets the id after the run's own rows but ``ts`` = ``jobs.started_at`` (``created_at`` when it never
        started), so a ``ts`` scan (self-rollback) sees the pair in the job's own window and the ``end`` row, written
        next, always has the higher id and the later ``ts``. ``activity`` stays append-only: this is one INSERT.
        """
        row = self.db.connection().execute("SELECT started_at, created_at FROM jobs WHERE id = ?", (job_id,)).fetchone()
        ts = (row["started_at"] or row["created_at"]) if row else now_iso()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO activity(ts, actor, action, target, detail_json) VALUES (?,?,?,?,?)",
                         (ts, actor, f"job.{kind}.start", app_id, json.dumps({"job_id": job_id}, sort_keys=True)))

    def _set_status(self, job_id: int, status: str, *, error: str | None = None,
                    emitted: set[str] | None = None) -> bool:  # fmt: skip
        """Change a status (the only place); an illegal transition is refused and logged."""
        froms = _FROM[status]
        now = now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                f"UPDATE jobs SET status = ?, error = COALESCE(?, error), "  # nosec B608 - fixed
                f"started_at = CASE WHEN ? = 'running' THEN ? ELSE started_at END, "
                f"finished_at = CASE WHEN ? = 'running' THEN finished_at ELSE ? END "
                f"WHERE id = ? AND status IN ({','.join('?' * len(froms))})",
                (status, error, status, now, status, now, job_id, *froms),
            )
        if cur.rowcount != 1:
            log.warning("job %s: refused transition to %s", job_id, status)
            return False
        data: dict[str, Any] = {"status": status}
        if status in _FINISHED:
            data.update(emitted=sorted(emitted or ()), error=error)
        self._emit(JobEvent(job_id, "status", data))
        return True

    # -- worker pool -----------------------------------------------------------------------

    @property
    def accepting(self) -> bool:
        """True while the worker pool runs, so a ``submit`` will be picked up."""
        return bool(self._threads)

    def workers_alive(self) -> bool:
        """Return whether the pool was started and every general and reserved worker is still alive."""
        return bool(self._threads) and all(t.is_alive() for t in self._threads)

    def queue_stats(self) -> dict[str, int | None]:
        """Queued and running counts plus the oldest queued row's age, read from SQL.

        Read from the database rather than the in-memory lanes: those are cleared by ``stop`` and are only one
        process's view, while ``jobs`` is the shared record.
        """
        conn = self.db.connection()
        queued = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status = 'queued'").fetchone()[0])
        running = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status = 'running'").fetchone()[0])
        age = conn.execute(
            "SELECT CAST(strftime('%s','now') AS INTEGER) - CAST(strftime('%s', MIN(created_at)) AS INTEGER) "
            "FROM jobs WHERE status = 'queued'"
        ).fetchone()[0]
        return {"queued": queued, "running": running,
                "oldest_queued_age_s": None if age is None else max(0, int(age))}  # fmt: skip

    def start(self) -> list[int]:
        """Take the runner lock, sweep stale rows, queue the kept rows again, start the workers; return the swept ids.

        Only the pool owner gets here, so the rows a previous pool kept (``REQUEUE_KINDS``, see ``stop``) are queued
        again from the database, oldest first, in the lane their actor picks. A row that no longer qualifies (it aged
        out, or its kind is not registered in this release) is interrupted instead.
        """
        fd = _take_file_lock(self.paths.jobs / "runner.lock")
        if fd is None:
            raise RuntimeError("another process is already running the job workers")
        self._runner_fd = fd
        swept = self.sweep()
        swept.extend(self._requeue())
        with self._cond:
            self._closing = False
        for n in range(self._workers):
            self._start_thread(f"cs-job-{n}", reserved=False)
        for n in range(self._reserved):
            self._start_thread(f"cs-job-r{n}", reserved=True)
        return swept

    def _requeue(self) -> list[int]:
        """Rebuild the lanes and the in-memory params from the queued rows (pool owner only); return what was interrupted.

        The rows are not inserted again, so the insert-time single-flight check cannot be bypassed and no row is
        duplicated. Params a ``submit`` in this process still holds are kept; any other row's params come from its
        stored copy, which ``_replayable`` proved complete.
        """
        rows = self.db.connection().execute(
            "SELECT id, kind, app_id, actor, params_json, created_at FROM jobs WHERE status = 'queued' ORDER BY id"
        ).fetchall()
        now = datetime.now(UTC)
        dropped: list[int] = []
        lanes: dict[bool, list[int]] = {True: [], False: []}  # low lane?
        for r in rows:
            job_id, kind, actor = int(r["id"]), r["kind"], r["actor"]
            if (held := self._pending.get(job_id)) is not None:  # submitted by this process: its params are complete
                lanes[held[3] in _LOW_ACTORS].append(job_id)
                continue
            if not (_replayable(r, now) and kind in _KINDS and actor in ACTORS):
                if self._set_status(job_id, "interrupted"):
                    dropped.append(job_id)
                    self._note(job_id, "interrupted: the manager restarted")
                continue
            self._pending[job_id] = (kind, json.loads(r["params_json"]), r["app_id"], actor)
            lanes[actor in _LOW_ACTORS].append(job_id)
            log.info("job %s (%s): queued again after the manager restarted", job_id, kind)
            self._note(job_id, "queued again after the manager restarted")
        with self._cond:  # oldest first; an id a racing submit already put in a lane is not added twice
            self._high = deque(sorted({*self._high, *lanes[False]}))
            self._low = deque(sorted({*self._low, *lanes[True]}))
        return dropped

    def _start_thread(self, name: str, *, reserved: bool) -> None:
        t = threading.Thread(target=self._worker, args=(reserved,), name=name, daemon=True)
        t.start()
        self._threads.append(t)

    def _next(self, reserved: bool) -> int | None:
        """Wait for the next id this worker may take; ``None`` once the pool is closing.

        A general worker takes the high lane first and the low lane second; the reserved worker never takes a
        low-lane job.
        """
        with self._cond:
            while True:
                if self._closing:
                    return None
                if self._high:
                    return self._high.popleft()
                if not reserved and self._low:
                    return self._low.popleft()
                self._cond.wait()

    def _worker(self, reserved: bool) -> None:
        while (job_id := self._next(reserved)) is not None:
            try:
                fd = _take_file_lock(self.paths.jobs / f"{job_id}.lock")
                if fd is None:
                    continue
                # WP-350: register BEFORE the running flip, so a stop() racing the flip still cancels this job
                token = self._starting[job_id] = CancelToken()
                if self._closing:
                    token.cancel()
                if not self._set_status(job_id, "running"):
                    self._starting.pop(job_id, None)
                    _unlock(fd)  # cancelled while queued
                    continue
                self._run(job_id, fd, *self._pending.pop(job_id), token=token)
            except Exception:
                self._starting.pop(job_id, None)
                with logctx.scope(job=job_id):
                    log.exception("job worker failed on job %s", job_id)

    def stop(self, timeout: float = 20) -> None:
        """Cancel running jobs, wait up to ``timeout``, mark what is left ``interrupted``.

        A still-queued row that ``_replayable`` accepts stays ``queued`` for the next start instead; a job that had
        started is always interrupted (it may have half-applied).
        """
        owns_queue = self._runner_fd is not None  # only the started pool owns the queued rows
        with self._cond:  # queued jobs do not start during shutdown
            self._high.clear()
            self._low.clear()
            self._closing = True
            self._cond.notify_all()
        for ctx in list(self._running.values()):
            ctx.cancel_token.cancel()
        for tok in list(self._starting.values()):
            tok.cancel()
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))
        for job_id in {*self._running, *self._starting}:
            self._set_status(job_id, "interrupted")
        self._threads = []
        if not owns_queue:  # an inline-only runner (CLI) must not touch the daemon's queue
            return
        # anything still queued existed only in this pool: a replayable row waits for the next start. The runner lock
        # is held until the rows are settled, so no new pool can start one of them before this loop sees them.
        try:
            now = datetime.now(UTC)
            rows = self.db.connection().execute(
                "SELECT id, kind, actor, params_json, created_at FROM jobs WHERE status = 'queued' ORDER BY id"
            ).fetchall()
            for row in rows:
                if _replayable(row, now):
                    log.info("job %s (%s): kept for the next start", row["id"], row["kind"])
                    self._note(row["id"], "kept for the next start: the manager stopped before it ran")
                else:
                    self._set_status(row["id"], "interrupted")
        finally:
            if self._runner_fd is not None:
                _unlock(self._runner_fd)
                self._runner_fd = None

    def cancel(self, job_id: int) -> bool:
        """Cancel a queued job at once, or flag a job running here for its next step."""
        r = self.db.connection().execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if r and r["status"] == "queued" and self._set_status(job_id, "cancelled"):
            self._pending.pop(job_id, None)
            return True
        ctx = self._running.get(job_id)
        token = ctx.cancel_token if ctx is not None else self._starting.get(job_id)  # WP-350: also a job mid-start
        if token is None:
            return False
        token.cancel()
        return True

    # -- sweep -----------------------------------------------------------------------------

    def sweep(self) -> list[int]:
        """Mark stale ``queued``/``running`` rows ``interrupted``; skip rows a live process owns.

        A queued row ``_replayable`` accepts is left for the pool owner's ``start`` to run (any process may sweep,
        the CLI included); the age cap in ``_replayable`` interrupts it at a later sweep if no pool ever starts.
        """
        swept: list[int] = []
        rows = self.db.connection().execute(
            "SELECT id, kind, actor, status, params_json, created_at FROM jobs"
            " WHERE status IN ('queued','running') ORDER BY id"
        ).fetchall()
        now = datetime.now(UTC)
        runner_free = self._runner_fd is not None
        if not runner_free and any(r["status"] == "queued" for r in rows):
            fd = _take_file_lock(self.paths.jobs / "runner.lock")
            if fd is not None:
                _unlock(fd)
                runner_free = True
        for r in rows:
            if r["status"] == "queued":
                owned_fd = None
                if not runner_free or _replayable(r, now):
                    continue
            else:
                owned_fd = _take_file_lock(self.paths.jobs / f"{r['id']}.lock")
                if owned_fd is None:
                    continue
            try:
                if self._set_status(r["id"], "interrupted"):
                    swept.append(r["id"])
                    self._append_log(r["id"], "interrupted: the manager restarted")
            finally:
                if owned_fd is not None:
                    _unlock(owned_fd)
        return swept

    def _append_log(self, job_id: int, line: str) -> None:
        fd = _open_log(self.log_path(job_id))
        try:
            os.write(fd, f"{now_iso()} {line}\n".encode())
        finally:
            os.close(fd)

    def _note(self, job_id: int, line: str) -> None:
        """Append a line to a job's log; a write failure never stops a start or a stop."""
        try:
            self._append_log(job_id, line)
        except OSError as exc:
            log.warning("job %s: could not write its log: %s", job_id, exc)

    # -- reads -----------------------------------------------------------------------------

    def get(self, job_id: int) -> JobRecord:
        """Return one job; ``KeyError`` when unknown."""
        r = self.db.connection().execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if r is None:
            raise KeyError(f"unknown job {job_id}")
        return _record(r)

    def retry(self, job_id: int) -> int:
        """Queue a fresh copy of a finished, retriable job for the operator.

        The retry is a new row with the stored (already redacted) params, so the original stays in the history. A
        one-shot kind (``RETRIABLE`` excludes it), a job that did not fail or was interrupted, and a kind whose
        single-flight twin is queued or running all refuse: ``ValueError`` for the first two, ``JobConflict`` for
        the last. ``KeyError`` for an unknown id, exactly like :meth:`get`.
        """
        r = self.db.connection().execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        if r is None:
            raise KeyError(f"unknown job {job_id}")
        if r["kind"] not in RETRIABLE:
            raise ValueError(f"a {r['kind']} job cannot be retried")
        if r["status"] not in _RETRY_FROM:
            raise ValueError(f"job {job_id} is {r['status']}: only a failed, cancelled or interrupted job retries")
        params = json.loads(r["params_json"] or "{}")
        return self.submit(r["kind"], params, app_id=r["app_id"], actor="operator")

    def list(self, *, app_id: str | None = None, status: str | None = None,
             kind: str | None = None, actor: str | None = None, before: int | None = None,
             limit: int = 50) -> list[JobRecord]:  # fmt: skip
        """Newest first, optionally filtered; ``before`` keeps only ids strictly below it."""
        app_id, status, kind, actor = app_id or None, status or None, kind or None, actor or None
        rows = self.db.connection().execute(
            "SELECT * FROM jobs WHERE (? IS NULL OR app_id = ?) AND (? IS NULL OR status = ?) "
            "AND (? IS NULL OR kind = ?) AND (? IS NULL OR actor = ?) AND (? IS NULL OR id < ?) "
            "ORDER BY id DESC LIMIT ?",
            (app_id, app_id, status, status, kind, kind, actor, actor, before, before, limit),
        )
        return [_record(r) for r in rows]

    def read_log(self, job_id: int, *, offset: int = 0) -> tuple[list[str], int]:
        """Complete log lines from byte ``offset``, and the offset after them."""
        try:
            with open(self.log_path(job_id), "rb") as fh:
                fh.seek(offset)
                data = fh.read()
        except FileNotFoundError:
            return [], offset
        data = data[: data.rfind(b"\n") + 1]
        return data.decode("utf-8", "replace").splitlines(), offset + len(data)

    def runs_here(self, job_id: int) -> bool:
        """Return whether this process runs the job, so ``cancel`` reaches it (a command-line run lives elsewhere)."""
        return job_id in self._running or job_id in self._starting


def _record(r) -> JobRecord:
    return JobRecord(
        r["id"], r["kind"], r["app_id"], r["status"], r["progress"], r["created_at"],
        r["started_at"], r["finished_at"], r["actor"], r["error"], r["log_path"],
    )  # fmt: skip


def _prune_sql(quiet: list[str]) -> str:
    """Return the statement ``prune_job_logs`` runs (the newest ``keep_min`` are excluded in SQL).

    A quiet run that acted (WP-312b) wrote its start row and keeps the normal retention. Its probe is **bounded to
    the job's own window** (``ts BETWEEN started_at AND finished_at``): an unbounded correlated scan over
    ``activity`` held the write lock for minutes on a production-sized table. ``INDEXED BY`` pins the ts+action
    index, and the start row of every run that writes one lies inside that window (``_late_start`` stamps it with
    ``started_at``; a non-quiet run records it between the job's start and finish). This is read-only; the
    ``activity`` table is never modified.
    """
    quiet_sql = ""
    if quiet:
        marks = ",".join("?" * len(quiet))
        quiet_sql = (f" OR (status = 'succeeded' AND finished_at < ? AND kind IN ({marks}) "  # nosec B608 - placeholders only
                     "AND NOT EXISTS (SELECT 1 FROM activity INDEXED BY idx_activity_ts_action "
                     "WHERE activity.ts BETWEEN IFNULL(jobs.started_at, jobs.created_at) AND jobs.finished_at "
                     "AND activity.action = 'job.' || jobs.kind || '.start' "
                     "AND activity.detail_json = '{\"job_id\": ' || jobs.id || '}'))")
    return ("SELECT id FROM jobs WHERE status IN ('succeeded','failed','cancelled',"  # nosec B608 - fixed clauses only
            f"'interrupted') AND (finished_at < ?{quiet_sql}) AND id NOT IN "
            "(SELECT id FROM jobs ORDER BY id DESC LIMIT ?)")


def prune_job_logs(
    db: Database, paths: StatePaths, *, keep_days: int = 30, keep_min: int = 200,
    now: datetime | None = None,
) -> int:  # fmt: skip
    """Delete finished jobs older than ``keep_days`` (never the newest ``keep_min``) and files.

    A succeeded job of a quiet kind (WP-313) goes after ``QUIET_KEEP_DAYS`` instead. Never touches ``activity``.
    """
    def cut(days: int) -> str:
        return ((now or datetime.now(UTC)) - timedelta(days=days)).isoformat(
            timespec="seconds").replace("+00:00", "Z")

    quiet = sorted(k for k, s in _KINDS.items() if s.quiet)
    quiet_args = (cut(min(QUIET_KEEP_DAYS, keep_days)), *quiet) if quiet else ()
    with db.transaction() as conn:
        ids = [
            r["id"] for r in conn.execute(
                _prune_sql(quiet),  # fmt: skip
                (cut(keep_days), *quiet_args, keep_min),
            )
        ]
        conn.executemany("DELETE FROM jobs WHERE id = ?", [(i,) for i in ids])
    for i in ids:
        for name in (f"{i}.log", f"{i}.lock"):
            (paths.jobs / name).unlink(missing_ok=True)
    return len(ids)


def _prune(ctx: JobContext, params: dict[str, Any]) -> None:
    ctx.step("prune job logs")
    n = prune_job_logs(ctx.runtime.db, ctx.runtime.paths, **params)
    ctx.log(f"pruned {n} jobs")
    ctx.step("prune tables")
    counts = retention.run(ctx.runtime, log_msg=ctx.log)
    ctx.log(f"pruned {sum(counts.values())} rows from {len(counts)} tables")
    ctx.step("sweep orphan job files")
    ctx.log(f"removed {retention.sweep_orphan_job_files(ctx.runtime)} orphan job files")
    ctx.step("checkpoint the WAL")
    retention.checkpoint(ctx.runtime, log_msg=ctx.log)


register_kind("jobs.prune", _prune, locks=lambda params, runtime: [], quiet=True)
