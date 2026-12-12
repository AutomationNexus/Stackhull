"""``system`` routes: health, info, doctor, stats, schedules."""

from __future__ import annotations

import logging
import math
import sqlite3
import time
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from stackhull import __version__
from stackhull.api import sse
from stackhull.api.deps import get_runtime, health_detail_allowed
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.core import hoststats, journal
from stackhull.core.checks import checks_document, run_checks
from stackhull.core.db import now_iso
from stackhull.core.logsetup import warn_limited
from stackhull.core.runtime import bridge_endpoint
from stackhull.core.scheduler import ScheduleDisabled, UnknownSchedule
from stackhull.core.stats_history import MAX_POINTS, app_series, host_points
from stackhull.docker.stats import sampler_for
from stackhull.lifecycle import attention as attention_mod
from stackhull.lifecycle import status

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class Health(BaseModel):
    """Liveness: the process answers. Public; ``version`` is sent only to a loopback, token or signed-in caller."""

    status: Literal["ok"]
    version: str | None = None


class ReadyChecks(BaseModel):
    """Which readiness checks passed: the database, the worker pool and the scheduler."""

    db: bool
    workers: bool
    scheduler: bool


class Ready(BaseModel):
    """Readiness for a load balancer or the self-update probe: three booleans, a status and the version."""

    status: Literal["ready", "not_ready"]
    version: str
    checks: ReadyChecks


class NetworkInfo(BaseModel):
    """The managed network as the daemon sees it."""

    name: str
    exists: bool


class Listeners(BaseModel):
    """Where the manager listens (the bridge address is the configured one)."""

    loopback: str
    bridge: str | None
    bridge_up: bool


class SystemInfo(BaseModel):
    """``cs status`` plus the listeners."""

    version: str
    state_dir: str
    network: NetworkInfo
    apps_installed: int
    jobs_running: int
    jobs_interrupted: int
    jobs_queued: int
    jobs_oldest_queued_s: int | None
    listeners: Listeners


class CheckOut(BaseModel):
    """One check result; ``link`` is the settings page that fixes a warn or fail, when one exists."""

    id: str
    status: Literal["ok", "warn", "fail"]
    summary: str
    hint: str | None
    data: dict[str, Any]
    link: str | None = None


class DoctorCounts(BaseModel):
    """Result counts by status."""

    ok: int
    warn: int
    fail: int


class Doctor(BaseModel):
    """The ``cs doctor --json`` document."""

    version: int
    checks: list[CheckOut]
    summary: DoctorCounts


class MemoryOut(BaseModel):
    """Host memory in bytes."""

    total: int
    available: int
    used: int
    percent: float


class LoadOut(BaseModel):
    """The 1, 5 and 15 minute load averages."""

    one: float
    five: float
    fifteen: float


class DiskOut(BaseModel):
    """Usage of the filesystem holding one of the manager's roots (bytes)."""

    name: str
    path: str
    total: int
    used: int
    free: int
    percent: float


class HostOut(BaseModel):
    """Host figures; ``available`` is false without ``/proc`` and then every figure is empty."""

    available: bool
    cpu_percent: float | None
    cpu_count: int | None
    memory: MemoryOut | None
    load: LoadOut | None
    uptime_seconds: float | None
    disks: list[DiskOut]


class ContainerStats(BaseModel):
    """One running managed container; ``cpu_percent`` is null until two samples exist."""

    name: str
    app: str | None
    cpu_percent: float | None
    memory_used: int
    memory_limit: int
    memory_percent: float | None
    net_rx_bytes: int
    net_tx_bytes: int
    block_read_bytes: int
    block_write_bytes: int


class SystemStats(BaseModel):
    """Host figures plus the sampler's cached container rows and their age (null before the first sample)."""

    host: HostOut
    containers: list[ContainerStats]
    age_seconds: float | None


class HardwareMemory(BaseModel):
    """Host memory in bytes: what the setup check compares against its recommendation."""

    total: int
    available: int


class HardwareOut(BaseModel):
    """The setup wizard's host document; ``gpu`` is null when the host cannot say either way."""

    cpu_count: int | None
    memory: HardwareMemory | None
    disks: list[DiskOut]
    gpu: bool | None


class HostHistoryPoint(BaseModel):
    """One bucket of host samples; ``cpu_percent`` and ``mem_percent`` are null when no source read."""

    at: int
    cpu_percent: float | None
    mem_percent: float | None
    mem_used: int
    mem_total: int


class AppHistoryPoint(BaseModel):
    """One bucket of an app's container samples; ``cpu_percent`` is null until two samples exist."""

    at: int
    cpu_percent: float | None
    mem_used: int
    net_rx_bytes: int
    net_tx_bytes: int


class AppHistory(BaseModel):
    """One app's bucket-averaged container history."""

    app: str
    points: list[AppHistoryPoint]


class StatsHistory(BaseModel):
    """``GET /api/system/stats/history``: bucket-averaged host history and, for ranges up to 24h, app history.

    ``apps`` is absent for ``7d`` (per-container history is only kept a day); ``note`` explains why
    when an app was asked for over a range that cannot serve one.
    """

    range: Literal["1h", "6h", "24h", "7d"]
    generated_at: str
    host: list[HostHistoryPoint]
    apps: list[AppHistory] | None = None
    note: str | None = None


class IntervalTrigger(BaseModel):
    """Every ``seconds``, plus up to ``jitter`` seconds."""

    kind: Literal["interval"]
    seconds: float
    jitter: float


class DailyTrigger(BaseModel):
    """Daily at host-local ``at`` (``HH:MM``), plus up to ``jitter`` seconds."""

    kind: Literal["daily"]
    at: str
    jitter: float


class ScheduleOut(BaseModel):
    """One scheduled automation.

    A disabled entry has a null ``trigger``; its ``next_run`` is null once the scheduler has
    re-evaluated it, which its 5-minute re-check bounds.
    """

    name: str
    enabled: bool
    trigger: IntervalTrigger | DailyTrigger | None
    next_run: str | None
    last_job: int | None
    live: bool


class ScheduleRun(BaseModel):
    """A run-now outcome; ``job`` is null when the action's own guard queued nothing."""

    name: str
    job: int | None


@router.get("/health", response_model=Health)
def health(request: Request) -> Any:
    """Report liveness; the installed version only to a loopback, token or signed-in caller."""
    if not health_detail_allowed(request):
        return JSONResponse({"status": "ok"})
    return Health(status="ok", version=__version__)


def _readiness(request: Request) -> Ready:
    """Check the database, the worker pool and the scheduler; nothing here writes or calls Docker."""
    rt = getattr(request.app.state, "runtime", None)
    if rt is None:  # the lifespan has not finished (or this is a bare app): not ready, never a 500
        return Ready(status="not_ready", version=__version__,
                     checks=ReadyChecks(db=False, workers=False, scheduler=False))  # fmt: skip
    try:
        rt.db.connection().execute("SELECT 1")
        db = True
    except (sqlite3.Error, OSError):
        db = False
    runner = getattr(rt, "runner", None)
    workers = bool(runner is not None and runner.workers_alive())
    scheduler = getattr(request.app.state, "scheduler", None)
    checks = ReadyChecks(db=db, workers=workers, scheduler=bool(scheduler is not None and scheduler.alive))
    ready = checks.db and checks.workers and checks.scheduler
    return Ready(status="ready" if ready else "not_ready", version=__version__, checks=checks)


@router.get("/health/ready", response_model=Ready, responses={503: {"model": Ready}, 401: {"description": "not a loopback, token or signed-in caller"}})
def readiness(request: Request) -> Any:
    """Report readiness; 503 with the same body when the database, the workers or the scheduler is down.

    Only a loopback, token or signed-in caller may read it; anyone else is answered 401.
    """
    if not health_detail_allowed(request):
        raise ApiError(ErrorCode.UNAUTHORIZED, "authentication required")
    model = _readiness(request)
    for name, ok in model.checks.model_dump().items():
        if not ok:  # rate-limited: a flapping probe must not flood the log
            warn_limited(log, f"ready:{name}", "readiness check failed: %s", name)
    if model.status != "ready":
        return JSONResponse(status_code=503, content=model.model_dump())
    return model


@router.get("/system/info", response_model=SystemInfo)
def info(request: Request, rt: Runtime) -> dict[str, Any]:
    """Report the manager's own facts and its listeners."""
    port = getattr(request.app.state, "port", None) or rt.bootstrap.port
    bridge = bridge_endpoint(rt, port)
    listeners = {
        "loopback": f"127.0.0.1:{port}",
        "bridge": None if bridge is None else f"{bridge[0]}:{bridge[1]}",
        "bridge_up": bool(request.app.state.bridge_up),
    }
    queue = rt.runner.queue_stats()
    return {**status.system_status(rt), "listeners": listeners, "jobs_queued": queue["queued"],
            "jobs_oldest_queued_s": queue["oldest_queued_age_s"]}  # fmt: skip


@router.post("/system/doctor", response_model=Doctor)
def doctor(request: Request, rt: Runtime) -> dict[str, Any]:
    """Run the doctor checks; one run at a time."""
    lock = request.app.state.doctor_lock
    if not lock.acquire(blocking=False):
        raise ApiError(ErrorCode.CONFLICT, "a doctor run is already in progress")
    try:
        return checks_document(run_checks(rt.check_context, phase="doctor"))
    finally:
        lock.release()


class AttentionAction(BaseModel):
    """Where the operator goes to act; ``to`` is always an in-app path."""

    label: str
    to: str


class AttentionItem(BaseModel):
    """One thing that needs the operator; ``kind`` is open-ended (later WPs add kinds)."""

    id: str
    kind: str
    severity: Literal["critical", "warning", "info"]
    title: str
    detail: str
    app_id: str | None
    since: str | None
    action: AttentionAction | None


class AttentionCounts(BaseModel):
    """Items per severity."""

    critical: int
    warning: int
    info: int


class Attention(BaseModel):
    """The sorted attention list (critical, warning, info; then kind, then id)."""

    generated_at: str
    items: list[AttentionItem]
    counts: AttentionCounts


@router.get("/system/attention", response_model=Attention)
def attention(rt: Runtime) -> dict[str, Any]:
    """List what needs the operator, read-only; cached for 15 seconds, never writes."""
    return attention_mod.attention(rt)


@router.get("/system/stats", response_model=SystemStats)
def stats(request: Request, rt: Runtime) -> dict[str, Any]:
    """Report host figures and the cached per-container figures; never waits on the Docker daemon."""
    paths = rt.settings.paths
    roots = {"config": paths.config_root, "data": paths.data_root, "state": rt.paths.root.as_posix()}
    if paths.backup_target:
        roots["backup"] = paths.backup_target
    rows, age = sampler_for(request.app, rt.docker).poll()
    return {"host": request.app.state.host_stats.read(roots), "containers": rows, "age_seconds": age}


@router.get("/system/hardware", response_model=HardwareOut)
def hardware(request: Request, rt: Runtime) -> dict[str, Any]:
    """Report cores, memory, free space per root and a GPU yes/no for the setup check; nothing blocks."""
    paths = rt.settings.paths
    roots = {"config": paths.config_root, "data": paths.data_root, "state": rt.paths.root.as_posix()}
    return hoststats.resources(request.app.state.host_stats.reader, roots)


RANGE_SECONDS = {"1h": 3600, "6h": 6 * 3600, "24h": 24 * 3600, "7d": 7 * 24 * 3600}
APP_HISTORY_SECONDS = 24 * 3600  # per-container history is only kept for a day


@router.get("/system/stats/history", response_model=StatsHistory, response_model_exclude_unset=True)
def stats_history(rt: Runtime, range: Literal["1h", "6h", "24h", "7d"] = "1h",
                  app: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Report bucket-averaged history from the 60-second sampler; empty lists are a valid answer.

    Each series is averaged onto ``ceil(window / MAX_POINTS)``-second buckets, so at most
    ``MAX_POINTS`` points come back. App history is only kept a day, so ``7d`` omits ``apps``
    entirely and, when a specific ``app`` was asked for, says why in ``note``.
    """
    window = RANGE_SECONDS[range]
    since = time.time() - window
    # A span of ``window`` seconds can straddle one more bucket than window/bucket; divide by
    # MAX_POINTS - 1 so an aligned or misaligned window still yields at most MAX_POINTS points.
    bucket = max(1, math.ceil(window / (MAX_POINTS - 1)))
    out: dict[str, Any] = {
        "range": range, "generated_at": now_iso(), "host": host_points(rt, since, bucket), "note": None,
    }  # fmt: skip
    if window <= APP_HISTORY_SECONDS:
        out["apps"] = app_series(rt, since, bucket, app)
    elif app is not None:
        out["note"] = (
            "per-container history is only kept for 24 hours; "
            "request range=24h or less to read app history"
        )
    return out


def _open_daemon_log(tail: int, since: int | None, follow: bool) -> Any:
    if not journal.available():
        raise journal.JournalUnavailable()
    return journal.open_journal(tail=tail, since=since, follow=follow)


@router.get("/system/logs")
async def daemon_logs(
    request: Request,
    source: Literal["daemon"] = "daemon", tail: Annotated[int, Query(ge=0)] = 200, follow: bool = False,
    since: Annotated[int, Query(ge=0, le=2_592_000)] | None = None,
    grep: Annotated[str, Query(max_length=200)] = "",
) -> StreamingResponse:  # fmt: skip
    """Stream the daemon's own journal (redacted) as the container-log events plus ``ts`` and ``priority``.

    Shares the per-session stream budget of the container log. ``grep`` is a plain substring applied
    after redaction; it is never logged or echoed.
    """
    session = getattr(request.state, "session", None)
    release = request.app.state.log_streams.acquire(getattr(session, "id_hash", None) or "operator")
    if release is None:
        raise ApiError(ErrorCode.RATE_LIMITED, "too many open log streams", {"limit": sse.MAX_STREAMS})
    tail = min(tail, sse.TAIL_CAP)
    stream = sse.log_events(
        lambda: _open_daemon_log(tail, since or None, follow), release,
        heartbeat=getattr(request.app.state, "sse_heartbeat", sse.HEARTBEAT),
        error_message=sse.DAEMON_ERROR, grep=grep,
    )  # fmt: skip
    return StreamingResponse(stream, media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


def _scheduler(request: Request) -> Any:
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is None:
        raise ApiError(ErrorCode.UNAVAILABLE, "the scheduler is not running")
    return scheduler


@router.get("/system/schedules", response_model=list[ScheduleOut])
def schedules(request: Request) -> list[dict[str, Any]]:
    """List every scheduled automation with its trigger, next run and last job."""
    return _scheduler(request).entries()


@router.post("/system/schedules/{name}/run", response_model=ScheduleRun, status_code=202)
def run_schedule(name: str, request: Request, response: Response) -> dict[str, Any]:
    """Run one schedule's action now (its guards apply); the next natural run stays as it is."""
    try:
        job = _scheduler(request).run_now(name, "operator")
    except UnknownSchedule:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown schedule {name!r}") from None
    except ScheduleDisabled as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    if job is not None:
        response.headers["Location"] = f"/api/jobs/{job}"
    return {"name": name, "job": job}
