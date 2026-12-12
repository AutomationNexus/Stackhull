"""An inline crash-restart watch for apps that have ``auto`` links (WP-346, audit LIM-1).

Docker's restart policy brings a crashed or OOM-killed container back without any Stackhull job, so nothing re-checks
its links until the nightly ``links.sync``. This check runs on the scheduler thread (no job row while nothing
crashed), inspects each watched app's main container once, and queues one app-scoped ``links.sync`` when
``RestartCount`` grew on the same container, once the app is running and healthy. ``links.restart_watch`` is a
schedule name (the activity action is ``links.restart_recheck``), not a job kind.

The baseline is process memory only: the first sight of an app seeds it (a daemon restart never triggers a sync
storm), a different container ``Id`` (a recreate, which is a Stackhull deploy and resets ``RestartCount``) or a lower
count re-seeds it. A candidate that cannot trigger yet (not running or healthy, a job of the app in flight, the
last trigger under ``GAP_S`` ago) keeps the old baseline so a later tick retries: a crash loop yields at most one
sync per ``GAP_S``, and only once the app is up.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from stackhull.core import activity
from stackhull.core.redaction import redact
from stackhull.core.scheduler import Interval
from stackhull.docker.controller import DockerError
from stackhull.lifecycle import records
from stackhull.lifecycle.health import container_name
from stackhull.links import reconcile

log = logging.getLogger(__name__)
NAME = "links.restart_watch"  # the schedule name; not a job kind (the activity action is ACTION)
ACTION = "links.restart_recheck"
EVERY_S = 300
GAP_S = 1800  # at most one trigger per app per thirty minutes
_clock = time.monotonic  # a seam for the tests
_lock = threading.Lock()
_base: dict[str, tuple[str, int]] = {}  # app -> (container Id, RestartCount)
_last: dict[str, float] = {}  # app -> monotonic time of its last trigger
_error: list[str | None] = [None]


def _reset() -> None:
    """Forget the baseline and the backoff (the tests)."""
    with _lock:
        _base.clear()
        _last.clear()
        _error[0] = None


def _read(rt: Any, app_id: str) -> dict[str, Any] | None:
    """Return the main container's ``{id, count, up}``; None when it is missing or Docker refused this one."""
    try:
        info = rt.docker.inspect_container(container_name(app_id, "main"))
    except DockerError:
        return None
    if not info:
        return None
    state = info.get("State") or {}
    health = (state.get("Health") or {}).get("Status")
    return {"id": str(info.get("Id") or ""), "count": int(info.get("RestartCount") or 0),
            "up": bool(state.get("Running")) and health in (None, "healthy")}  # fmt: skip


def reseed(rt: Any, app_id: str) -> None:
    """Take the app's container as the baseline now (a restart Stackhull made itself is never a crash restart)."""
    try:
        got = _read(rt, app_id)
    except Exception:  # the listener that calls this never fails
        log.warning("links restart watch: %s could not be re-seeded", app_id, exc_info=True)
        return
    if got is not None:
        with _lock:
            _base[app_id] = (got["id"], got["count"])


def _watched(rt: Any) -> list[str]:
    ids = {x for r in reconcile._rows(rt, "WHERE mode = 'auto'") for x in (r["consumer"], r["provider"])}
    return sorted(a for a in ids if records.wants_running(rt.db, a))


def _job_live(rt: Any, app_id: str) -> bool:
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE app_id = ? AND status IN ('queued','running') LIMIT 1", (app_id,)
    ).fetchone() is not None  # fmt: skip


def _step(rt: Any, app_id: str) -> None:
    got = _read(rt, app_id)
    if got is None:
        return
    cid, n = got["id"], got["count"]
    with _lock:
        prev = _base.get(app_id)
        if prev is None or prev[0] != cid or n < prev[1]:
            _base[app_id] = (cid, n)  # first sight, a recreate or a reset: no trigger
            return
        if n == prev[1]:
            return
        last, now = _last.get(app_id), _clock()
    if not got["up"] or _job_live(rt, app_id) or (last is not None and now - last < GAP_S):
        return  # keep the old baseline: a later tick retries
    job = reconcile.on_app_restarted(rt, app_id)
    with _lock:
        _base[app_id] = (cid, n)
        if job is not None:
            _last[app_id] = now
    if job is not None:
        activity.record(rt.db, actor="system", action=ACTION, target=app_id,
                        detail={"restart_count": n, "job_id": job})  # fmt: skip


def _tick(rt: Any) -> None:
    for app_id in _watched(rt):
        _step(rt, app_id)


def _watch(rt: Any) -> None:
    """Scheduler callable: the cheap crash check; an error is logged once per distinct message, never raised."""
    try:
        _tick(rt)
    except Exception as exc:  # nothing here may kill the scheduler
        msg = redact(f"{type(exc).__name__}: {exc}")
        with _lock:
            new, _error[0] = _error[0] != msg, msg
        if new:
            log.warning("links restart watch failed: %s", msg)
        return
    with _lock:
        _error[0] = None


def register_schedule(scheduler: Any) -> None:
    """Check every five minutes, inline: a job is queued only when an app crashed and came back."""
    scheduler.register(NAME, Interval(EVERY_S, jitter=30), _watch)
