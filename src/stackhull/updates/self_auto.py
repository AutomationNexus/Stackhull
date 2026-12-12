"""The scheduled StackHull self-update and its "update available" notice.

Every 15 minutes (``updates.self_auto_apply``), always registered:

1. When PyPI lists a newer release, the ``self_update_available`` event fires once per version. The versions
   already notified are recorded in ``selfupdate/notices.state``, so a restart does not repeat it.
2. When ``updates.self_update_auto`` is on (off by default), the tick queues ``system.self_update`` for that
   exact version, actor ``scheduler``, only if every gate in ``gates`` passes: a patch or minor bump (a major
   is always manual), a release at least 24 hours old on PyPI, inside the update window with at least 10
   minutes left, no job queued or running, no migration running or unfinalized, no app switch or app
   generation upgrade in a risky state, no self-update in progress, a final ``X.Y.Z`` target (no pre-release,
   no local label) with no yanked file, and a target that has not failed after its swap, been rolled back or
   been rolled back from before. A failure before the swap (network, index lag, busy, build) does not count.
3. Right before the finisher swaps, the job checks again (``recheck``): an automatic run all the busy and
   window gates, a manual one the other jobs. A held run ends ``failed`` (``busy`` or ``window_closed``)
   with the running version untouched.

This module only ever submits the self-update kind. It never queues an app's generation upgrade, which stays
operator-only (``tests/contract/test_generation_providers.py``, invariant 1).
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from stackhull import __version__
from stackhull.core import activity
from stackhull.core.jobs import JobConflict
from stackhull.core.scheduler import Interval
from stackhull.notify import emit
from stackhull.updates import selfupdate

log = logging.getLogger(__name__)

NAME = "updates.self_auto_apply"
EVERY_S = 900
MIN_AGE_S = 24 * 3600  # a release this young is not auto-applied
MIN_WINDOW_LEFT = timedelta(minutes=10)
AUTO_BUMPS = ("patch", "minor")
# A `segment_pending` gate was tried here (hold the 1.7 minor unattended). Removed: the release that first
# ships migration 2110 is installed by the CURRENT version's code, which runs its own gates, so a gate added in
# 1.7 cannot guard the 1.6 -> 1.7 step; and it would hold every later 1.7.x fix release unattended.
REASONS = {
    "off": "automatic StackHull updates are off",
    "up_to_date": "no newer release",
    "major": "a major release is always installed by hand",
    "unsafe_target": "the release is not a final X.Y.Z (a pre-release or a local build)",
    "yanked": "a file of the release is yanked on PyPI",
    "not_checked": "the release's upload time and files are read by the next scheduled run",
    "outside_window": "outside the update window (or less than 10 minutes left in it)",
    "too_new": "the release is less than 24 hours old",
    "upload_time_unknown": "the release's upload time could not be read",
    "job_running": "a job is queued or running",
    "migration_unfinalized": "a v1 migration is running or not finalized",
    "switch_active": "an app switch is in progress or interrupted",
    "generation_upgrade_active": "an app generation upgrade is running or needs a restore",
    "in_progress": "a self-update or rollback is in progress",
    "failed_before": "this release failed after its swap, was rolled back or was rolled back from before",
}
RECHECK = {  # the reasons a run is held right before the swap (``recheck``)
    "busy": "another job, a switch, a generation upgrade or a migration started meanwhile",
    "window_closed": "the update window closed meanwhile",
}
_FINAL = re.compile(r"\d+\.\d+\.\d+")


def _now() -> datetime:
    return datetime.now(UTC)  # tests replace this clock


def _count(rt: Any, sql: str, args: tuple[Any, ...] = ()) -> int:
    conn = rt.db.connection()
    return int(conn.execute(sql, args).fetchone()[0])


def _table(rt: Any, name: str) -> bool:
    row = rt.db.connection().execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


def failed_before(paths: Any, target: str) -> str | None:
    """Return why the automatic update of ``target`` is suppressed for good, or ``None``.

    Only what happened after a swap counts: an update to ``target`` that came up unhealthy (``rolled_back``,
    or ``failed`` once swapped), one a manual rollback later reverted, or a rollback away from ``target``. A
    failure before the swap (network, index lag, busy, the build or the selftest) is retried by the next tick.
    """
    for d in reversed(selfupdate.all_results(paths)):
        if d["kind"] == "rollback" and d.get("from") == target and d.get("state") == "ok":
            return f"{target} was rolled back by hand ({d['ts']})"
        if d["kind"] != "update" or d.get("to") != target:
            continue
        if d.get("reverted"):
            return f"the update to {target} ({d['ts']}) was rolled back by hand"
        swapped = d["swapped"] if "swapped" in d else (d.get("state") == "rolled_back" or "rollback_reason" in d)
        if swapped and d.get("state") in ("rolled_back", "failed"):
            state = str(d.get("state")).replace("_", " ")
            return f"the update to {target} ({d['ts']}) {state} after its swap ({d.get('reason') or 'unknown'})"
    return None


def _busy(rt: Any, exclude_job: int | None = None) -> str | None:
    """Return the gate code of running work (jobs, migration, switches, generation upgrades), or ``None``."""
    from stackhull.migrate import ledger  # inside: migrate imports the update path

    if _count(rt, "SELECT count(*) FROM jobs WHERE status IN ('queued','running') AND id != ?",
              (-1 if exclude_job is None else exclude_job,)):  # fmt: skip
        return "job_running"
    if ledger.is_running(rt.paths.root) or ledger.is_unfinalized(rt.paths.root):
        return "migration_unfinalized"
    if _table(rt, "switches") and _count(
            rt, "SELECT count(*) FROM switches WHERE state IN ('running','rolling_back','interrupted')"):  # fmt: skip
        return "switch_active"
    if _table(rt, "app_generation_upgrades") and _count(
            rt, "SELECT count(*) FROM app_generation_upgrades WHERE state IN ('running','restore_needed')"):  # fmt: skip
        return "generation_upgrade_active"
    return None


def _window_left(rt: Any, now: datetime) -> timedelta | None:
    from stackhull.updates.apply import window_end  # inside: apply is heavy and imports this package

    end = window_end(rt.settings.updates.window, now.astimezone())
    return None if end is None else end - now


def gates(rt: Any, target: str | None, *, running: str = __version__, now: datetime | None = None,
          cached_only: bool = False) -> str | None:  # fmt: skip
    """Return the first reason code (``REASONS``) that holds the automatic update of ``target``, or ``None``.

    ``cached_only`` (the status page) never asks PyPI: a release whose document was not read yet is
    ``not_checked``.
    """
    if not rt.settings.updates.self_update_auto:
        return "off"
    kind = selfupdate.bump(running, target)
    if target is None or kind is None:
        return "up_to_date"
    if kind not in AUTO_BUMPS:
        return "major"
    if not _FINAL.fullmatch(target):
        return "unsafe_target"
    now = now or _now()
    left = _window_left(rt, now)
    if left is None or left < MIN_WINDOW_LEFT:
        return "outside_window"
    if selfupdate.in_progress(rt.paths):
        return "in_progress"
    if (busy := _busy(rt)) is not None:
        return busy
    if failed_before(rt.paths, target):
        return "failed_before"
    if cached_only and not selfupdate.release_info_cached(target):
        return "not_checked"
    info = selfupdate.release_info(target, cached_only=cached_only)
    if info is None:
        return "upload_time_unknown"
    if info.get("yanked"):
        return "yanked"
    if now.timestamp() - float(info["uploaded"]) < MIN_AGE_S:
        return "too_new"
    return None


def recheck(rt: Any, *, auto: bool, exclude_job: int | None, now: datetime | None = None) -> str | None:
    """Check again right before the swap: ``busy``, ``window_closed`` (``RECHECK``) or ``None`` to go on.

    Both runs: no other job queued or running. An automatic run also: no migration running or unfinalized,
    no risky switch or generation upgrade, and the update window still open.
    """
    if not auto:
        busy = _count(rt, "SELECT count(*) FROM jobs WHERE status IN ('queued','running') AND id != ?",
                      (-1 if exclude_job is None else exclude_job,))  # fmt: skip
        return "busy" if busy else None
    if _busy(rt, exclude_job) is not None:
        return "busy"
    left = _window_left(rt, now or _now())
    return "window_closed" if left is None or left <= timedelta(0) else None


def notify_available(rt: Any, target: str | None, running: str = __version__) -> bool:
    """Send ``self_update_available`` once for ``target`` (when it is newer); return True when it was sent."""
    kind = selfupdate.bump(running, target)
    if target is None or kind is None:
        return False
    if target in selfupdate.notices(rt.paths)["notified"]:
        return False
    try:
        emit("self_update_available", version=target, current=running, bump=kind)
    except Exception:
        log.exception("self_update_available sink failed")
    # Marked only after the emit was attempted, so a crash before it notifies on the next tick. A sink that
    # failed is still marked: the notice stays once per version (the sink's own failure is logged above).
    return selfupdate.mark_notice(rt.paths, "notified", target)


def tick(rt: Any, *, running: str = __version__, now: datetime | None = None) -> int | None:
    """One scheduled run: notify once, then queue the automatic self-update when every gate passes."""
    target = selfupdate.cached_latest()
    notify_available(rt, target, running)
    reason = gates(rt, target, running=running, now=now)
    if reason is not None or target is None:
        return None
    ts = selfupdate.new_ts()
    try:
        job_id = int(rt.runner.submit(selfupdate.KIND, {"ts": ts, "version": target, "auto": True}, actor="scheduler"))
    except JobConflict:  # a self-update or rollback job was queued meanwhile: the next tick looks again
        log.info("self-update auto: a self-update job is already queued; skipped")
        return None
    activity.record(rt.db, actor="scheduler", action="system.self_update.auto", target=target,
                    detail={"from": running, "to": target, "bump": selfupdate.bump(running, target), "job_id": job_id,
                            "ts": ts})  # fmt: skip
    return job_id


def status(rt: Any, target: str | None, running: str = __version__) -> dict[str, Any]:
    """Return ``{"enabled", "blocked", "reason"}`` for the status API: why the automatic update waits now.

    Cached values only: a page view never asks PyPI. ``failed_before`` names the result that suppresses it.
    """
    try:
        reason = gates(rt, target, running=running, cached_only=True)
        text = REASONS.get(reason) if reason else None
        if reason == "failed_before" and target is not None and (why := failed_before(rt.paths, target)):
            text = f"{text}: {why}"
    except Exception:  # a status must never fail on a gate
        log.exception("self-update auto gates failed")
        reason, text = None, None
    shown = None if reason in (None, "off", "up_to_date") else reason
    return {"enabled": bool(rt.settings.updates.self_update_auto), "blocked": shown,
            "reason": text if shown else None}  # fmt: skip


def register_schedule(scheduler: Any) -> None:
    """Schedule the tick every 15 minutes; the actor of a queued update is ``scheduler``."""
    scheduler.register(NAME, Interval(EVERY_S, jitter=60, offset=120), lambda rt: tick(rt))
