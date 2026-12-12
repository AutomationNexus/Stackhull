"""The weekly update digest (Phase 4): one notification and one activity row a week.

A scheduled ``update.digest`` job counts what the operator could apply -- every app with an offer whose
profile announces, and how many of those are in the safe set -- and emits ``update_digest``. The
``updates.digest`` activity row is the guard: a daily scheduler trigger fires it only once a week.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from stackhull.core import activity
from stackhull.core.jobs import JobContext, register_kind
from stackhull.lifecycle import records
from stackhull.notify import emit
from stackhull.updates import apply, policy

log = logging.getLogger(__name__)

KIND = "update.digest"
NAME = "updates.digest"
ACTION = "updates.digest"
AT = "09:00"
JITTER_SECONDS = 900
EVERY = timedelta(days=7)
GRACE = timedelta(hours=12)  # a daily trigger may fire slightly early after a restart; a week minus the grace


def counts(rt: Any) -> dict[str, int]:
    """Return ``available``, ``safe`` and ``manual`` app counts (offer rows, announcing profiles only)."""
    installed = set(records.installed_apps(rt.db))
    # every offer counts here, including a held one: a manual update can apply it again any time
    rows = rt.db.connection().execute(
        "SELECT DISTINCT app_id FROM updates WHERE available_digest IS NOT NULL OR available_tag IS NOT NULL"
    ).fetchall()
    apps = {r["app_id"] for r in rows} & installed
    apps = {a for a in apps if policy.profile_of(rt, a) in policy.ANNOUNCING}
    safe = {e["app"] for e in apply.safe_plan(rt)} & apps
    return {"available": len(apps), "safe": len(safe), "manual": len(apps - safe)}


def _last_digest(rt: Any) -> datetime | None:
    """Return when the last digest was recorded, or ``None``."""
    row = rt.db.connection().execute(
        "SELECT ts FROM activity WHERE action = ? ORDER BY id DESC LIMIT 1", (ACTION,)).fetchone()
    if row is None:
        return None
    try:
        return datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))
    except ValueError:  # a hand-edited row never blocks the digest
        return None


def due(rt: Any, now: datetime | None = None) -> bool:
    """Return True when a digest is owed: never sent, or the last one is a week old."""
    last = _last_digest(rt)
    if last is None:
        return True
    now = now or datetime.now(UTC)
    return now - last >= EVERY - GRACE


def send(rt: Any, *, actor: str, job_id: int | None = None,
         log_line: Callable[[str], None] | None = None) -> dict[str, int]:  # fmt: skip
    """Emit the digest and record it; returns the counts (all zero: nothing is sent).

    Either step may raise; ``log_line`` first says which one, so the job log tells a digest that never reached the
    notifiers from one that did but was not recorded (and so may be sent again by the next daily run).
    """
    say = log_line or (lambda line: None)
    found = counts(rt)
    if found["available"]:
        try:
            emit("update_digest", week=datetime.now(UTC).date().isoformat(), job_id=job_id, **found)
        except Exception as exc:
            say(f"the update digest could not be handed to every notifier ({type(exc).__name__}); "
                "the next daily run tries again")  # fmt: skip
            raise
    try:
        activity.record(rt.db, actor=actor, action=ACTION, detail=found)  # fmt: skip
    except Exception as exc:
        say(f"the update digest was handed to the notifiers but could not be recorded ({type(exc).__name__}); "
            "the next daily run may send it again")  # fmt: skip
        raise
    return found


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    """Send the digest when one is owed; a step that raises fails the job instead of reading as sent.

    ``send`` logs which step failed. Nothing is recorded for a failed run, so the digest stays owed and the next
    daily trigger tries again.
    """
    if due(ctx.runtime, datetime.now(UTC)):
        send(ctx.runtime, actor="scheduler", job_id=ctx.job_id, log_line=ctx.log)


def scheduled(rt: Any) -> int | None:
    """Submit the digest job when one is due; the scheduler's daily hook."""
    return rt.runner.submit(KIND, {}, actor="scheduler") if due(rt) else None


def register_schedule(scheduler: Any) -> None:
    """Schedule the weekly digest as a daily trigger guarded by the last digest's age."""
    from stackhull.core.scheduler import Daily

    scheduler.register(NAME, Daily(AT, jitter=JITTER_SECONDS), scheduled)


register_kind(KIND, _job, locks=lambda params, rt: [])
