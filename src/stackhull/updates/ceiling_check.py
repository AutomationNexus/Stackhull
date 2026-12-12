"""Doctor check ``updates.ceiling``: releases above the tested ceiling, and the stops the catalog records.

Notes
-----
A release above the tested ceiling is a supported, expected state (StackHull has not validated it yet, so it is
offered but never applied automatically), so it is ``ok`` with a note, never a failure. Only an offer that has waited
longer than ``UNTESTED_WARN_DAYS`` is a ``warn``: it is a sign the ceiling has not been raised for a long time, and the
note names the exact command that applies it anyway. The check reads only the ``updates`` table and the manifests: no
database write, no docker call and no registry call, so the doctor stays quick and offline.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records
from stackhull.updates import policy

CHECK = "updates.ceiling"
UNTESTED_WARN_DAYS = 60


def _now() -> datetime:
    return datetime.now(UTC)


def _age_days(since: str | None) -> int | None:
    """Return the whole days since an ISO timestamp, or ``None`` when it is missing or unreadable."""
    if not since:
        return None
    try:
        then = datetime.fromisoformat(since.replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=UTC)
    return max((_now() - then).days, 0)


def check_updates_ceiling(ctx: CheckContext) -> CheckResult | None:
    """``updates.ceiling``: ``ok`` with each note; ``warn`` when an untested offer is older than 60 days."""
    if ctx.db is None or ctx.registry is None:
        return None
    installed = set(records.installed_apps(ctx.db))
    rows: list[Any] = ctx.db.connection().execute("SELECT * FROM updates ORDER BY app_id, container").fetchall()
    notes: list[str] = []
    old: list[str] = []
    data: dict[str, dict[str, object]] = {}
    for r in rows:
        app, key = r["app_id"], r["container"]
        if app not in installed:
            continue
        item: dict[str, object] = {}
        if r["untested_tag"] and policy.above_ceiling(ctx, app, key, r["untested_tag"]):
            days = _age_days(r["untested_since"])
            age = f", waiting {days} days" if days is not None else ""
            notes.append(f"{app}: {r['untested_tag']} is not yet validated by StackHull{age}; update "
                         "StackHull first: a newer release may already validate it")  # fmt: skip
            item.update(untested_tag=r["untested_tag"], days=days)
            if days is not None and days > UNTESTED_WARN_DAYS:
                old.append(f"{app}: to apply it anyway, run cs updates apply {app} --allow-untested")
        if policy.above_ceiling(ctx, app, key, r["tag"]):
            notes.append(f"{app}: running {r['tag']}, above the tested ceiling (supported, never downgraded)")
            item["running_above_ceiling"] = r["tag"]
        if r["blocked_reason"]:
            notes.append(f"{app}: update stopped by the catalog: {r['blocked_reason']}")
            item["blocked"] = r["blocked_reason"]
        if item:
            data[f"{app}/{key}"] = item
    if not notes:
        return CheckResult(CHECK, "ok", "every installed app is within its tested ceiling")
    if old:
        return CheckResult(CHECK, "warn", "; ".join(notes + old),
                           f"an untested release has waited over {UNTESTED_WARN_DAYS} days", {"apps": data})
    return CheckResult(CHECK, "ok", "; ".join(notes), "optional: an untested release is never applied automatically",
                       {"apps": data})  # fmt: skip


register_check(CHECK, check_updates_ceiling, order=69, phases=["doctor"])
