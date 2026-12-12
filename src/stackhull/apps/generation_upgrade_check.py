"""Doctor check ``apps.generation_upgrade``: generation upgrades on offer and the finalize nag.

Notes
-----
Since 2026-11-22 a fresh install takes the newest generation of every app; a host that already runs an older
generation stays on it, fully supported, and is never moved automatically. The upgrade is one-way and manual, offered
per app. A supported state is not a problem, so an offer is ``ok`` (the doctor has only ok/warn/fail) with the notice
in the summary, never a warning. The offer comes from the framework (``provider_for``): an app with an older generation
and no provider reports "no upgrade path shipped yet". Only the cheap state is read (the generation and the newest
row), never the preflight: the doctor must stay quick and offline.

A ``done`` row not finalized inside its 7-day window is ``ok`` with the days left; past the window it is a ``warn``:
finalize (releases the pre-upgrade snapshot) or roll back. The check id is unchanged.
"""

from __future__ import annotations

from stackhull.apps.generation_upgrade import provider_for, state
from stackhull.apps.generations import installed_generation
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records

CHECK = "apps.generation_upgrade"


def _days_left(seconds: int) -> str:
    days, rest = divmod(max(seconds, 0), 86400)
    return f"{days}d {rest // 3600}h" if days else f"{rest // 3600}h"


def check_generation_upgrade(ctx: CheckContext) -> CheckResult | None:
    """``apps.generation_upgrade``: ``ok`` with each offer and open window; ``warn`` for a window left unfinalized."""
    if ctx.db is None or ctx.registry is None:
        return None
    notes: list[str] = []
    stale: list[str] = []
    data: dict[str, dict[str, object]] = {}
    for app_id in records.installed_apps(ctx.db):
        have = installed_generation(ctx.db, app_id)
        if have < max(ctx.registry.generations_of(app_id)):
            provider = provider_for(app_id, have)
            how = (f"upgrade to {provider.to_label} available: cs app upgrade {app_id}" if provider
                   else "no upgrade path shipped yet")  # fmt: skip
            notes.append(f"{app_id}: generation {have} installed, {how}")
            data[app_id] = {"installed": have, "newest": max(ctx.registry.generations_of(app_id))}
        row = state.latest(ctx.db, app_id)
        win = state.window(row)
        if row is None or row["state"] != "done" or win["window_remaining_seconds"] is None:
            continue
        if win["needs_finalize"]:
            stale.append(app_id)
            notes.append(f"{app_id}: the upgrade is older than {state.WINDOW_DAYS} days, finalize or roll back: "
                         f"cs app upgrade {app_id} --finalize")  # fmt: skip
        else:
            notes.append(f"{app_id}: upgrade rollback window open, {_days_left(win['window_remaining_seconds'])} left")
        data.setdefault(app_id, {})["window_remaining_seconds"] = win["window_remaining_seconds"]
    if not notes:
        return CheckResult(CHECK, "ok", "every installed app runs its newest generation")
    if stale:
        return CheckResult(CHECK, "warn", "; ".join(notes),
                           "finalize releases the pre-upgrade snapshot (no rollback after it); a rollback restores it",
                           {"apps": data})  # fmt: skip
    return CheckResult(CHECK, "ok", "; ".join(notes), "optional: an older generation stays fully supported",
                       {"apps": data})  # fmt: skip


register_check(CHECK, check_generation_upgrade, order=67, phases=["doctor"])
