"""Step 1, freeze v1: stop and disable the v1 update timer and dashboard unit.

Nothing is uninstalled. The unit names come from the stored plan (``units``, ``dashboard``). The
prior state of each frozen unit is written to the ledger (fact ``frozen``) before it is touched, so
the undo restores exactly what was enabled or running. First, each v1 container of the plan gets a health
baseline (fact ``v1_baseline``, ``migrate.v1_health``), kept as it is by a resumed run. An update ``.service`` is only stopped, never
enabled or started again: it is a oneshot that would run an update.
"""

from __future__ import annotations

from typing import Any

from stackhull.migrate import v1_health
from stackhull.migrate.apply import Env, Step

UPDATE = "cognitivesystems-update"


def _oneshot(name: str) -> bool:
    """Return True for the update ``.service``, a oneshot: stopped if running, never enabled or started."""
    return name.startswith(UPDATE) and name.endswith(".service")


def targets(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Return ``{name, active, enabled}`` for each update timer, the dashboard unit and the update service."""
    rows = {u["name"]: u for u in plan.get("units", []) if str(u.get("name", "")).startswith(UPDATE)}
    dash = (plan.get("dashboard") or {}).get("unit") if (plan.get("dashboard") or {}).get("kind") == "unit" else None
    if dash:
        rows.setdefault(dash, next((u for u in plan.get("units", []) if u.get("name") == dash), {"name": dash}))
    return [rows[n] for n in sorted(rows)]


def do(env: Env) -> None:
    """Stop and disable each v1 unit that is up; any systemctl failure fails the step (its undo restores)."""
    sd, led = env.systemd, env.ledger
    v1_health.record(env)  # before anything stops: the rollback's health baseline
    frozen = list(led.data["facts"].get("frozen", []))
    plan = targets(env.plan)
    for u in plan:  # record the intent before acting, so an interrupted run can still undo
        if not any(f["name"] == u["name"] for f in frozen) and not _oneshot(u["name"]):
            frozen.append({"name": u["name"], "enabled": u.get("enabled") == "enabled",
                           "active": u.get("active") == "active"})  # fmt: skip
    led.note("frozen", frozen)
    for u in plan:
        name = u["name"]
        if _oneshot(name):
            if sd.is_active(name):
                sd.stop(name)  # no undo: restarting would run an update
            continue
        sd.disable(name, now=True)
        env.ctx.log(f"freeze: {name} stopped and disabled")


def undo(env: Env) -> None:
    """Put each frozen unit back: enable it if it was enabled, else start it if it was running."""
    for f in env.ledger.data["facts"].get("frozen", []):
        if f["enabled"]:
            env.systemd.enable(f["name"], now=True)
        elif f["active"]:
            env.systemd.start(f["name"])


STEP = Step("s1", "freeze v1", do, undo)
