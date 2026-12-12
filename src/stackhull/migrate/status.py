"""The migration status view: the ledger as names, states, timings and counts only.

``window`` appears while the run is ``applied``: the day count since ``applied_at`` against the recommended
7 days. It is a nag, never an action: nothing finalizes or rolls back on its own.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from stackhull.migrate.apply import STEPS
from stackhull.migrate.dryrun import OPERATOR_PRECONDITION
from stackhull.migrate.ledger import Ledger

ROLLBACK_WINDOW_DAYS = 7


def window(applied_at: str | None, now: datetime | None = None) -> dict[str, Any] | None:
    """Return the rollback-window fields for an ``applied_at`` stamp, or None without one."""
    if not applied_at:
        return None
    days = ((now or datetime.now(UTC)) - datetime.fromisoformat(applied_at)).days
    return {"applied_at": applied_at, "days_since": days, "recommended_days": ROLLBACK_WINDOW_DAYS,
            "overdue": days > ROLLBACK_WINDOW_DAYS}  # fmt: skip


def status(rt: Any, now: datetime | None = None) -> dict[str, Any]:
    """Return the newest run as a status dict; ``state`` is ``none`` when there was no run."""
    out: dict[str, Any] = {"state": "none", "operator_precondition": list(OPERATOR_PRECONDITION)}
    led = Ledger.newest(rt.paths.root)
    if led is None:
        return out
    d, facts = led.data, led.data["facts"]
    steps = [{"id": s.id, "title": s.title, **{k: v for k, v in led.step(s.id).items() if k != "state"},
              "state": led.step(s.id)["state"]} for s in STEPS]  # fmt: skip
    out.update(
        state=d["state"], run_id=d["run_id"], report_id=d["report_id"], created_at=d["created_at"],
        updated_at=d["updated_at"], applied_at=d["applied_at"], steps=steps,
        apps=[{"app_id": k, **v} for k, v in sorted(d["apps"].items())], checklist=list(d["checklist"]),
        ownership=d["ownership"], edge_downtime_s=(facts.get("edge") or {}).get("downtime_s"),
        kept_data=facts.get("kept_data"), rollback=facts.get("rollback"),
        error=next((s["error"] for s in steps if s["state"] == "failed" and s.get("error")), None),
    )  # fmt: skip
    if d["state"] == "applied":
        out["window"] = window(d["applied_at"], now)
    return out
