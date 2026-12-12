"""Switch doctor checks: ``apps.switch_group_dual`` and the parked/interrupted/alias checks.

Notes
-----
New installs of a second member are refused, but a host that already runs two (installed before the group
existed) is grandfathered: nothing is stopped or removed. This reports it so the operator can pick one. Read-only.
"""

from __future__ import annotations

import os

from stackhull.apps import switch
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records, switch_state

CHECK = "apps.switch_group_dual"


def check_switch_group_dual(ctx: CheckContext) -> CheckResult | None:
    """Warn for each exclusive group that has more than one installed member."""
    if ctx.db is None or ctx.registry is None:
        return None
    installed = set(records.installed_apps(ctx.db))
    dual = {}
    for name, group in switch.GROUPS.items():
        if group.exclusive and len(held := [m for m in switch.members(ctx.registry, name) if m in installed]) > 1:
            dual[name] = held
    if not dual:
        return CheckResult(CHECK, "ok", "no exclusive switch group has two installed members")
    text = "; ".join(f"{g}: {', '.join(m)}" for g, m in sorted(dual.items()))
    return CheckResult(
        CHECK, "warn", f"an exclusive switch group has two installed members ({text})",
        "keep one and remove the other (or switch between them once a recipe exists); nothing is stopped for you",
        {"groups": dual},
    )  # fmt: skip


register_check(CHECK, check_switch_group_dual, order=67, phases=["doctor"])


# -- the parked config, an interrupted switch and the aliases. Read-only: nothing is deleted.

PARKED, INTERRUPTED, ALIAS = "switch.parked_config", "switch.interrupted", "switch.alias"
RELINK = "switch.relink_degraded"


def check_parked_config(ctx: CheckContext) -> CheckResult | None:
    """Warn for each parked switch past its window: its config and pinned snapshot stay until a human acts."""
    if ctx.db is None:
        return None
    rows = switch_state.list_(ctx.db)
    late = [s for s in rows if s.state == "parked" and switch_state.window_expired(s.window_end)]
    kept = [(s, path) for s in rows if (path := _kept(s))]
    if not late and not kept:
        return CheckResult(PARKED, "ok", "no parked switch is past its rollback window")
    parts = [f"switch {s.id}: {s.from_app} parked since {s.window_end}" for s in late]
    parts += [f"switch {s.id}: {s.from_app}'s changed config kept at {path}" for s, path in kept]
    hints = []
    if late:
        hints.append("finalize or roll back: cs switch finalize <id> deletes the parked config, cs switch rollback "
                     "<id> undoes it")  # fmt: skip
    if kept:
        hints.append("a rollback set the changed config aside instead of overwriting it: look through it, then "
                     "delete it by hand")  # fmt: skip
    return CheckResult(
        PARKED, "warn", f"parked switch data needs a decision ({'; '.join(parts)})",
        "; ".join(hints) + "; nothing is deleted for you",
        {"switches": [{"id": s.id, "from_app": s.from_app, "to_app": s.to_app, "window_end": s.window_end}
                      for s in late],
         "kept": [{"id": s.id, "from_app": s.from_app, "path": path} for s, path in kept]},
    )  # fmt: skip


def _kept(s: switch_state.Switch) -> str | None:
    path = s.report.get("from_kept_path") if isinstance(s.report, dict) else None
    return path if isinstance(path, str) and os.path.lexists(path) else None


def check_interrupted(ctx: CheckContext) -> CheckResult | None:
    """Fail for each interrupted switch: its group stays held and ``from`` may be neither installed nor parked."""
    if ctx.db is None:
        return None
    bad = switch_state.list_(ctx.db, state="interrupted")
    if not bad:
        return CheckResult(INTERRUPTED, "ok", "no switch is interrupted")
    text = "; ".join(f"switch {s.id}: {s.from_app} -> {s.to_app} at {s.phase}" for s in bad)
    return CheckResult(
        INTERRUPTED, "fail", f"a switch was interrupted and holds its group ({text})",
        "roll back: cs switch rollback <id> brings the old app back from its retained config or its snapshot",
        {"switches": [{"id": s.id, "from_app": s.from_app, "to_app": s.to_app, "phase": s.phase,
                       "action": "rollback"} for s in bad]},
    )  # fmt: skip


def check_relink_degraded(ctx: CheckContext) -> CheckResult | None:
    """Warn for each parked switch whose relink failed; a clean ``cs links sync <app>`` of each degraded app, a rollback or a finalize ends it."""
    if ctx.db is None:
        return None
    bad = [s for s in switch_state.list_(ctx.db, state="parked")
           if isinstance(s.report, dict) and s.report.get("degraded") is True]
    if not bad:
        return CheckResult(RELINK, "ok", "no switch relink is degraded")
    text = "; ".join(f"switch {s.id}: {', '.join(s.report.get('degraded_apps') or []) or s.to_app}" for s in bad)
    apps = sorted({x for s in bad for x in (s.report.get("degraded_apps") or [s.to_app])})
    return CheckResult(
        RELINK, "warn", f"a switch left links unsynced ({text})",
        "run " + " and ".join(f"cs links sync {a}" for a in apps) + ", or roll the switch back; the warning ends "
        "when each of those apps' links syncs cleanly",
        {"switches": [{"id": s.id, "from_app": s.from_app, "to_app": s.to_app,
                       "apps": list(s.report.get("degraded_apps") or [])} for s in bad]},
    )  # fmt: skip


def check_aliases(ctx: CheckContext) -> CheckResult | None:
    """List the aliases a switch kept; each stays until the operator removes it."""
    if ctx.db is None:
        return None
    rows = [(gid, a) for gid in sorted(switch.GROUPS) for a in switch_state.aliases(ctx.db, gid)]
    if not rows:
        return CheckResult(ALIAS, "ok", "no switch alias is kept")
    text = ", ".join(f"{a.host_label} ({gid})" for gid, a in rows)
    return CheckResult(
        ALIAS, "ok", f"switch aliases kept: {text}",
        "remove one when no client uses it: cs switch alias rm <group> <label> "
        "(DELETE /api/switch-groups/<group>/aliases/<label>)",
        {"aliases": [{"group": gid, "label": a.host_label, "from_app": a.from_app, "switch_id": a.switch_id}
                     for gid, a in rows]},
    )  # fmt: skip


register_check(PARKED, check_parked_config, order=68, phases=["doctor"])
register_check(INTERRUPTED, check_interrupted, order=68, phases=["doctor"])
register_check(RELINK, check_relink_degraded, order=68, phases=["doctor"])
register_check(ALIAS, check_aliases, order=69, phases=["doctor"])
