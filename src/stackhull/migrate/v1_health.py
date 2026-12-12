"""How healthy a v1 container was before the migration.

A v1 app can crash-loop or be unhealthy in v1 itself. Step 1 records a baseline for every v1 container of the
plan (ledger fact ``v1_baseline``: state, health and restart count, names and counts only), and step 5 adds the
restart count just before it stops one. The rollback's restore probe then holds a container that was already
unhealthy only to that baseline, never a container that was healthy. The dry-run warns from the same
observation.
"""

from __future__ import annotations

from typing import Any

from stackhull.docker.controller import DockerError

FACT = "v1_baseline"
RESTART_WARN = 3  # the dry-run's heuristic: more restarts than this is a container that keeps crashing


def observe(info: dict[str, Any], fallback_state: str | None = None) -> dict[str, Any]:
    """Return ``{state, health, restarts}``: ``running``, ``restarting`` or ``exited``; the health status or None."""
    st = info.get("State") or {}
    if st:
        if st.get("Restarting") or st.get("Status") == "restarting":
            state = "restarting"
        else:
            state = "running" if st.get("Running") else "exited"
    else:
        state = fallback_state if fallback_state in ("running", "restarting") else "exited"
    try:
        restarts = int(info.get("RestartCount") or 0)
    except (TypeError, ValueError):
        restarts = 0
    return {"state": state, "health": (st.get("Health") or {}).get("Status"), "restarts": restarts}


def dryrun_reason(obs: dict[str, Any]) -> str | None:
    """Return why the dry-run calls a container not healthy (restarting, unhealthy, many restarts), else None."""
    why = []
    if obs["state"] == "restarting":
        why.append("restarting")
    if obs.get("health") == "unhealthy":
        why.append("health unhealthy")
    if obs.get("restarts", 0) > RESTART_WARN:
        why.append(f"{obs['restarts']} restarts")
    return ", ".join(why) or None


def baseline_reason(entry: dict[str, Any] | None) -> str | None:
    """Return why a baseline entry was not healthy, else None (healthy, running with no healthcheck, or no entry).

    Not healthy: ``restarting`` or ``exited``, health ``unhealthy`` or ``starting``, or a restart count that grew
    between step 1 and the step 5 stop.
    """
    if not entry:
        return None
    why = []
    if entry.get("state") in ("restarting", "exited"):
        why.append(str(entry["state"]))
    if entry.get("health") in ("unhealthy", "starting"):
        why.append(f"health {entry['health']}")
    before, at_stop = entry.get("restarts") or 0, entry.get("restarts_at_stop")
    if isinstance(at_stop, int) and at_stop > before:
        why.append(f"restart count {before} -> {at_stop}")
    if not why:
        return None
    if entry.get("restarts") and not any(w.startswith("restart count") for w in why):
        why.append(f"{entry['restarts']} restarts")
    return ", ".join(why)


def _names(plan: dict[str, Any]) -> list[str]:
    out = []
    for app in plan.get("apps") or []:
        for e in [app, *(app.get("sidecars") or [])]:
            if e.get("v1_container"):
                out.append(str(e["v1_container"]))
    return out


def record(env: Any) -> dict[str, Any]:
    """Record the baseline of each plan container once; a resumed run keeps every entry it already has."""
    led = env.ledger
    base = dict(led.data["facts"].get(FACT) or {})
    added = False
    for name in _names(env.plan):
        if name in base:
            continue
        try:
            info = env.rt.docker.inspect_container(name)
        except DockerError:
            info = None
        if info is None:
            continue
        base[name] = observe(info)
        added = True
    if added or FACT not in led.data["facts"]:
        led.note(FACT, base)
    if bad := sorted(n for n, e in base.items() if baseline_reason(e)):
        env.ctx.log(f"baseline: not healthy in v1 before the migration: {', '.join(bad)}")
    return base


def mark_stop(env: Any, names: list[str]) -> None:
    """Add each container's restart count just before step 5 stops it (``restarts_at_stop``), once."""
    base = env.ledger.data["facts"].get(FACT)
    if not base:
        return
    changed = False
    for name in names:
        entry = base.get(name)
        if entry is None or "restarts_at_stop" in entry:
            continue
        try:
            info = env.rt.docker.inspect_container(name)
        except DockerError:
            info = None
        if info is None:
            continue
        entry["restarts_at_stop"] = observe(info)["restarts"]
        changed = True
    if changed:
        env.ledger.note(FACT, base)


def entry_of(env: Any, name: str) -> dict[str, Any] | None:
    """Return the baseline entry of one container, or None (no baseline: a ledger from an older RC)."""
    return (env.ledger.data["facts"].get(FACT) or {}).get(name)


def as_good(info: dict[str, Any] | None, entry: dict[str, Any]) -> bool:
    """Return True when a restored container is back in a state at least as good as its unhealthy baseline.

    The container must exist. A baseline ``exited`` container needs nothing more; any other needs it running,
    or restarting under its own restart policy.
    """
    if info is None:
        return False
    if entry.get("state") == "exited":
        return True
    st = info.get("State") or {}
    return bool(st.get("Running") or st.get("Restarting") or st.get("Status") == "restarting")
