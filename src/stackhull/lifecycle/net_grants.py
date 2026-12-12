"""Timed network grants (WP-297, Phase NetSeg): let an installed tool reach one stack network for a bounded time.

After segmentation a browser or admin tool reaches other apps only through Traefik; some tasks need raw access to a
whole stack for a while (claiming Plex at ``plex:32400`` from a headless browser, poking an app's internal API). An
operator grants tool ``T`` access to app ``A`` for ``1m..24h``: ``T``'s containers are live-connected to ``A``'s home
network with no aliases (``lifecycle.stack_net._desired``), and the join is removed at expiry or on revoke. The grant
never touches compose, so ``render_hash`` never changes; membership is per network, so ``A``'s whole stack becomes
reachable, which every output says. Activity rows name the apps and the network, never an address.
"""

from __future__ import annotations

import contextlib
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from stackhull.core import activity, locks
from stackhull.core.db import now_iso
from stackhull.core.jobs import register_kind
from stackhull.lifecycle import records

log = logging.getLogger(__name__)
KIND = "net.grant_expire"
EVERY_S = 60.0
LOCK_WAIT_S = 5.0  # how long an API request waits for the tool app's lock before it leaves the join to the reconcile
MIN_MINUTES, MAX_MINUTES, DEFAULT_MINUTES = 1, 24 * 60, 60
_DURATION = re.compile(r"^\s*(\d+)\s*([mhMH])\s*$")


class GrantRefused(Exception):
    """A grant, extension or revoke the operator asked for that Stackhull refuses (the message says why)."""


def parse_minutes(text: str) -> int:
    """Turn ``15m`` / ``1h`` / ``24h`` into minutes; refuse anything else (range is checked at grant time)."""
    m = _DURATION.match(text or "")
    if not m:
        raise GrantRefused(f"{text!r}: expected a duration like 15m, 1h or 24h")
    return int(m.group(1)) * (60 if m.group(2).lower() == "h" else 1)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _now() -> datetime:
    """Return the current time (tests freeze it)."""
    return datetime.now(UTC)


def _expires(now: datetime, minutes: int) -> str:
    return _iso(now + timedelta(minutes=minutes))


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def seconds_left(row: dict[str, Any], now: datetime | None = None) -> int:
    """Return whole seconds until the grant expires (0 once it has)."""
    now = now or _now()
    return max(0, int((_when(str(row["expires_at"])) - now).total_seconds()))


def is_active(r: dict[str, Any], now: datetime | None = None) -> bool:
    """Say whether a grant row is active (not revoked and not yet expired) on this clock."""
    return r["revoked_at"] is None and _when(str(r["expires_at"])) > (now or _now())


def expired(r: dict[str, Any], now: datetime | None = None) -> bool:
    """Say whether a row's window is over, whatever the expiry job has done with it."""
    return _when(str(r["expires_at"])) <= (now or _now())


def rows(db: Any) -> list[dict[str, Any]]:
    """Return every grant row, newest first."""
    return [dict(r) for r in db.connection().execute("SELECT * FROM net_grants ORDER BY id DESC")]


def row(db: Any, grant_id: int) -> dict[str, Any] | None:
    """Return grant ``grant_id``, or ``None``."""
    found = db.connection().execute("SELECT * FROM net_grants WHERE id = ?", (grant_id,)).fetchone()
    return dict(found) if found else None


def active(db: Any, now: str | None = None) -> list[dict[str, Any]]:
    """Return the active grants (not revoked and not yet expired), soonest expiry first."""
    return [dict(r) for r in db.connection().execute(
        "SELECT * FROM net_grants WHERE revoked_at IS NULL AND expires_at > ? ORDER BY expires_at, id",
        (now or now_iso(),))]  # fmt: skip


def active_networks(db: Any, tool: str, now: str | None = None) -> set[str]:
    """Return the networks ``tool`` may join right now (``stack_net._desired`` adds them to its own)."""
    return {str(r["network"]) for r in db.connection().execute(
        "SELECT DISTINCT network FROM net_grants WHERE tool = ? AND revoked_at IS NULL AND expires_at > ?",
        (tool, now or now_iso()))}  # fmt: skip


def reachable_apps(rt: Any, network: str) -> list[str]:
    """Return every installed app whose home is ``network`` (what the grant opens, per network)."""
    from stackhull.lifecycle import stack_net  # stack_net imports this module

    core = str(rt.settings.network.name)
    out = []
    for app_id in records.installed_apps(rt.db):
        try:
            m = rt.registry.get(app_id)
        except Exception:  # a removed catalog entry is simply not reachable
            continue
        if stack_net.home(rt.db, m, core) == network:
            out.append(app_id)
    return sorted(out)


def view(rt: Any, r: dict[str, Any]) -> dict[str, Any]:
    """Shape one row for the API/CLI/panel: the grant plus its countdown and the apps the network holds."""
    return {"id": r["id"], "tool": r["tool"], "app": r["app"], "network": r["network"],
            "expires_at": r["expires_at"], "seconds_left": seconds_left(r) if is_active(r) else 0,
            "reachable_apps": reachable_apps(rt, str(r["network"]))}  # fmt: skip


def _manifest(rt: Any, app_id: str) -> Any:
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise GrantRefused(f"{app_id} is not installed")
    try:
        return rt.registry.get(app_id)
    except Exception:  # an installed id the registry no longer knows
        raise GrantRefused(f"{app_id} is not in the catalog any more") from None


def _record(db: Any, action: str, r: dict[str, Any], actor: str, **extra: Any) -> None:
    """One activity row: names, network and expiry only, never an address (actor both column and detail)."""
    activity.record(db, actor=actor, action=action, target=str(r["tool"]),
                    detail={"tool": r["tool"], "app": r["app"], "network": r["network"],
                            "expires_at": r["expires_at"], "actor": actor, **extra})  # fmt: skip


def _guards(rt: Any, tool: str, app_id: str, minutes: int) -> tuple[Any, str]:
    """Check every refusal; return the app's manifest and its home network."""
    from stackhull.lifecycle import shared_vpn, stack_net  # circular import
    from stackhull.lifecycle.edge import TRAEFIK
    from stackhull.apps import stacknet

    if tool == app_id:
        raise GrantRefused("the tool and the app are the same app")
    if minutes < MIN_MINUTES or minutes > MAX_MINUTES:
        raise GrantRefused(f"{minutes} minutes is outside 1m..24h")
    m_tool, m_app = _manifest(rt, tool), _manifest(rt, app_id)
    if shared_vpn.is_member(rt, tool):
        raise GrantRefused(f"{tool} is on the shared VPN: its main has no network of its own, so there is nothing "
                           "to grant it (grant a tool outside the tunnel)")  # fmt: skip
    if tool == TRAEFIK:
        raise GrantRefused("the edge (traefik) cannot be a grant's tool: it already joins every stack network")
    if app_id == TRAEFIK:
        raise GrantRefused("the edge (traefik) is not grantable")
    if stacknet.stack_of(m_app) == "observe":
        raise GrantRefused(f"{app_id} is on cs-observe, which is not grantable")
    home = stack_net.app_network(rt.db, m_app)
    if home is None:
        raise GrantRefused(f"{app_id} is still on the core network (segmentation not complete): grants need "
                           "per-stack networks")  # fmt: skip
    tool_home = stack_net.home(rt.db, m_tool, str(rt.settings.network.name))
    if tool_home == home:
        raise GrantRefused(f"{tool} and {app_id} already share {home}: there is nothing to grant")
    carriers = _vpn_carriers(rt, str(home))
    if carriers:
        raise GrantRefused(f"{home} carries VPN member {', '.join(carriers)}: the shared tunnel joins it, so "
                           "joining it exposes every VPN member. Turn the tool into a VPN member instead, or grant "
                           "a target in a stack with no VPN member")  # fmt: skip
    return m_app, str(home)


def _vpn_carriers(rt: Any, network: str) -> list[str]:
    """Return the shared-VPN members whose tunnel networks include ``network`` (it is in the VPN trust zone).

    Stored intent AND the last render: a member that is leaving (stored off, still in the deployed ``cs-vpn``)
    is still carried by gluetun until the re-render, so the union is what gluetun actually joins (as
    ``shared_vpn.lock_names`` does).
    """
    from stackhull.lifecycle import shared_vpn, stack_net  # circular import

    out = []
    for member in sorted(set(shared_vpn.members(rt)) | set(shared_vpn.deployed(rt))):
        try:
            if network in stack_net.vpn_nets(rt, rt.registry.get(member)):
                out.append(member)
        except Exception:  # a member the catalog no longer knows carries nothing
            continue
    return sorted(out)


def _locked_reapply(rt: Any, app_id: str, ctx: Any = None) -> bool:
    """Reapply ``app_id``'s live joins under its lock (WP-321); return whether it ran.

    In the ``net.grant_expire`` job (``ctx``) the scope is ``network`` + ``app:<id>``. On an API thread it is
    ``app:<id>`` with a bounded wait; when that stays busy the grant row is already committed, and one
    ``net.stack_reconcile`` is queued so the next run converges the join (single-flight collapses repeats).
    """
    from stackhull.lifecycle import stack_net  # stack_net imports this module

    app = f"app:{app_id}"
    if ctx is not None:
        with ctx.locked("network", app):
            stack_net.reapply_app(rt, app_id)
        return True
    try:
        with locks.acquire(app, timeout=LOCK_WAIT_S, owner="net_grants", paths=rt.paths):
            stack_net.reapply_app(rt, app_id)
        return True
    except locks.LockBusy:
        log.info("%s is busy; the grant's join is left to the next network reconcile", app_id)
        runner = getattr(rt, "runner", None)
        if runner is not None:
            from stackhull.core.jobs import JobConflict

            with contextlib.suppress(JobConflict):
                runner.submit("net.stack_reconcile", {"source": "grant"}, actor="system")
        return False


def create(rt: Any, tool: str, app_id: str, minutes: int, actor: str = "operator") -> dict[str, Any]:
    """Grant (or extend) ``tool``'s access to ``app_id``'s network; refusals raise ``GrantRefused``."""
    minutes = DEFAULT_MINUTES if minutes is None else int(minutes)
    m_app, network = _guards(rt, tool, app_id, minutes)
    now = _now()
    expires = _expires(now, minutes)
    with rt.db.transaction() as conn:
        found = conn.execute(
            "SELECT * FROM net_grants WHERE tool = ? AND network = ? AND revoked_at IS NULL AND expires_at > ?"
            " ORDER BY expires_at DESC, id DESC LIMIT 1", (tool, network, _iso(now))).fetchone()  # fmt: skip
        if found:
            keep = max(str(found["expires_at"]), expires)  # an extension never shortens the window
            conn.execute("UPDATE net_grants SET expires_at = ?, app = ? WHERE id = ?",
                         (keep, app_id, found["id"]))  # the latest requested app is the one recorded
            grant_id, extended = int(found["id"]), True
        else:
            cur = conn.execute(
                "INSERT INTO net_grants(tool, app, network, expires_at, created_at, actor) VALUES (?,?,?,?,?,?)",
                (tool, app_id, network, expires, _iso(now), actor))  # fmt: skip
            grant_id, extended = int(cur.lastrowid), False
    r = row(rt.db, grant_id)
    assert r is not None  # noqa: S101 - the row was just written
    _record(rt.db, "net.grant.created", r, actor, extended=extended)
    _locked_reapply(rt, tool)
    return view(rt, r)


def revoke(rt: Any, grant_id: int, actor: str = "operator") -> dict[str, Any]:
    """Revoke an active grant and remove the join now; an unknown or inactive id raises ``GrantRefused``."""
    r = row(rt.db, grant_id)
    if r is None:
        raise GrantRefused(f"no grant {grant_id}")
    if r["revoked_at"] is not None or str(r["expires_at"]) <= now_iso():
        raise GrantRefused(f"grant {grant_id} is not active")
    with rt.db.transaction() as conn:
        conn.execute("UPDATE net_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                     (now_iso(), grant_id))  # fmt: skip
    r = row(rt.db, grant_id) or r
    _record(rt.db, "net.grant.revoked", r, actor)
    _locked_reapply(rt, str(r["tool"]))
    return view(rt, r)


def expire(rt: Any, ctx: Any = None) -> list[dict[str, Any]]:
    """Process every expired grant: stamp it revoked, record ``net.grant.expired``, drop its join. Returns them.

    One lock scope per tool app (``_locked_reapply``), so a long recreate of one app never holds up the others. An
    expiry can be delayed: a concurrent job holding ``network`` keeps the scope busy, and the next tick retries.
    """
    now = now_iso()
    due = [dict(r) for r in rt.db.connection().execute(
        "SELECT * FROM net_grants WHERE revoked_at IS NULL AND expires_at <= ? ORDER BY id", (now,))]  # fmt: skip
    if not due:
        return []
    with rt.db.transaction() as conn:
        conn.executemany("UPDATE net_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                         [(now, r["id"]) for r in due])  # fmt: skip
    for r in due:
        r["revoked_at"] = now
        _record(rt.db, "net.grant.expired", r, "system")
    for tool in sorted({str(r["tool"]) for r in due}):
        _locked_reapply(rt, tool, ctx)
    return due


def _job(ctx: Any, params: dict[str, Any]) -> None:
    """``net.grant_expire``: every expired grant loses its join (startup queues one too, WP-297)."""
    gone = expire(ctx.runtime, ctx)
    ctx.log(f"expired grants: {len(gone)}" if gone else "expired grants: none")
    if gone:
        ctx.mark_acted()  # a run that revoked grants and reapplied networks keeps its audit rows


def start_triggers(rt: Any) -> None:
    """Startup hook: run the expiry once, so a daemon down at expiry never leaves the join forever."""
    from stackhull.core.jobs import JobConflict

    runner = getattr(rt, "runner", None)
    if runner is None or not getattr(runner, "accepting", True) or not rows(rt.db):
        return  # no grant has ever been made: nothing to process, and no job row on every start
    try:
        runner.submit(KIND, {"source": "startup"}, actor="system")
    except JobConflict:
        pass


def due(rt: Any) -> bool:
    """Return whether some active grant has expired (indexed ``LIMIT 1`` read; what ``expire`` would process)."""
    return rt.db.connection().execute(
        "SELECT 1 FROM net_grants WHERE revoked_at IS NULL AND expires_at <= ? LIMIT 1", (now_iso(),)).fetchone() is not None


def _submit_if_due(rt: Any) -> int | None:
    """Submit the job unless it is provably a no-op (WP-313): no job while nothing is due. A failing check submits, never skips."""
    try:
        if not due(rt):
            return None
    except Exception:  # when unsure, run the job
        log.debug("net grant expiry precheck failed; submitting", exc_info=True)
    return rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """Every minute with a few seconds of jitter; the actor is ``scheduler``."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S, jitter=5), _submit_if_due)


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True, quiet=True)
