"""An install that takes over an external route's host, with an automatic rollback and an undo (WP-240).

``take_over_route: <host>`` on an install saves the stored external route (the whole row, as JSON, in
``external_route_takeovers``), deletes it so the app may serve the same host, and, if anything fails afterwards,
removes the half-installed app (its config and data stay) and puts the saved row back. A finished takeover can be
undone for 7 days (``cs app takeover-undo``). Activity rows carry host names only; the backend URL stays in the
saved row, never in a log (S1).
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobCancelled, JobContext, register_kind
from stackhull.lifecycle import app_import, external_routes, records
from stackhull.lifecycle.redeploy import LifecycleError

KEEP_DAYS = 7
log = logging.getLogger(__name__)


def _domain(rt: Any) -> str:
    return str(getattr(rt.settings.edge, "domain", "") or "")


def normalize_host(rt: Any, host: str) -> str:
    """Return the route label for ``host``: ``cs routes list`` prints ``<label>.<edge.domain>``, the row holds the label."""
    h = host.strip().rstrip(".").lower()
    d = _domain(rt).strip().rstrip(".").lower()
    if d and h.endswith("." + d) and "." not in h[: -len(d) - 1]:
        return h[: -len(d) - 1]
    return h


def check_request(rt: Any, app_id: str, host: str) -> str | None:
    """Return why ``host`` cannot be taken over by ``app_id``, or ``None`` when it can."""
    m = rt.registry.get(app_id)
    if external_routes.get_route(rt.db, host) is None:
        return f"{host!r} is not an external route"
    if host not in external_routes.manifest_hosts(m):
        return f"{app_id} does not serve the host {host!r}"
    return None


def check_import(rt: Any, app_id: str, value: str) -> Path:
    """Return the resolved import file for ``value`` (the cheap checks only; the archive is read in the job)."""
    return app_import.resolve_file(rt.paths.root, value)


def prune(rt: Any) -> int:
    """Delete closed takeover rows older than the 7-day undo window; return how many.

    A row that is still open for an app that is not installed is never deleted: it holds the only copy of a route
    that has not been put back (crash recovery restores it).
    """
    cutoff = (datetime.now(UTC) - timedelta(days=KEEP_DAYS)).isoformat(timespec="seconds").replace("+00:00", "Z")
    installed = set(records.installed_apps(rt.db))
    with rt.db.transaction() as conn:
        old = conn.execute("SELECT id, app, restored_at FROM external_route_takeovers WHERE taken_at < ?",
                           (cutoff,)).fetchall()  # fmt: skip
        gone = [r["id"] for r in old if r["restored_at"] is not None or r["app"] in installed]
        for i in gone:
            conn.execute("DELETE FROM external_route_takeovers WHERE id = ?", (i,))
    return len(gone)


def open_takeover(rt: Any, app_id: str) -> Any | None:
    """Return the newest open takeover row of ``app_id``, or ``None`` (an older open row stays for ``recover``)."""
    return rt.db.connection().execute(
        "SELECT * FROM external_route_takeovers WHERE app = ? AND restored_at IS NULL ORDER BY id DESC LIMIT 1",
        (app_id,),
    ).fetchone()


def close_open(rt: Any, app_id: str) -> int:
    """Close the open takeover rows of ``app_id`` without restoring: a normal removal ends the undo window."""
    with rt.db.transaction() as conn:
        return conn.execute("UPDATE external_route_takeovers SET restored_at = ? WHERE app = ? AND restored_at IS NULL",
                            (now_iso(), app_id)).rowcount  # fmt: skip


def _saved(row: Any) -> external_routes.ExternalRoute:
    return external_routes.ExternalRoute(**json.loads(row["row_json"]))


def begin(ctx: JobContext, app_id: str, host: str) -> int:
    """Save the route row and delete the route in one transaction (no edge apply: the install's own follows)."""
    rt = ctx.runtime
    prune(rt)
    route = external_routes.get_route(rt.db, host)
    if route is None:
        raise LifecycleError(f"{host!r} is no longer an external route")
    with rt.db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO external_route_takeovers (app, host, row_json, taken_at) VALUES (?, ?, ?, ?)",
            (app_id, host, json.dumps(asdict(route), sort_keys=True), now_iso()),
        )
        external_routes.delete_route(rt, host, actor="system", trigger=False)
    activity.record(rt.db, actor="system", action="app.route_takeover", target=app_id, detail={"host": host})
    ctx.log(f"took over the external route {host}")
    return int(cur.lastrowid)


def _restore(rt: Any, row: Any) -> str | None:
    """Put the saved route back, mark the row and queue the edge apply; return why not (the row stays open)."""
    from stackhull.lifecycle.edge import trigger_apply  # edge imports the install module

    if (why := external_routes.restore_route(rt, _saved(row), trigger=False)) is not None:
        return why
    with rt.db.transaction() as conn:
        conn.execute("UPDATE external_route_takeovers SET restored_at = ? WHERE id = ?", (now_iso(), row["id"]))
    activity.record(rt.db, actor="system", action="app.route_takeover_restored", target=row["app"],
                    detail={"host": row["host"]})  # fmt: skip
    trigger_apply(rt)
    return None


def recover(rt: Any) -> None:
    """Startup hook: restore every open takeover whose app is not installed (a crash between delete and install)."""
    installed = set(records.installed_apps(rt.db))
    busy = {r["app_id"] for r in rt.db.connection().execute(
        "SELECT app_id FROM jobs WHERE kind IN ('app.install', 'app.takeover_undo') AND status IN ('queued', 'running')"
    ).fetchall()}  # fmt: skip
    for row in rt.db.connection().execute(
            "SELECT * FROM external_route_takeovers WHERE restored_at IS NULL ORDER BY id").fetchall():
        if row["app"] in installed or row["app"] in busy:
            continue
        try:
            why = _restore(rt, row)
        except Exception as exc:  # one row never stops the others or the daemon
            log.warning("route takeover recovery for %s failed: %s", row["host"], exc)
            continue
        log.warning("external route %s %s", row["host"], "restored after an interrupted install" if why is None
                    else f"NOT restored: {why}")  # fmt: skip


def rollback(ctx: JobContext, app_id: str, host: str, exc: BaseException, takeover_id: int) -> Exception | None:
    """Undo a takeover after a failed install: remove the app (data stays), restore the route.

    Return the error the job should fail with, or ``None`` when the original exception should be re-raised as it is
    (a cancel whose rollback went through). The route is put back only once the app is gone, so no two things own the
    host; the whole block is shielded from a cancel or a daemon shutdown.
    """
    from stackhull.lifecycle.remove import remove_app

    rt = ctx.runtime
    again = f"cs app takeover-undo {app_id}"
    with ctx.shielded():
        row = rt.db.connection().execute("SELECT * FROM external_route_takeovers WHERE id = ?",
                                         (takeover_id,)).fetchone()
        try:
            remove_app(ctx, app_id)
        except Exception as err:
            ctx.log(f"warning: removing the half-installed {app_id} failed: {err}")
            return LifecycleError(f"{exc}; app {app_id} could not be removed ({err}); "
                                  f"external route {host} NOT restored ({again})")  # fmt: skip
        try:
            why = _restore(rt, row)
        except Exception as err:
            ctx.log(f"warning: restoring the external route {host} failed: {err}")
            return LifecycleError(f"{exc}; restoring external route {host} failed: {err} ({again})")
    if why is not None:
        ctx.log(f"warning: external route {host} not restored: {why}")
        return LifecycleError(f"{exc}; external route {host} NOT restored: {why} ({again})")
    ctx.log(f"external route {host} restored")
    if isinstance(exc, JobCancelled) or not isinstance(exc, Exception):
        return None
    return LifecycleError(f"{exc}; external route {host} restored")


def check_undo(rt: Any, app_id: str) -> Any:
    """Return the open takeover row of ``app_id`` when it can be undone, else raise ``LifecycleError``."""
    prune(rt)
    row = open_takeover(rt, app_id)
    if row is None:
        raise LifecycleError(f"{app_id} has no route takeover to undo (none, undone already, or older than "
                             f"{KEEP_DAYS} days)")  # fmt: skip
    host = row["host"]
    owner = external_routes.host_owners(rt).get(host)
    if external_routes.get_route(rt.db, host) is not None or (owner is not None and owner != app_id):
        who = f"the external route {host}" if owner is None else owner
        raise LifecycleError(f"the host {host!r} is now held by {who}; remove that first")
    return row


def _undo_job(ctx: JobContext, p: dict[str, Any]) -> None:
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this
    from stackhull.lifecycle.edge import trigger_apply
    from stackhull.lifecycle.remove import remove_app

    rt = ctx.runtime
    before = set(records.installed_apps(rt.db))
    try:
        with ctx.locked(*_undo_locks(p, rt)):
            row = check_undo(rt, p["app"])
            with ctx.shielded():  # the app leaves and the route returns, or neither is left half done
                remove_app(ctx, p["app"])
                if (why := _restore(rt, row)) is not None:
                    raise LifecycleError(f"{p['app']} was removed, but external route {row['host']} was NOT restored: "
                                         f"{why}; fix that, then run the undo again")  # fmt: skip
    finally:  # the app is gone from the installed set: a watcher's tiles drop it once the locks are released
        with ctx.shielded():
            watchers.after_change(ctx, before)
    trigger_apply(rt)
    ctx.log(f"external route {row['host']} restored; {p['app']} removed, its config and data are kept")


def _undo_locks(p: dict[str, Any], rt: Any) -> list[str]:
    from stackhull.lifecycle.remove import _remove_locks

    return _remove_locks(p, rt)


register_kind("app.takeover_undo", _undo_job, locks=lambda p, rt: [])  # _undo_job locks
