"""The ``app.pcd_check`` job: judge profilarr's profile-database mirror by outcome.

The check is the app's own ``health`` hook, run in ``check`` mode. It runs after a profilarr
``links.sync``, after its ``update.apply`` and daily. A pass records the Arr profile ids and
custom-format scores (``apps.options_json`` key ``pcd_state``, which no options route accepts); a score that
fell to 0 since the last pass gets an activity row. A failure writes an activity row,
holds the app's available digests with ``updates.held_digest`` (a manual update still applies
them) and fails the job, so ``notify`` emits ``job_failed``. A later pass releases only what it held.
"""

from __future__ import annotations

import json
from typing import Any

from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.core.jobs import register_kind
from stackhull.lifecycle import records
from stackhull.lifecycle.hookctx import run_phase

KIND = "app.pcd_check"
APP = "profilarr"


def _hold(rt: Any, app: str) -> dict[str, str]:
    """Hold each available digest the operator has not already held; return what this call held."""
    held: dict[str, str] = {}
    with rt.db.transaction() as conn:
        rows = conn.execute("SELECT container, available_digest FROM updates WHERE app_id = ? "
                            "AND available_digest IS NOT NULL AND available_digest IS NOT held_digest", (app,)).fetchall()
        for r in rows:
            conn.execute("UPDATE updates SET held_digest = ? WHERE app_id = ? AND container = ?",
                         (r["available_digest"], app, r["container"]))  # fmt: skip
            held[r["container"]] = r["available_digest"]
    return held


def _release(rt: Any, app: str, held: dict[str, str]) -> None:
    with rt.db.transaction() as conn:
        for container, digest in held.items():
            conn.execute("UPDATE updates SET held_digest = NULL WHERE app_id = ? AND container = ? "
                         "AND held_digest = ?", (app, container, digest))  # fmt: skip


def _save(rt: Any, app: str, state: dict[str, Any]) -> None:
    rec = records.get_app(rt.db, app)  # re-read: the hook ran for seconds and an options route may have written since
    if rec is not None:
        records.upsert_app(rt.db, app, options={**rec.options, "pcd_state": state},
                           exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip


def _job(ctx: Any, params: dict[str, Any]) -> None:
    rt, app = ctx.runtime, params["app"]
    with ctx.locked(f"app:{app}"):  # a second check waits here, then reads the first one's ``held``
        _check(ctx, rt, app)


def _check(ctx: Any, rt: Any, app: str) -> None:
    rec = records.get_app(rt.db, app)
    if rec is None or not rec.installed:
        ctx.log(f"{app} is not installed; nothing to check")
        return
    res = run_phase(ctx, app, "health", mode="check")
    state = dict(rec.options.get("pcd_state") or {})
    held = dict(state.get("held") or {})
    if res.ok:
        seen = (res.value or {}).get("profiles") or {}
        known = state.get("profiles") or {}  # the first recorded id stays: a changed id is a failure
        state["profiles"] = {arr: {**seen.get(arr, {}), **known.get(arr, {})} for arr in {*seen, *known}}
        _release(rt, app, held)
        if "scores" in (res.value or {}):  # the snapshot is the last pass, so the next pass sees what a sync reset
            state["scores"] = res.value["scores"]
        if lost := (res.value or {}).get("lost"):
            state["lost_scores"] = {"at": now_iso(), "formats": lost}
            activity.record(rt.db, actor="system", action="pcd.scores_reset", target=app,
                            detail={"formats": lost})  # fmt: skip
        _save(rt, app, {**state, "held": {}, "checked_at": now_iso(), "last_error": None})
        ctx.log(f"{app} database check passed" if res.value else f"{app} database check: nothing configured")
        return
    held.update(_hold(rt, app))
    _save(rt, app, {**state, "held": held, "checked_at": now_iso(), "last_error": res.message})
    activity.record(rt.db, actor="system", action="pcd.check_failed", target=app,
                    detail={"message": res.message, "held": sorted(held)})  # fmt: skip
    raise RuntimeError(f"{app} database check failed: {res.message}")


def request(rt: Any, app: str, *, actor: str) -> int | None:
    """Queue a check for ``app`` when it has a mirror configured and none is waiting; return the job id."""
    rec = records.get_app(rt.db, app) if app == APP else None
    if rec is None or not rec.installed or not rec.options.get("pcd"):
        return None
    for j in rt.db.connection().execute("SELECT params_json FROM jobs WHERE kind = ? AND status = 'queued'", (KIND,)):
        if json.loads(j["params_json"]).get("app") == app:
            return None
    return rt.runner.submit(KIND, {"app": app}, app_id=app, actor=actor)


def register_schedule(scheduler: Any) -> None:
    """Check the mirror every day."""
    from stackhull.core.scheduler import Daily

    scheduler.register("app.pcd_check", Daily("04:10", jitter=300), lambda rt: request(rt, APP, actor="scheduler"))


register_kind(KIND, _job, locks=lambda params, rt: [])
