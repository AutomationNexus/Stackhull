"""The login-default policy: an app with its own login starts behind the Stackhull sign-in, then moves to it (WP-261i).

Notes
-----
The rule (``apps/registry.py``) makes every app with its own login default to ``app``; Stackhull sets that login up itself
(the app's hooks: seeded credentials, a claimed first-admin). This module closes the window between the container
starting and that setup finishing (``docs``: the 2026-11-29 decision "start behind Stackhull sign-in, switch once verified"):

1. a first install of a ``login_policy`` app renders its SSO mode (``AppManifest.install_auth_mode``);
2. after the install job succeeds, the app's ``login_check`` runs; when it says ``on`` the stored mode moves to
   ``app`` through the normal edge path (one re-render, activity ``app.auth_mode``, reason "own login verified"),
   otherwise Stackhull sign-in stays on and the doctor and the app's checklist say why;
3. an installed app from before the policy is judged once per host: only a row on its old SSO mode is a candidate,
   any other stored mode (the operator's) is left alone, and an app that is not running is retried per app.

The per-app row in ``login_policy`` (migration 2100) is the flag of the spec (``login_policy_v1_done``): a row that
exists is never enrolled again, so the sweep never re-runs and never fights a later operator choice, while a retry
for one app stays one app. The 15-minute schedule retries rows that are still ``pending`` or ``unconfirmed``.

``login_guard.py`` keeps its job: an ``app``-mode app whose own login turns off goes back behind the Stackhull sign-in.
"""

from __future__ import annotations

import logging
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.jobs import JobContext, JobEvent, register_kind
from stackhull.core.db import now_iso
from stackhull.lifecycle import edge, login_guard, records
from stackhull.lifecycle.health import container_name
from stackhull.notify import events

log = logging.getLogger(__name__)

KIND = "auth.login_policy"
CHECK = "auth.login_policy"
LAN_CHECK = "edge.lan_without_login"
EVERY_S = 15 * 60
PENDING, SWITCHED, KEPT, UNCONFIRMED = "pending", "switched", "kept", "unconfirmed"
RETRY = (PENDING, UNCONFIRMED)


def _set(rt: Any, app_id: str, state: str, detail: str | None) -> None:
    """Record the app's policy state (the row is the per-app "done" flag of the spec)."""
    with rt.db.transaction():
        rt.db.connection().execute(
            "INSERT INTO login_policy(app_id, state, detail, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(app_id) DO UPDATE SET state = excluded.state, detail = excluded.detail, "
            "updated_at = excluded.updated_at",
            (app_id, state, detail, now_iso()),
        )


def rows_of(db: Any) -> dict[str, dict[str, Any]]:
    """Return the policy rows of ``db`` by app id (``state``, ``detail``); never a credential."""
    return {r["app_id"]: {"state": r["state"], "detail": r["detail"]}
            for r in db.connection().execute("SELECT app_id, state, detail FROM login_policy")}  # fmt: skip


def rows(rt: Any) -> dict[str, dict[str, Any]]:
    """Return the policy rows by app id (``state``, ``detail``)."""
    return rows_of(rt.db)


def enroll(rt: Any, m: Any, rec: Any) -> None:
    """Give a staged login-policy app its first row: ``pending`` on its old SSO mode, else ``kept``.

    An ``install_auth`` app is only staged by its own first install (``stage_first_install``); every other row of
    such an app is ``kept``, so an upgrade never restages a host that already runs.
    """
    if not m.staged_signin or m.id in rows(rt):
        return
    if m.install_auth is not None:
        # D1 is a first-install rule: the install job creates the ``pending`` row (``stage_first_install``). A host
        # upgraded with the app already on SSO keeps the operator's mode, as every installed host must.
        _set(rt, m.id, KEPT, f"stored mode {rec.auth_mode!r} left alone")
        return
    if rec.auth_mode in m.sso_modes:
        _set(rt, m.id, PENDING, None)
    else:
        _set(rt, m.id, KEPT, f"stored mode {rec.auth_mode!r} left alone")


def stage_first_install(rt: Any, m: Any, mode: str) -> None:
    """Mark a first install that rendered the SSO mode, so the policy knows it may switch it later (D1).

    Called by ``install._install_one`` for a fresh install (including the reinstall of a removed app). An installed
    app (an upgrade or a redeploy) never gets its row changed, which is what keeps D1 to new installs only. Rows
    survive removal, so a reinstall replaces the ``kept`` row an upgraded host's app got; a row the policy is already
    judging (``pending``, ``unconfirmed``, ``switched``) is left alone.
    """
    if m.install_auth is None or m.sso_mode is None or mode != m.sso_mode:
        return
    if rows(rt).get(m.id, {}).get("state") in (PENDING, SWITCHED, UNCONFIRMED):
        return
    _set(rt, m.id, PENDING, None)


def _running(rt: Any, app_id: str) -> bool:
    """Report whether the app's main container runs now; an app that is down is retried, never judged."""
    try:
        info = rt.docker.inspect_container(container_name(app_id, "main"))
    except Exception:  # no daemon answer is "not running" here: the next run retries
        return False
    return bool(info) and ((info.get("State") or {}).get("Status") == "running")


def _busy(rt: Any, app_id: str, own: str) -> bool:
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE app_id = ? AND id != ? AND status IN ('queued','running') LIMIT 1",
        (app_id, own)).fetchone() is not None  # fmt: skip


def _verify(ctx: JobContext, m: Any, app_id: str) -> tuple[str | None, str | None]:
    """Return ``(pending_detail, unconfirmed_detail)``; both are None when the app's own login is ready.

    A staged install (``install_auth``) first needs its setup finished (the first account exists); a declared
    ``login_check`` (autobrr) must then be on too. A ``login_policy`` app keeps its single login check. One probe per
    run, no in-probe retry: anything but "on" leaves the app where it is and the row retries on the next schedule.
    """
    probes: list[tuple[str, str]] = []
    if m.install_auth is not None:
        probes.append(("setup check", login_guard.setup_state(ctx, app_id, record=False)))
        if m.login_check is not None:
            probes.append(("login check", login_guard.login_state(ctx, app_id, record=False)))
    else:
        probes.append(("login check", login_guard.login_state(ctx, app_id, record=False)))
    for label, state in probes:
        if state == "deferred":
            return f"{label} deferred on its v1 image", None
        if state != "on":
            return None, f"{label}: {state}"
    return None, None


def _process(ctx: JobContext, app_id: str) -> None:
    """Verify one staged app's own login and switch it when it works; one app never stops the rest."""
    rt = ctx.runtime
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        return
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        return
    if not m.staged_signin or m.sso_mode is None:
        return
    enroll(rt, m, rec)
    row = rows(rt).get(app_id)
    if row is None or row["state"] not in RETRY:
        return
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        return
    if rec.auth_mode not in m.sso_modes:
        _set(rt, app_id, KEPT, f"stored mode {rec.auth_mode!r} left alone")
        return
    if _busy(rt, app_id, ctx.job_id):
        return  # the install/redeploy that will call us again owns it
    if not _running(rt, app_id):
        _set(rt, app_id, PENDING, "not running")
        return
    pending, detail = _verify(ctx, m, app_id)
    if pending is not None:
        _set(rt, app_id, PENDING, pending)
        return
    if detail is not None:
        _set(rt, app_id, UNCONFIRMED, detail)
        ctx.log(f"{app_id}: its own login is not confirmed ({detail}); the Stackhull sign-in stays on")
        return
    reason = "setup finished" if m.install_auth is not None else "own login verified"
    def switch() -> None:
        now = records.get_app(rt.db, app_id)  # the probe ran unlocked: the operator may have switched it meanwhile
        if now is None or not now.installed or now.auth_mode not in m.sso_modes:
            return
        stored = now.auth_mode  # name the actual stored SSO variant in the activity row and the log
        try:
            edge.set_app_edge(ctx, app_id, auth="app")
        except Exception as exc:  # one app never stops the rest; it stays where it is and retries
            _set(rt, app_id, UNCONFIRMED, f"the switch failed: {type(exc).__name__}")
            ctx.log(f"{app_id}: the switch to its own login failed: {type(exc).__name__}")
            return
        activity.record(rt.db, actor="system", action="app.auth_mode", target=app_id,
                        detail={"from": stored, "to": "app", "reason": reason})  # fmt: skip
        events.emit("app_login_ready", app=app_id)
        _set(rt, app_id, SWITCHED, reason)
        ctx.log(f"{app_id}: its own login works, so it moved from {stored} to app")

    # the edge change's own lock set: settling an earlier unfinished change can redeploy and rewrite watcher tiles
    ok, _ = ctx.run_locked(lambda: edge.change_locks(rt, app_id), switch, label=f"{app_id} login policy")
    if not ok:  # the row keeps its retry state, so the next run tries again
        ctx.log(f"{app_id}: the lock set kept changing; the switch waits for the next run")


def run_policy(ctx: JobContext, app_id: str | None = None) -> None:
    """Judge every installed policy app that still has a first row to reach, or just ``app_id``."""
    ids = [app_id] if app_id else records.installed_apps(ctx.runtime.db)
    for one in ids:
        try:
            _process(ctx, one)
        except Exception as exc:  # one app's failure never stops the rest
            ctx.log(f"{one}: login policy failed: {type(exc).__name__}")


def _after_install(rt: Any) -> Any:
    """Judge an app right after an install or redeploy that succeeded (a no-op for final rows)."""

    def listener(event: JobEvent) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        job = rt.runner.get(event.job_id)
        if job.kind in ("app.install", "app.redeploy") and job.app_id:
            rt.runner.submit(KIND, {"app": job.app_id}, actor="system")

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: enroll every installed policy app and judge the ones the upgrade has not reached yet."""
    rt.runner.add_listener(_after_install(rt))
    rt.runner.submit(KIND, {}, actor="system")


def _needed(rt: Any) -> bool:
    """Return whether any installed app still has work: a policy app with no row yet or a row to retry.

    ``_process`` returns without a write for every other app (not a policy app, no ``sso_mode``, a final row).
    """
    done = rows(rt)
    for app_id in records.installed_apps(rt.db):
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        if m.staged_signin and m.sso_mode is not None and (app_id not in done or done[app_id]["state"] in RETRY):
            return True
    return False


def _submit_if_needed(rt: Any) -> int | None:
    """Submit the job unless it is provably a no-op (WP-313): no job when no app has work. A failing check submits."""
    try:
        if not _needed(rt):
            return None
    except Exception:  # when unsure, run the job
        log.debug("login policy precheck failed; submitting", exc_info=True)
    return rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """Every 15 minutes: retry the rows that are still ``pending`` or ``unconfirmed``."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S), _submit_if_needed)


def check_policy(ctx: CheckContext) -> CheckResult:
    """``auth.login_policy``: an app whose own login Stackhull could not confirm still sits behind the Stackhull sign-in."""
    if ctx.db is None:
        return CheckResult(CHECK, "ok", "no app is waiting for its own login to be confirmed")
    installed = set(records.installed_apps(ctx.db))
    found = sorted(a for a, r in rows_of(ctx.db).items() if r["state"] == UNCONFIRMED and a in installed)
    data = {"unconfirmed": found}
    if not found:
        return CheckResult(CHECK, "ok", "every app with its own login is confirmed or not judged yet", data=data)
    names = ", ".join(found)
    return CheckResult(
        CHECK, "warn", f"{names}: Stackhull could not confirm the app's own login, so the Stackhull sign-in stays on",
        "finish the app's login setup (its admin, password or first key), then it moves on the next check; "
        "turn the Stackhull sign-in off by hand in the app's Login switch once the login works", data,
    )  # fmt: skip


def check_lan_without_login(ctx: CheckContext) -> CheckResult:
    """``edge.lan_without_login``: an installed app with no login of its own on a LAN port (WP-261i, grandfather)."""
    if ctx.db is None or ctx.registry is None:
        return CheckResult(LAN_CHECK, "ok", "no app without a login of its own is on a LAN port")
    found = []
    for app in records.installed_apps(ctx.db):
        rec = records.get_app(ctx.db, app)
        try:
            m = ctx.registry.get(app)
        except RegistryError:  # a removed custom app: nothing to warn about
            continue
        if rec is not None and rec.exposure == "lan" and not m.own_login and m.http_port:
            found.append((app, m.name))
    data = {"apps": [app for app, _ in found]}
    if not found:
        return CheckResult(LAN_CHECK, "ok", "no app without a login of its own is on a LAN port", data=data)
    summary = " ".join(
        f"{name} is on a LAN port, which skips Stackhull sign-in: move it to your domain (App → Settings → Address)."
        for _, name in found
    )
    return CheckResult(LAN_CHECK, "warn", summary,
                       "the port keeps working until you move it; nothing is moved automatically", data)  # fmt: skip


register_kind(KIND, lambda ctx, p: run_policy(ctx, p.get("app")), locks=lambda p, rt: [])
register_check(CHECK, check_policy, order=62, phases=["doctor"])
register_check(LAN_CHECK, check_lan_without_login, order=62, phases=["doctor"])
