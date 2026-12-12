"""The login guard: an ``app``-mode app whose own login turned off goes back behind SSO (ADR-009, S23, R31)."""

from __future__ import annotations

import logging
import threading
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.jobs import JobContext, JobEvent, register_kind
from stackhull.lifecycle import edge, records
from stackhull.lifecycle.health import _status_ok, container_name, http_get, running, v1_cutover
from stackhull.lifecycle.hookctx import run_phase
from stackhull.notify import events

log = logging.getLogger(__name__)

KIND = "auth.login_guard"
CHECK_KIND = "auth.login_check"
SETUP_CHECK_KIND = "auth.setup_check"
EVERY_S = 15 * 60
LAST: dict[str, str] = {}  # app id -> the latest answer ("on" | "off" | "unknown" | "deferred"), read by the doctor
SETUP_LAST: dict[str, str] = {}  # app id -> the latest setup answer; kept out of LAST so the login doctor stays about logins
# The policy rows a staged app is judged on; a row outside this set (``kept``) means the host's mode is the operator's.
ACTIVE_ROWS = ("pending", "unconfirmed", "switched")
DEFERRED = "login check after the upgrade off its v1 image"
_LOCK = threading.Lock()


def _probe(rt: Any, m: Any, spec: Any) -> str:
    """Return ``on``/``off``/``unknown`` for a declarative ``LoginCheck`` (setup and login share the shape)."""
    m = running(rt, m)  # a moved port on the shared VPN (ADR-077)
    got = (
        http_get(rt, container_name(m.id, "main"), m.http_port, spec.path, host=spec.host)
        if m.http_port else None
    )  # fmt: skip
    if got is None:
        return "unknown"
    status, headers = got
    if _status_ok(spec.expect, status):
        if spec.location and 300 <= status < 400:
            return "on" if spec.location in headers.get("location", "") else "unknown"
        return "on"
    return "off" if 200 <= status < 300 else "unknown"


def _declared(rt: Any, m: Any) -> str:
    """Return the answer of the app's declarative ``login_check``."""
    return _probe(rt, m, m.login_check)


def login_state(ctx: JobContext, app_id: str, *, record: bool = True) -> str:
    """Return ``on``, ``off`` or ``unknown`` for the app's own login; never raises.

    ``deferred`` while main runs its adopted v1 image with ``login_check`` in ``v1.cutover.skip_hooks`` (WP-116):
    the check is written for the new line, so nothing is judged (the guard acts on ``off`` only).
    ``record=False``: the login policy's probe behind the Stackhull sign-in (WP-261i), which must not feed this guard's
    doctor answer about a turned-off login.
    """
    state = "unknown"
    try:
        m = ctx.runtime.registry.get(app_id)
        if (cut := v1_cutover(ctx.runtime, m)) is not None and "login_check" in cut.skip_hooks:
            state = "deferred"
        elif m.login_check == "hook":
            res = run_phase(ctx, app_id, "login_check")
            state = res.value if res.ok and res.value in ("on", "off") else "unknown"
        elif m.login_check is not None:
            state = _declared(ctx.runtime, m)
    except Exception:
        log.warning("login check of %s failed", app_id, exc_info=True)
    if record:
        with _LOCK:
            LAST[app_id] = state
    return state


def setup_state(ctx: JobContext, app_id: str, *, record: bool = False) -> str:
    """Return ``on`` (setup finished, first account exists), ``off`` (setup still open) or ``unknown``.

    Mirrors ``login_state``: ``deferred`` while main runs its adopted v1 image with ``setup_check`` in
    ``v1.cutover.skip_hooks``. ``record=True`` stores the answer in ``SETUP_LAST`` for the manual-switch API; the
    login guard's own doctor (``LAST``) is never fed a setup answer.
    """
    state = "unknown"
    try:
        m = ctx.runtime.registry.get(app_id)
        if (cut := v1_cutover(ctx.runtime, m)) is not None and "setup_check" in cut.skip_hooks:
            state = "deferred"
        elif m.setup_check == "hook":
            res = run_phase(ctx, app_id, "setup_check")
            state = res.value if res.ok and res.value in ("on", "off") else "unknown"
        elif m.setup_check is not None:
            state = _probe(ctx.runtime, m, m.setup_check)
    except Exception:
        log.warning("setup check of %s failed", app_id, exc_info=True)
    if record:
        with _LOCK:
            SETUP_LAST[app_id] = state
    return state


def own_login_ready(ctx: JobContext, app_id: str) -> str:
    """Return whether the app's own login is ready to take over: setup first for a staged app, then its login check.

    A staged install (``install_auth``) has no login at all until its setup is finished, so its setup check decides;
    when it also declares a ``login_check`` (autobrr) that must be on too. Every other app answers with
    ``login_state`` as before, so an app outside the policy keeps its old behaviour.
    """
    try:
        m = ctx.runtime.registry.get(app_id)
    except RegistryError:
        return "unknown"
    if m.install_auth is None:
        return login_state(ctx, app_id)
    state = setup_state(ctx, app_id)
    if state != "on" or m.login_check is None:
        return state
    return login_state(ctx, app_id)


def _staged_row_active(rt: Any, app_id: str) -> bool:
    """Return whether the app has a policy row the staged-signin switch created (direct SQL: no import cycle)."""
    try:
        row = rt.db.connection().execute(
            "SELECT state FROM login_policy WHERE app_id = ?", (app_id,)).fetchone()
    except Exception:  # no answer is "not active": the guard stays inert
        return False
    return row is not None and row[0] in ACTIVE_ROWS


def _busy(rt: Any, app_id: str, own: int) -> bool:
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE app_id = ? AND id != ? AND status IN ('queued','running') LIMIT 1",
        (app_id, own)).fetchone() is not None  # fmt: skip


def _guard_one(ctx: JobContext, app_id: str) -> None:
    rt = ctx.runtime
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed or rec.auth_mode != "app":
        return
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        return
    if all(a == "app" for a in m.auth_allowed) or _busy(rt, app_id, ctx.job_id):
        return  # locked to [app]: there is nothing to go back to
    if m.install_auth is not None and not _staged_row_active(rt, app_id):
        # an installed host (or a fresh install before its policy runs) keeps the mode it was given: only a staged
        # switch's own row may be guarded, so upgrading never flips an app that already runs.
        return
    if own_login_ready(ctx, app_id) != "off":
        return
    target = m.auth.default if m.auth.default != "app" else (m.sso_mode or "sso")  # the app's one SSO mode (WP-244)
    def switch() -> bool:
        now = records.get_app(rt.db, app_id)  # the probe ran unlocked: the operator may have switched it meanwhile
        if now is None or not now.installed or now.auth_mode != "app":
            return False
        edge.set_app_edge(ctx, app_id, auth=target)
        return True

    # the edge change's own lock set: settling an earlier unfinished change can redeploy and rewrite watcher tiles
    ok, switched = ctx.run_locked(lambda: edge.change_locks(rt, app_id), switch, label=f"{app_id} login guard")
    if not ok:
        ctx.log(f"{app_id}: the lock set kept changing; the guard tries again on its next run")
        return
    if not switched:
        return
    activity.record(rt.db, actor="system", action="app.auth_mode", target=app_id,
                    detail={"from": "app", "to": target, "reason": "login_off"})  # fmt: skip
    events.emit("app_login_off", app=app_id)
    ctx.log(f"{app_id}: its own login is off, back to {target}")


def run_guard(ctx: JobContext, app_id: str | None = None) -> None:
    """Check every installed ``app``-mode app (or just ``app_id``); one failure never stops the rest."""
    for one in [app_id] if app_id else records.installed_apps(ctx.runtime.db):
        try:
            _guard_one(ctx, one)
        except Exception as exc:
            ctx.log(f"{one}: guard failed: {type(exc).__name__}")


def _after_install(rt: Any) -> Any:
    def listener(event: JobEvent) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        job = rt.runner.get(event.job_id)
        if job.kind in ("app.install", "app.redeploy") and job.app_id:
            rec = records.get_app(rt.db, job.app_id)
            if rec is not None and rec.auth_mode == "app":
                rt.runner.submit(KIND, {"app": job.app_id}, actor="system")

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: check an app right after it was installed or redeployed in ``app`` mode."""
    rt.runner.add_listener(_after_install(rt))


def _needed(rt: Any) -> bool:
    """Return whether any installed app is in ``app`` mode: ``_guard_one`` returns at once for every other app."""
    return rt.db.connection().execute(
        "SELECT 1 FROM apps WHERE installed = 1 AND auth_mode = 'app' LIMIT 1").fetchone() is not None


def _submit_if_needed(rt: Any) -> int | None:
    """Submit the job unless it is provably a no-op (WP-313): no job when no app is in ``app`` mode. A failing check submits."""
    try:
        if not _needed(rt):
            return None
    except Exception:  # when unsure, run the job
        log.debug("login guard precheck failed; submitting", exc_info=True)
    return rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """Every 15 minutes."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S), _submit_if_needed)


def check_login(ctx: CheckContext) -> CheckResult:
    """``edge.app_login_off``: the latest guard answers (an app never checked yet is not listed)."""
    with _LOCK:
        seen = dict(LAST)
    shown = set(records.installed_apps(ctx.db)) if ctx.db is not None else set(seen)
    off = sorted(a for a, s in seen.items() if s == "off" and a in shown)
    unknown = sorted(a for a, s in seen.items() if s == "unknown" and a in shown)
    deferred = sorted(a for a, s in seen.items() if s == "deferred" and a in shown)
    data = {"off": off, "unknown": unknown, **({"deferred": deferred} if deferred else {})}
    if off:
        return CheckResult("edge.app_login_off", "fail", f"{', '.join(off)}: the app's own login is off.",
                           "Turn the login on in the app, or require the Stackhull login for it.", data)
    if unknown:
        return CheckResult("edge.app_login_off", "warn",
                           f"{', '.join(unknown)}: the app's own login could not be checked.", None, data)
    note = f"; {', '.join(deferred)}: {DEFERRED}" if deferred else ""
    return CheckResult("edge.app_login_off", "ok", "no app has its own login turned off" + note, data=data)


register_kind(KIND, lambda ctx, p: run_guard(ctx, p.get("app")), locks=lambda p, rt: [])
register_kind(CHECK_KIND, lambda ctx, p: login_state(ctx, p["app"]), locks=lambda p, rt: [])
register_kind(SETUP_CHECK_KIND, lambda ctx, p: setup_state(ctx, p["app"], record=True), locks=lambda p, rt: [])
register_check("edge.app_login_off", check_login, order=61, phases=["doctor"])
