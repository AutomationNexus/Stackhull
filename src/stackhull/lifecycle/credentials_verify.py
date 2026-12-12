"""Check stored credentials against the running apps (WP-192): one login per secret, the truth recorded.

An app's ``verify_credentials`` hook (check mode: read-only, HTTP capped at ``VERIFY_HTTP_TIMEOUT``) returns
``{secret_name: Verdict}``. ``accepted``/``rejected`` set ``in_use`` both ways and stamp ``verified_at``
(``SecretStore.verified``); ``unknown`` leaves the row as it was. Every verdict writes a ``secret.verified``
activity row and a job log line with the name, verdict, HTTP status class and reason keyword only.

An app is not checked while a migration runs, while it is still on its v1 image or while another of its jobs
is queued or running: those skips are a job log line only, never an activity row (the activity log is
append-only, so a daily skip would only add noise) and never touch the stored row.

A refusal is never repeated automatically: while the newest check of the stored value (``last_checks``) is
``rejected``, an automatic run (post-deploy, daily) sends no request for the app at all, so a drifted value
cannot pile up failed logins against an app's ban counter. A manual check (``manual``: the panel's Check,
``cs credentials verify``) makes one fresh attempt; a new value (rotated or entered) clears the block.

The job takes no locks and is never part of a deploy: it runs on demand, after every successful
install/redeploy/start/restart/rotation of an app that has a verifier, and once a day. An automatic run that
finds a stored value refused sends one ``credential_rejected`` notification (#31); the refusal block above keeps
the next daily run from repeating it, and a manual check (the operator is watching) sends none.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.jobs import JobCancelled, JobContext, JobEvent, register_kind
from stackhull.lifecycle import records
from stackhull.lifecycle.health import on_v1_image
from stackhull.lifecycle.hookctx import loader_for, run_phase
from stackhull.lifecycle.hooks import VERDICTS, HookLoadError, Verdict
from stackhull.notify import events

log = logging.getLogger(__name__)

KIND = "credentials.verify"
PHASE = "verify_credentials"
ACTION = "secret.verified"
TRIGGERS = ("app.install", "app.redeploy", "app.start", "app.restart", "secret.rotate")  # #31: a rotated value too
DAILY_AT = "05:20"
_REASON = re.compile(r"^[a-z0-9][a-z0-9 ._/-]{0,47}$")


def has_verifier(rt: Any, app_id: str) -> bool:
    """Say whether the app ships a ``verify_credentials`` hook; a hook that fails to load has none."""
    try:
        return loader_for(rt.registry).function(app_id, PHASE) is not None
    except (HookLoadError, RegistryError):
        return False
    except Exception:
        log.warning("hooks of %s failed to load", app_id, exc_info=True)
        return False


def status_class(status: Any) -> str | None:
    """``401`` -> ``4xx``; anything that is not an HTTP status -> None."""
    return f"{status // 100}xx" if isinstance(status, int) and 100 <= status < 600 else None


def _clean(v: Verdict) -> tuple[str, str, str | None]:
    reason = v.reason if isinstance(v.reason, str) and _REASON.match(v.reason) else "unexpected reply"
    return v.state, reason, status_class(v.status)


_MIGRATING = ("SELECT 1 FROM jobs WHERE kind LIKE 'migrate.%' AND kind != 'migrate.dryrun' "
              "AND status IN ('queued','running') LIMIT 1")  # fmt: skip
# Any other job of the app answers nothing reliable. ``links.sync`` is left out here and waited for below: a stored
# value and a rotation queue it just before the check, and it usually finishes in seconds (#31).
_BUSY = "SELECT 1 FROM jobs WHERE app_id = ? AND kind != 'links.sync' AND status IN ('queued','running') LIMIT 1"
LINK_WAIT_S = 120.0  # #31: the bound a check waits for the app's links.sync before it gives up
_LINK_POLL_S = 0.5


def _wait_links(ctx: Any, rt: Any, app_id: str) -> bool:
    """Wait, bounded, while a ``links.sync`` of the app is queued or running; False when one is still pending (#31).

    A sync can restart the app (a consumer whose files changed, or a provider whose ``configure`` hook cycles it), so
    a login sent beside it answers nothing. It runs in the low lane while this job holds one worker: the other
    general worker still takes it, and the bound keeps a check from parking a worker behind a long sync.
    """
    from stackhull.links import reconcile  # inside: links imports lifecycle

    deadline, announced = time.monotonic() + LINK_WAIT_S, False
    while reconcile.pending_for(rt, app_id):
        if time.monotonic() >= deadline:
            return False
        if not announced:
            ctx.log(f"{app_id}: waiting for its links.sync to finish before the check")
            announced = True
        ctx.check_cancel()
        time.sleep(_LINK_POLL_S)
    return True


def _skip_now(rt: Any, m: Any) -> str | None:
    """Return why the app cannot be checked at all right now (a reason keyword), or None.

    A migration in flight moves apps under the check; a v1 image still runs v1's own logins; a lifecycle job of the
    app (a deploy) answers nothing reliable. A ``links.sync`` is only waited for (``_wait_links``), and only once
    the app has passed the other checks and is not held after a refusal.
    """
    from stackhull.migrate.ledger import is_running  # inside: migrate imports lifecycle

    conn = rt.db.connection()
    if is_running(rt.paths.root) or conn.execute(_MIGRATING).fetchone() is not None:
        return "migration running"
    if on_v1_image(rt, m):
        return "app on v1 image"
    if conn.execute(_BUSY, (m.id,)).fetchone() is not None:
        return "app busy"
    return None


def _unknown(before: dict[str, Any], why: str) -> list[dict[str, Any]]:
    return [{"name": n, "verdict": "unknown", "reason": why, "status": None} for n, meta in before.items() if meta]


def _record(ctx: JobContext, app_id: str, name: str, state: str, reason: str, cls: str | None) -> dict[str, Any]:
    row = {"name": name, "verdict": state, "reason": reason, "status": cls}
    activity.record(ctx.runtime.db, actor="system", action=ACTION, target=app_id, detail={**row, "job_id": ctx.job_id})
    ctx.log(f"{app_id} {name}: {state} ({cls or '-'}, {reason})")
    return row


BLOCKED = "held after a refusal"  # the other names of an app not run because one value was refused


def verify_app(ctx: JobContext, app_id: str, *, manual: bool = False) -> list[dict[str, Any]]:
    """Run one app's verifier and record its verdicts; never raises. Returns the recorded rows.

    Without ``manual``, an app with a stored value whose newest check is ``rejected`` is not run (no request).
    """
    rt = ctx.runtime
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed or not has_verifier(rt, app_id):
        return []
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        return []
    names = [s.name for s in m.secrets if s.kind != "derived"]
    before = {n: rt.secrets.meta(f"{app_id}.{n}") for n in names}
    if (why := _skip_now(rt, m)) is not None:  # no new information: a log line, no activity row
        ctx.log(f"{app_id}: not checked ({why})")
        return _unknown(before, why)
    if not manual:
        last = last_checks(rt.db, app_id)
        refused = sorted(n for n, meta in before.items() if meta and last.get(n, {}).get("verdict") == "rejected")
        if refused:  # one login of the app may carry several values: none is sent, nothing new is recorded
            for n in refused:
                ctx.log(f"{app_id} {n}: skipped: already rejected, rotate or re-check after fixing")
            return [{"name": n, "verdict": "rejected" if n in refused else "unknown",
                     "reason": last[n].get("reason") if n in refused else BLOCKED,
                     "status": last[n].get("status") if n in refused else None}
                    for n, meta in before.items() if meta]  # fmt: skip
    if not _wait_links(ctx, rt, app_id):  # an app held after a refusal never gets here: it sends no login anyway
        ctx.log(f"{app_id}: not checked (app busy)")
        return _unknown(before, "app busy")
    res = run_phase(ctx, app_id, PHASE)
    if not res.ok or not isinstance(res.value, dict):
        reason = "check timed out" if res.status == "timeout" else "check failed"
        return [_record(ctx, app_id, n, "unknown", reason, None) for n, meta in before.items() if meta]
    rows = []
    for name, verdict in res.value.items():
        if name not in before or not isinstance(verdict, Verdict) or verdict.state not in VERDICTS:
            ctx.log(f"{app_id}: verifier answered an undeclared name or a bad verdict; ignored")
            continue
        state, reason, cls = _clean(verdict)
        meta = before[name]
        if meta is None:
            state, reason = "unknown", "not stored"
        elif state != "unknown" and not rt.secrets.verified(f"{app_id}.{name}", state == "accepted",
                                                             if_rotated_at=meta.rotated_at):  # fmt: skip
            state, reason = "unknown", "value changed meanwhile"
        rows.append(_record(ctx, app_id, name, state, reason, cls))
        if state == "rejected" and not manual:  # #31: an automatic check found a stored value that stopped working
            events.emit("credential_rejected", app=app_id, name=name, status=cls)
    return rows


def run_verify(ctx: JobContext, app_id: str | None = None, *, manual: bool = False) -> list[dict[str, Any]]:
    """Verify one app or every installed app that has a verifier; one failure never stops the rest."""
    out = []
    for one in [app_id] if app_id else records.installed_apps(ctx.runtime.db):
        try:
            out += [{"app": one, **r} for r in verify_app(ctx, one, manual=manual)]
        except JobCancelled:  # a cancel of the run must not read as one more app's failure
            raise
        except Exception as exc:
            ctx.log(f"{one}: verify failed: {type(exc).__name__}")
    if not out:
        ctx.log("no stored credential to check" if app_id is None else f"{app_id}: nothing to check")
    return out


def _queued(rt: Any, app_id: str | None, manual: bool) -> int | None:
    for job_id, params in rt.db.connection().execute(
        "SELECT id, params_json FROM jobs WHERE kind = ? AND status = 'queued' ORDER BY id", (KIND,)
    ).fetchall():  # fmt: skip
        try:
            doc = json.loads(params or "{}")
            got, forced = doc.get("app"), bool(doc.get("manual"))
        except (ValueError, AttributeError):
            continue
        if got in (None, app_id) and (forced or not manual):  # a queued all-apps run covers this app too
            return int(job_id)
    return None


def request(rt: Any, app_id: str | None, *, actor: str, manual: bool = False) -> int:
    """Queue a verify of ``app_id`` (None: all apps) unless an equal or wider one is queued; returns the job id.

    A queued equal or wider run is reused: its id is returned and nothing new is queued. A ``manual`` request
    (one fresh attempt even after a refusal) reuses only a queued manual run.
    """
    if (queued := _queued(rt, app_id, manual)) is not None:
        return queued
    params: dict[str, Any] = {"app": app_id} if app_id else {}
    return rt.runner.submit(KIND, {**params, "manual": True} if manual else params, actor=actor)


def _with_requires(rt: Any, job_id: int) -> bool:
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    try:
        return bool(row and json.loads(row[0] or "{}").get("with_requires"))
    except (ValueError, AttributeError):
        return False


def _after_deploy(rt: Any) -> Any:
    def listener(event: JobEvent) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        try:
            job = rt.runner.get(event.job_id)
            if job.kind not in TRIGGERS or not job.app_id:
                return
            if job.kind == "app.install" and _with_requires(rt, event.job_id):
                request(rt, None, actor="system")  # its requires were installed too: check every app
            elif has_verifier(rt, job.app_id):
                request(rt, job.app_id, actor="system")
        except Exception:  # a listener never breaks the job that finished
            log.warning("credentials verify after job %s not queued", event.job_id, exc_info=True)

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: check an app's stored credentials after every successful install/redeploy/start/restart."""
    rt.runner.add_listener(_after_deploy(rt))


def register_schedule(scheduler: Any) -> None:
    """Once a day."""
    from stackhull.core.scheduler import Daily

    scheduler.register(KIND, Daily(DAILY_AT, jitter=600), lambda rt: request(rt, None, actor="scheduler"))


def last_checks(db: Any, app_id: str) -> dict[str, dict[str, Any]]:
    """Return the latest ``secret.verified`` row per secret of ``app_id``: ``{name: {verdict, reason, status, ts}}``.

    A row older than the stored value (its ``rotated_at``, else ``created_at``) judged an earlier value: dropped.
    """
    stamps = {str(n).partition(".")[2]: str(r or c or "") for n, c, r in db.connection().execute(
        "SELECT name, created_at, rotated_at FROM secrets_index WHERE substr(name, 1, ?) = ?",
        (len(app_id) + 1, f"{app_id}."))}  # fmt: skip
    out: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for row in activity.list_recent(db, 200, action=ACTION, target=app_id):
        name = row.detail.get("name") if isinstance(row.detail, dict) else None
        if not isinstance(name, str) or name in seen:
            continue
        seen.add(name)  # only the newest row counts, even when it is stale
        if str(row.ts) >= stamps.get(name, ""):
            out[name] = {"verdict": row.detail.get("verdict"), "reason": row.detail.get("reason"),
                         "status": row.detail.get("status"), "job_id": row.detail.get("job_id"),
                         "ts": row.ts}  # fmt: skip
    return out


register_kind(KIND, lambda ctx, p: run_verify(ctx, p.get("app"), manual=bool(p.get("manual"))),
              locks=lambda p, rt: [])
