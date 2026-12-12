"""The install plan: the order runs here, not in the browser.

``start`` resolves the order exactly as the review step showed it (``lifecycle/order.py``: each
selected app's missing ``requires`` first, then the app, first occurrence wins), stores it and
submits one normal ``app.install`` job at a time. The runner listener advances the plan when the
row's own job ends; a failure stops it until the operator retries or skips. A restart marks the
running row failed and resubmits nothing.

One plan per host, whoever started it: the plan's ``source`` is ``setup`` (the wizard) or
``stack:<id>`` (an "Install stack" batch, ``stack_order``). A live plan of either source blocks
a start of the other, and retry/skip from one source never moves the other's plan.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.apps.switch import group_conflict
from stackhull.core import activity
from stackhull.core.db import Database, now_iso
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import exposure_default, records
from stackhull.lifecycle.install import kernel_modules_message, missing_kernel_modules
from stackhull.lifecycle.order import cascade_order, install_plan

log = logging.getLogger(__name__)

KIND = "app.install"
SETUP = "setup"  # the wizard's plan
STACK_PREFIX = "stack:"  # an "Install stack" plan is ``stack:<id>``; ``is_live``/``retry``/``skip`` take the bare prefix too
PENDING, RUNNING, SUCCEEDED, FAILED, SKIPPED = (
    "pending", "running", "succeeded", "failed", "skipped",
)
# The plan can still move: a row is running, pending, or failed and waits for retry/skip.
LIVE = (PENDING, RUNNING, FAILED)
ENDED = ("succeeded", "failed", "cancelled", "interrupted")  # a job's finished statuses
RESTARTED = "the manager restarted"

# Every plan transition takes this one lock, so a duplicate status event or a retry racing the
# listener cannot submit an app twice; each row update is conditional on its status as well.
_LOCK = threading.Lock()


class PlanConflict(RuntimeError):
    """The plan refuses the action: a live plan on ``start``, or no failed row to retry/skip."""


class UnknownApp(ValueError):
    """An app id the catalog does not have (the route answers 422)."""


class ModulesMissing(ValueError):
    """An app in the order needs a kernel module that is not loaded (the route answers 422)."""

    def __init__(self, missing: Sequence[tuple[str, str]]):
        super().__init__(kernel_modules_message(missing))
        self.missing = list(missing)


class NeedsDomain(ValueError):
    """An app of the plan cannot be installed until the host has a domain (the route answers 422)."""

    def __init__(self, apps: Sequence[Any]):
        super().__init__(exposure_default.plan_message(apps))
        self.apps = [m.id for m in apps]


@dataclass(frozen=True)
class Row:
    """One row of the plan."""

    position: int
    app: str
    status: str
    job_id: int | None
    error: str | None
    source: str = SETUP
    acknowledged: bool = False  # the operator accepted this app's risk when the plan started


_COLUMNS = "position, app, status, job_id, error, source, acknowledged"


def _row(r: Any) -> Row:
    return Row(r["position"], r["app"], r["status"], r["job_id"], r["error"], r["source"], bool(r["acknowledged"]))


def rows(db: Database) -> list[Row]:
    """Return the plan in order (empty before the first start)."""
    return [_row(r) for r in db.connection().execute(
        f"SELECT {_COLUMNS} FROM setup_install_plan ORDER BY position")]  # fmt: skip  # nosec B608


def stack_source(stack_id: str) -> str:
    """Return the ``source`` of the plan that installs stack ``stack_id``."""
    return f"{STACK_PREFIX}{stack_id}"


def _matches(have: str, want: str) -> bool:
    """Return True when a plan of source ``have`` is the ``want`` one (``stack:`` alone means any stack's)."""
    return have.startswith(STACK_PREFIX) if want == STACK_PREFIX else have == want


def _owner(source: str) -> str:
    return "the setup wizard" if source == SETUP else f"the {source.removeprefix(STACK_PREFIX)} stack install"


def current_source(db: Database) -> str | None:
    """Return the stored plan's source (``None`` when there is no plan)."""
    r = db.connection().execute("SELECT source FROM setup_install_plan ORDER BY position LIMIT 1").fetchone()
    return None if r is None else r["source"]


def is_live(db: Database, source: str | None = None) -> bool:
    """Report whether the plan can still move: a pending, running or failed row.

    ``source=None`` asks about any plan. A value matches that source exactly, or any stack's plan for ``"stack:"``.
    """
    live = db.connection().execute(
        "SELECT source FROM setup_install_plan WHERE status IN ('pending','running','failed') LIMIT 1"
    ).fetchone()
    return live is not None and (source is None or _matches(live["source"], source))


def plan(rt: Any) -> dict[str, Any]:
    """Return the rows, the job the page follows (the running row's, else the failed row's) and the plan's source."""
    found = rows(rt.db)
    return {"rows": [{"position": r.position, "app": r.app, "status": r.status,
                      "job_id": r.job_id, "error": r.error} for r in found],
            "job_id": _current(found), "source": found[0].source if found else None}  # fmt: skip


def _current(found: Sequence[Row]) -> int | None:
    for status in (RUNNING, FAILED):
        for row in found:
            if row.status == status and row.job_id is not None:
                return row.job_id
    return None


def _first(db: Database, status: str) -> Row | None:
    r = db.connection().execute(
        f"SELECT {_COLUMNS} FROM setup_install_plan "
        "WHERE status = ? ORDER BY position LIMIT 1", (status,)).fetchone()  # fmt: skip  # nosec B608
    return None if r is None else _row(r)


def _for_job(db: Database, job_id: int) -> Row | None:
    r = db.connection().execute(
        f"SELECT {_COLUMNS} FROM setup_install_plan "
        "WHERE job_id = ?", (job_id,)).fetchone()  # fmt: skip  # nosec B608
    return None if r is None else _row(r)


def resolved_order(rt: Any, apps: Iterable[str]) -> list[str]:
    """Return the review step's order: each app's plan, de-duplicated, first occurrence wins."""
    installed = records.installed_apps(rt.db)
    order: list[str] = []
    for app in apps:
        try:
            found = install_plan(rt.registry, app, installed)
        except RegistryError:
            raise UnknownApp(f"unknown app {app!r}") from None
        order.extend(x for x in found if x not in order)
    return order


def stack_order(rt: Any, apps: Iterable[str]) -> list[str]:
    """Return the order an "Install stack" batch runs in: providers first, then each app's missing ``requires``.

    The ticked apps that are already installed are dropped first (a stack install never redeploys one);
    ``cascade_order`` puts a provider before its consumer (it drops an optional edge that would close a cycle),
    and ``resolved_order`` over that sequence lands each app's missing ``requires`` before it.
    """
    installed = set(records.installed_apps(rt.db))
    return resolved_order(rt, cascade_order(rt.registry, [a for a in dict.fromkeys(apps) if a not in installed]))


# -- transitions (each public one takes _LOCK; the helpers assume it) ---------------------------


def start(rt: Any, apps: Sequence[str], *, source: str = SETUP, acknowledge: Iterable[str] = ()) -> int | None:
    """Store ``apps``' install order and submit the first install; a live plan of any source is a conflict.

    A kernel module the order needs and the host has not loaded refuses the whole batch before
    any row or job exists; the install job keeps its own check as the last line. So does an app
    that needs a domain on a host with none (``NeedsDomain``). The wizard
    (``source="setup"``) keeps the review step's order; a stack plan (``stack:<id>``) uses ``stack_order``.

    A new app that would land on a risky placement (``exposure_default.exposure_risks``: a LAN port, or a domain with
    no SSO in front) needs its id in ``acknowledge`` (``LanRiskUnacknowledged`` otherwise): the check
    runs over the whole order, so a ``requires`` app the caller did not tick is covered too. An acknowledgement for an
    app with no risk is ignored. The plan stores the acknowledged ids, so each job (a retry and a skip's next one too)
    carries them and enforces the same check (``install.require_risk_acknowledged``).
    """
    # an unknown app answers 422 before the plan is touched
    order = stack_order(rt, apps) if source.startswith(STACK_PREFIX) else resolved_order(rt, apps)
    installed = set(records.installed_apps(rt.db))  # an installed app's job only redeploys it
    with _LOCK:
        if is_live(rt.db):  # first: a second tab follows the live plan (the wizard's 409)
            raise PlanConflict("an install plan is already running")
        if missing := missing_kernel_modules(rt, [a for a in order if a not in installed]):
            raise ModulesMissing(missing)
        fresh = [rt.registry.get(a) for a in order if a not in installed]
        if need := [m for m in fresh if exposure_default.needs_domain(m, rt.settings)]:
            raise NeedsDomain(need)  # the plan stores no exposure: each install resolves it
        acknowledge = list(acknowledge)
        exposure_default.require_acknowledged(
            ((m, *exposure_default.placement(m, rt.settings, records.get_app(rt.db, m.id), None)) for m in fresh),
            acknowledge, settings=rt.settings)  # fmt: skip
        _write(rt.db, order, _refusals(rt, order, installed), source, acknowledge)
        return _next_locked(rt)


def _own_plan(db: Database, source: str | None) -> None:
    """Refuse (``PlanConflict``) when ``source`` is given and a live plan belongs to another source."""
    if source is not None and is_live(db) and not is_live(db, source):
        raise PlanConflict(f"the running install plan belongs to {_owner(current_source(db) or SETUP)}")


def retry(rt: Any, *, source: str | None = None) -> int | None:
    """Resubmit the failed app; ``PlanConflict`` when no row is failed or the live plan is another source's."""
    with _LOCK:
        _own_plan(rt.db, source)
        row = _first(rt.db, FAILED)
        if row is None:
            raise PlanConflict("no failed app to retry")
        return _submit_locked(rt, row)


def skip(rt: Any, *, source: str | None = None) -> int | None:
    """Mark the failed app skipped (one activity row names it) and continue with the next one.

    The activity action is ``setup.install.skip`` for the wizard's plan, ``stack.install.skip`` (with its
    ``source``) for a stack's.
    """
    with _LOCK:
        _own_plan(rt.db, source)
        row = _first(rt.db, FAILED)
        if row is None:
            raise PlanConflict("no failed app to skip")
        if not _skip(rt.db, row.position):
            raise PlanConflict("the plan moved")
        if row.source == SETUP:
            action, detail = "setup.install.skip", {"position": row.position}
        else:
            action, detail = "stack.install.skip", {"position": row.position, "source": row.source}
        activity.record(rt.db, actor="operator", action=action, target=row.app, detail=detail)
        return _next_locked(rt)


def _refusals(rt: Any, order: Sequence[str], installed: set[str]) -> dict[str, str]:
    """Return the apps an exclusive switch group refuses, each with its message; the rest proceed.

    A refused app is not counted as installed for the ones after it, so only the first of two rivals in the
    batch gets in.
    """
    refused: dict[str, str] = {}
    taking: list[str] = []
    for app in order:
        if app in installed:
            continue
        if clash := group_conflict(rt, app, taking):
            refused[app] = clash.message
        else:
            taking.append(app)
    return refused


def _write(db: Database, order: Sequence[str], refused: dict[str, str] | None = None, source: str = SETUP,
           acknowledge: Iterable[str] = ()) -> None:  # fmt: skip
    """Replace the plan with these apps, all pending (one plan per install: the table stays small).

    A refused app is stored skipped with its message, so the wizard shows why and the plan carries on.
    Every row carries the plan's ``source`` and whether its app was acknowledged (``acknowledge``).
    """
    now = now_iso()
    refused = refused or {}
    ok = set(acknowledge)
    with db.transaction() as conn:
        conn.execute("DELETE FROM setup_install_plan")
        conn.executemany(
            "INSERT INTO setup_install_plan(position, app, status, error, updated_at, source, acknowledged) "
            "VALUES (?,?,?,?,?,?,?)",
            [(i, app, SKIPPED if app in refused else PENDING, refused.get(app), now, source, int(app in ok))
             for i, app in enumerate(order)],
        )


def _claim(db: Database, row: Row) -> bool:
    """Take the row (its status -> running); only the caller that wins the conditional update runs it."""
    with db.transaction() as conn:
        cur = conn.execute(
            "UPDATE setup_install_plan SET status = ?, job_id = NULL, error = NULL, updated_at = ? "
            "WHERE position = ? AND status = ?",
            (RUNNING, now_iso(), row.position, row.status),
        )
    return cur.rowcount == 1


def _finish(db: Database, position: int, status: str, error: str | None) -> bool:
    """Move a running row to its end state; False when it was not running any more."""
    with db.transaction() as conn:
        cur = conn.execute(
            "UPDATE setup_install_plan SET status = ?, error = ?, updated_at = ? "
            "WHERE position = ? AND status = ?",
            (status, error, now_iso(), position, RUNNING),
        )
    return cur.rowcount == 1


def _skip(db: Database, position: int) -> bool:
    """Move the failed row to skipped; False when it was not failed any more."""
    with db.transaction() as conn:
        cur = conn.execute(
            "UPDATE setup_install_plan SET status = ?, job_id = NULL, error = NULL, updated_at = ? "
            "WHERE position = ? AND status = ?",
            (SKIPPED, now_iso(), position, FAILED),
        )
    return cur.rowcount == 1


def _submit_locked(rt: Any, row: Row) -> int:
    """Claim the row and queue its ``app.install`` job (call with ``_LOCK`` held)."""
    if not _claim(rt.db, row):
        raise PlanConflict("the plan moved")
    try:
        acknowledge = [r.app for r in rows(rt.db) if r.acknowledged]  # the whole plan's: a required app is covered too
        job_id = rt.runner.submit(KIND, {"app": row.app, "with_requires": True, "acknowledge": acknowledge},
                                  app_id=row.app, actor="operator")  # fmt: skip
    except Exception:
        _finish(rt.db, row.position, FAILED, "could not queue the install")
        raise
    with rt.db.transaction() as conn:
        conn.execute("UPDATE setup_install_plan SET job_id = ?, updated_at = ? WHERE position = ?",
                     (job_id, now_iso(), row.position))  # fmt: skip
    return job_id


def _next_locked(rt: Any) -> int | None:
    """Submit the first pending row (call with ``_LOCK`` held); ``None`` when the plan is complete."""
    row = _first(rt.db, PENDING)
    return None if row is None else _submit_locked(rt, row)


# -- the runner listener and the startup reconcile ---------------------------------------------


def on_event(rt: Any, event: JobEvent) -> None:
    """Advance the plan when the row's own job ends; never raises into the runner."""
    status = event.data.get("status")
    if event.type != "status" or status not in ENDED:
        return  # other jobs (dashboard installs, inline runs) share these listeners
    try:
        with _LOCK:
            _advance_locked(rt, event.job_id, status, event.data.get("error"))
    except Exception:  # the job already ended: log it and leave the row for the operator
        log.exception("the setup install plan did not advance after job %s", event.job_id)


def _advance_locked(rt: Any, job_id: int, status: str, error: str | None) -> None:
    row = _for_job(rt.db, job_id)
    if row is None or row.status != RUNNING:
        return  # not the plan's job, or the duplicate of an event already applied
    if status == SUCCEEDED:
        if _finish(rt.db, row.position, SUCCEEDED, None):
            _next_locked(rt)  # nothing advances past an interrupted event: those end failed
        return
    detail = error or (RESTARTED if status == "interrupted" else f"the job was {status}")
    _finish(rt.db, row.position, FAILED, detail)


def start_listener(rt: Any) -> None:
    """Register the listener at startup, then reconcile what the last run left behind.

    Runs after the runner's own recovery marked stale jobs ``interrupted``, so a running row's
    job is finished by now: a succeeded one advances like a normal success, anything else ends
    failed ("the manager restarted") and nothing is resubmitted after a restart.
    """
    rt.runner.add_listener(lambda event: on_event(rt, event))
    try:
        with _LOCK:
            _reconcile_locked(rt)
    except Exception:
        log.exception("the setup install plan did not reconcile at startup")


def _reconcile_locked(rt: Any) -> None:
    for row in rows(rt.db):
        if row.status != RUNNING:
            continue
        job = None
        if row.job_id is not None:
            try:
                job = rt.runner.get(row.job_id)
            except KeyError:
                job = None
        if job is not None and job.status not in ENDED:
            continue  # a live job still owns this row
        if job is not None and job.status == SUCCEEDED:
            if _finish(rt.db, row.position, SUCCEEDED, None):
                _next_locked(rt)
            continue
        _finish(rt.db, row.position, FAILED, (job.error if job is not None else None) or RESTARTED)
    # A transition cut in half leaves no running row and nothing failed: continue the plan there.
    if _first(rt.db, RUNNING) is None and _first(rt.db, FAILED) is None:
        _next_locked(rt)
