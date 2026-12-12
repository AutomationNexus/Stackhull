"""``migrate`` routes: the dry-run and v1 detection, and apply, rollback, finalize and status.

The three that change the host need recent re-auth and the typed phrase, are tagged sensitive and
answer 202 with a job id; the CLI reaches them with the local token.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.core.jobs import JobConflict
from stackhull.migrate import apply as migrate_apply  # noqa: F401 - registers migrate.apply
from stackhull.migrate import finalize, rollback, status as migrate_status
from stackhull.migrate import jobs as migrate_jobs
from stackhull.migrate import reports
from stackhull.migrate.ledger import Ledger, used_report_ids
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps.s00_preconditions import Refused, confirm
from stackhull.migrate.v1_reader import detect_v1, retired_v1_at

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class DryRunReportOut(BaseModel):
    """A stored dry-run report; sections and plan keep their own shapes."""

    id: str
    generated_at: str
    v1_version: str | None
    plan_hash: str
    stored: bool
    report_version: int
    snapshot_estimate_bytes: int
    snapshot_estimate_overestimate: bool
    blockers: list[dict[str, Any]]
    reminders: list[dict[str, Any]]
    sections: list[dict[str, Any]]
    plan: dict[str, Any]


class V1Detected(BaseModel):
    """What the detector found; the other fields are empty when nothing was.

    ``retired`` is true when the only v1 trace is the leftover state dir of a finalized migration: then
    ``detected`` is false and nothing is offered to import.
    """

    detected: bool
    retired: bool = False
    version: str | None = None
    units: list[dict[str, str]] = []
    install_layout: dict[str, Any] = {}


@router.post("/migrate/dry-run", response_model=JobAccepted, status_code=202)
def start_dry_run(rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the dry-run job; a second one while it is queued or running is a 409, as is a retired v1."""
    try:
        migrate_apply.refuse_retired(rt, Ledger.newest(rt.paths.root), migrate_jobs.make_host_env())
    except migrate_apply.ApplyRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    try:
        job_id = rt.runner.submit("migrate.dryrun", {}, actor="operator")
    except JobConflict:
        raise ApiError(ErrorCode.DRYRUN_RUNNING, "a dry-run is already queued or running") from None
    return accepted(response, job_id)


@router.get("/migrate/dry-run/latest", response_model=DryRunReportOut)
def latest(rt: Runtime) -> dict[str, Any]:
    """Return the newest stored report."""
    report = reports.latest_report(rt.db)
    if report is None:
        raise ApiError(ErrorCode.NOT_FOUND, "no dry-run report has been stored")
    return report


@router.get("/migrate/dry-run/{report_id}", response_model=DryRunReportOut)
def get_one(report_id: str, rt: Runtime) -> dict[str, Any]:
    """Return one stored report."""
    report = reports.get_report(rt.db, report_id)
    if report is None:
        raise ApiError(ErrorCode.NOT_FOUND, "unknown dry-run report")
    return report


@router.get("/migrate/v1", response_model=V1Detected)
def v1(rt: Runtime) -> dict[str, Any]:
    """Return what ``detect_v1`` finds; a finalized migration's leftover state dir is ``retired``, not detected."""
    env = migrate_jobs.make_host_env()
    found = detect_v1(ReadOnlyDocker(rt.docker), env)
    if found is None:
        return {"detected": False, "retired": False}
    if retired_v1_at(found, env, rt.paths.root) is not None:
        return {"detected": False, "retired": True}
    return {"detected": True, "version": found.version, "units": found.units,
            "install_layout": found.install_layout}  # fmt: skip


class ConfirmBody(BaseModel):
    """The typed phrase (``--confirm`` on the CLI); the route that needs it names it in its 422."""

    model_config = ConfigDict(extra="forbid")
    confirm: str


class ApplyBody(ConfirmBody):
    """Apply the newest stored dry-run report, or ``report_id``."""

    report_id: str | None = None


class FinalizeBody(ConfirmBody):
    """``move_panel_port`` writes ``port = 8800`` to ``cs.toml`` (a manager restart is still needed)."""

    move_panel_port: bool = False


class RollbackWindow(BaseModel):
    """Day ``days_since`` of ``recommended_days``; ``overdue`` only nags, nothing acts by itself."""

    applied_at: str
    days_since: int
    recommended_days: int
    overdue: bool


class MigrationStatus(BaseModel):
    """The ledger as names, states, timings and counts (no values); ``state`` is ``none`` before any run."""

    state: str
    operator_precondition: list[str]
    run_id: str | None = None
    report_id: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    applied_at: str | None = None
    steps: list[dict[str, Any]] = []
    apps: list[dict[str, Any]] = []
    checklist: list[str] = []
    ownership: dict[str, Any] = {}
    edge_downtime_s: float | None = None
    kept_data: dict[str, Any] | None = None
    rollback: dict[str, Any] | None = None
    error: str | None = None
    window: RollbackWindow | None = None


_REFUSED = {"auth": ErrorCode.REAUTH_REQUIRED, "phrase": ErrorCode.VALIDATION_ERROR,
            "yes_refused": ErrorCode.VALIDATION_ERROR, "no_report": ErrorCode.NOT_FOUND}  # fmt: skip
_SENSITIVE = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True},
              "response_model": JobAccepted, "status_code": 202}  # fmt: skip


def _submit(rt: Any, response: Response, kind: str, params: dict[str, Any]) -> dict[str, int]:
    if rollback.busy(rt):
        raise ApiError(ErrorCode.MIGRATION_RUNNING, "a migration job is queued or running")
    try:
        return accepted(response, rt.runner.submit(kind, params, actor="operator"))
    except JobConflict:
        raise ApiError(ErrorCode.MIGRATION_RUNNING, "a migration job is queued or running") from None


def _phrase(body: ConfirmBody, phrase: str) -> None:
    if body.confirm.strip() != phrase:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"type the phrase: {phrase}")


def _state(rt: Any, allowed: tuple[str, ...], what: str) -> None:
    led = Ledger.newest(rt.paths.root)
    if led is None:
        raise ApiError(ErrorCode.NOT_FOUND, "there is no migration run")
    if led.state not in allowed:
        raise ApiError(ErrorCode.CONFLICT, f"the migration is {led.state}; {what}")


@router.post("/migrate/apply", **_SENSITIVE)
def apply_migration(body: ApplyBody, rt: Runtime, response: Response, request: Request) -> dict[str, int]:
    """Check the phrase and the stored report, then queue ``migrate.apply`` (resumes a stopped run)."""
    led = Ledger.newest(rt.paths.root)
    unfinished = led.data["report_id"] if led is not None and led.state in migrate_apply.UNFINISHED else None
    try:
        report = confirm(rt.db, admin=True, reauthed=True, phrase=body.confirm, report_id=body.report_id,
                         local_token=getattr(request.state, "principal", None) == "operator",
                         unfinished=unfinished, used=used_report_ids(rt.paths.root))  # fmt: skip
    except Refused as exc:
        raise ApiError(_REFUSED.get(exc.code, ErrorCode.CONFLICT), str(exc)) from None
    if led is not None and led.state == "applied":
        raise ApiError(ErrorCode.CONFLICT, "the migration is applied; roll back or finalize first")
    try:  # a finalized run plus a leftover-only v1: a fresh report must not start a second migration
        migrate_apply.refuse_retired(rt, led, migrate_jobs.make_host_env())
    except migrate_apply.ApplyRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    return _submit(rt, response, migrate_apply.KIND, {"report_id": report["id"]})


@router.post("/migrate/rollback", **_SENSITIVE)
def rollback_migration(body: ConfirmBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``migrate.rollback``: allowed while the run is ``stopped`` or ``applied``."""
    _phrase(body, rollback.PHRASE)
    _state(rt, (*rollback.ALLOWED, "running"), "there is nothing to roll back")  # running: an interrupted run
    return _submit(rt, response, rollback.KIND, {})


@router.post("/migrate/finalize", **_SENSITIVE)
def finalize_migration(body: FinalizeBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``migrate.finalize``: allowed only while the run is ``applied``."""
    _phrase(body, finalize.PHRASE)
    _state(rt, ("applied",), "only an applied migration can be finalized")
    return _submit(rt, response, finalize.KIND, {"move_panel_port": body.move_panel_port})


@router.get("/migrate/status", response_model=MigrationStatus)
def migration_status(rt: Runtime) -> dict[str, Any]:
    """Return the newest run's ledger view, the rollback window while applied, and the operator preconditions."""
    return migrate_status.status(rt)
