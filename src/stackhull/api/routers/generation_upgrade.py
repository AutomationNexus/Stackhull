"""``/api/apps/{app}/generation-upgrade``: the manual, one-way generation upgrade of any app with a provider.

``GET`` is the cheap state (the generation, the offered hop, what it keeps and loses, the newest run and its
rollback window): it never runs the preflight (no digest, no download). ``GET .../preflight`` is the full report
(the framework's checks and the provider's, no mutation). The three POSTs (upgrade, rollback, finalize) are
sensitive: a recent re-auth, and for the first two the typed phrase; each queues ``app.generation_upgrade``
(operator actor) and answers 202 with the job id. A refusal answers 409 with the refusal in the body.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.apps import generation_upgrade as gu
from stackhull.apps import generations
from stackhull.apps.generation_upgrade import job as gu_job
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.generation_upgrade import state
from stackhull.core.jobs import JobConflict
from stackhull.lifecycle import records

router = APIRouter(prefix="/api")
Runtime = Annotated[Any, Depends(get_runtime)]
SENSITIVE: dict[str, Any] = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True},
                             "response_model": JobAccepted, "status_code": 202}  # fmt: skip


class ConfirmBody(BaseModel):
    """The typed phrase (``--confirm`` on the CLI)."""

    model_config = ConfigDict(extra="forbid")
    confirm: str


class RefusalOut(BaseModel):
    """One failed preflight check and its fix."""

    code: str
    message: str
    fix: str


class HopOut(BaseModel):
    """The next hop a provider ships from the generation the app runs."""

    from_generation: int
    to_generation: int
    from_label: str
    to_label: str


class LastRun(BaseModel):
    """The newest run and everything that acts on it, all from the provider of THAT run's hop.

    It can differ from the offered hop (a done 0 -> 1 run next to an offered 1 -> 2): the rollback phrase and
    warning, and whether a rollback or a finalize applies, belong to the run, never to the offered hop.
    """

    id: int
    from_generation: int
    to_generation: int
    from_label: str
    to_label: str
    state: str
    phase: str
    finished_at: str | None = None
    finalized_at: str | None = None
    rollback_phrase: str
    rollback_warning: str
    rollback_available: bool
    finalize_available: bool
    window_remaining_seconds: int | None = None
    needs_finalize: bool


class GenerationUpgradeState(BaseModel):
    """The cheap state: the offered hop (top level) and the newest run (``last_run``) are separate."""

    app: str
    generation: int
    hop: HopOut | None = None  # the offered hop; keeps, loses and phrase come from its provider only
    keeps: list[str]
    loses: list[str]
    notes: list[str] = []
    notes_url: str = ""
    phrase: str | None = None
    last_run: LastRun | None = None
    running_job_id: int | None = None


class GenerationPreflight(BaseModel):
    """The full preflight: ``ok`` only without refusals, the sizes checked and the display facts."""

    ok: bool
    refusals: list[RefusalOut]
    data_bytes: int
    free_bytes: int
    facts: dict[str, Any]
    phrase: str
    rollback_phrase: str


# -- shared with the deprecated ``/api/stalwart/upgrade*`` aliases ----------------------------------------------


def check_phrase(body: ConfirmBody, phrase: str) -> None:
    """Raise 422 unless the typed phrase is ``phrase``: surrounding whitespace is ignored, the case is not."""
    if body.confirm.strip() != phrase:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"type the phrase: {phrase}")


def submit(rt: Any, response: Response, provider: gu.Provider, action: str) -> dict[str, int]:
    """Queue ``app.generation_upgrade`` for ``provider``'s hop; a queued or running one answers 409."""
    params = {"app": provider.app, "to_generation": provider.to_generation, "action": action}
    try:
        return accepted(response, rt.runner.submit(gu.KIND, params, app_id=provider.app, actor="operator"))
    except JobConflict:
        raise ApiError(ErrorCode.JOB_CONFLICT, "a generation upgrade job is queued or running") from None


def start(rt: Any, response: Response, provider: gu.Provider, body: ConfirmBody) -> dict[str, int]:
    """Check the phrase and the preflight, then queue the upgrade: the phrase, the full preflight, then the job (a refusal is 409 with every fix)."""
    check_phrase(body, provider.phrase)
    rep = gpf.run(rt, provider)
    if not rep.ok:
        raise ApiError(ErrorCode.CONFLICT, f"the {provider.app} upgrade preflight refused",
                       {"refusals": [r.__dict__ for r in rep.refusals]})  # fmt: skip
    return submit(rt, response, provider, "upgrade")


def rollback(rt: Any, response: Response, provider: gu.Provider, body: ConfirmBody) -> dict[str, int]:
    """Check the phrase and the rollback, then queue it: the phrase, the rollback check (409 with its code), then the job."""
    check_phrase(body, provider.rollback_phrase)
    try:
        gu_job.rollback_check(rt, provider)
    except gu.UpgradeRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc), {"code": exc.code}) from None
    return submit(rt, response, provider, "rollback")


# -- resolving the provider -------------------------------------------------------------------------------------


def _hop_provider(rt: Any, app: str) -> gu.Provider | None:
    """Return the provider of the next hop from the generation ``app`` runs, or ``None``."""
    return gu.provider_for(app, generations.installed_generation(rt.db, app))


def _run_provider(rt: Any, app: str) -> gu.Provider | None:
    """Return the provider of the hop the newest row belongs to (rollback and finalize act on a hop already taken)."""
    row = state.latest(rt.db, app)
    if row is not None:
        found = gu.provider_for(app, int(row["from_generation"]))
        if found is not None:
            return found
    return _hop_provider(rt, app)


NO_OFFER = "no_upgrade_offered"  # the 409 ``detail.code`` of an installed app with no hop to take


def _required(rt: Any, provider: gu.Provider | None, app: str) -> gu.Provider:
    """Return ``provider``; without one: 409 ``no_upgrade_offered`` for an installed app, else 404."""
    if provider is None:
        row = records.get_app(rt.db, app)
        if row is not None and row.installed:
            raise ApiError(ErrorCode.CONFLICT, f"{app}: no generation upgrade is offered (already on the latest "
                           "generation)", {"code": NO_OFFER})  # fmt: skip
        raise ApiError(ErrorCode.NOT_FOUND, f"no generation upgrade of {app} is shipped")
    return provider


def _running_job(rt: Any, app: str) -> int | None:
    """Return the newest queued or running generation upgrade job of ``app`` (filtered in the query)."""
    r = rt.db.connection().execute(
        "SELECT id FROM jobs WHERE kind = ? AND app_id = ? AND status IN ('queued', 'running') "
        "ORDER BY id DESC LIMIT 1", (gu.KIND, app)).fetchone()
    return int(r[0]) if r is not None else None


def _rollback_available(rt: Any, provider: gu.Provider) -> bool:
    try:
        gu_job.rollback_check(rt, provider)
    except gu.UpgradeRefused:
        return False
    return True


def _last_run(rt: Any, app: str) -> dict[str, Any] | None:
    provider = _run_provider(rt, app)
    row = gu_job.last(rt, provider) if provider is not None else None
    if provider is None or row is None:
        return None
    win = state.window(row)
    return {"id": row["id"], "from_generation": provider.from_generation, "to_generation": provider.to_generation,
            "from_label": provider.from_label, "to_label": provider.to_label, "state": row["state"],
            "phase": row["phase"], "finished_at": row.get("finished_at"), "finalized_at": row.get("finalized_at"),
            "rollback_phrase": provider.rollback_phrase, "rollback_warning": provider.rollback_warning,
            "rollback_available": _rollback_available(rt, provider),
            "finalize_available": state.finalizable(row), "window_remaining_seconds": win["window_remaining_seconds"],
            "needs_finalize": win["needs_finalize"]}  # fmt: skip


@router.get("/apps/{app}/generation-upgrade", response_model=GenerationUpgradeState)
def generation_upgrade_state(app: str, rt: Runtime) -> dict[str, Any]:
    """Return the cheap state: never runs the preflight. An app without a provider answers with a null hop."""
    gen = generations.installed_generation(rt.db, app)
    offered = gu.provider_for(app, gen)
    hop = None
    if offered is not None:
        hop = {"from_generation": offered.from_generation, "to_generation": offered.to_generation,
               "from_label": offered.from_label, "to_label": offered.to_label}  # fmt: skip
    return {"app": app, "generation": gen, "hop": hop, "keeps": list(offered.keeps) if offered else [],
            "loses": list(offered.loses) if offered else [], "notes": list(offered.notes) if offered else [],
            "notes_url": offered.notes_url if offered else "", "phrase": offered.phrase if offered else None,
            "last_run": _last_run(rt, app), "running_job_id": _running_job(rt, app)}  # fmt: skip


@router.get("/apps/{app}/generation-upgrade/preflight", response_model=GenerationPreflight)
def generation_upgrade_preflight(app: str, rt: Runtime) -> dict[str, Any]:
    """Return the full preflight (nothing changes).

    404 for an app that is not installed, 409 ``no_upgrade_offered`` for an installed one with no hop.
    """
    provider = _required(rt, _hop_provider(rt, app), app)
    return {**gpf.run(rt, provider).to_dict(), "phrase": provider.phrase, "rollback_phrase": provider.rollback_phrase}


@router.post("/apps/{app}/generation-upgrade", **SENSITIVE)
def generation_upgrade_start(app: str, body: ConfirmBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the upgrade once the phrase and the preflight pass; a refusal answers 409 with every fix."""
    return start(rt, response, _required(rt, _hop_provider(rt, app), app), body)


@router.post("/apps/{app}/generation-upgrade/rollback", **SENSITIVE)
def generation_upgrade_rollback(app: str, body: ConfirmBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the rollback of the newest upgrade (never after a finalize)."""
    return rollback(rt, response, _required(rt, _run_provider(rt, app), app), body)


@router.post("/apps/{app}/generation-upgrade/finalize", **SENSITIVE)
def generation_upgrade_finalize(app: str, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the finalize: release the pre-upgrade snapshot (no rollback after it); 409 when nothing applies."""
    provider = _required(rt, _run_provider(rt, app), app)
    try:
        gu_job.finalize_target(rt, provider)
    except gu.UpgradeRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc), {"code": exc.code}) from None
    return submit(rt, response, provider, "finalize")
