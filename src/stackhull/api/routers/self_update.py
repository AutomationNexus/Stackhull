"""``system/self-update`` routes.

It also serves what the update card needs: the exact target and its bump, the automatic update's state, the
release notes (a preview read out of the target's wheel on a check, and "what's new" after an update, shown
once), and the manual rollback of the last update. The repository is private, so no notes URL is offered.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull import __version__
from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.api.routers.updates import Risk
from stackhull.core.jobs import JobConflict
from stackhull.updates import release_notes, self_auto, selfrollback, selfupdate

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
_LATEST = selfupdate._LATEST  # the shared cache (the scheduled tick reads it too); tests reset it here
NOTES_AFTER = "the release notes appear after the update"
NOT_CHECKED = NOTES_AFTER + "; check for updates to read them from the release first"


class SelfUpdateBody(BaseModel):
    """``version`` picks a release; ``wheel`` and ``find_links`` (a local file or directory) need the local token.

    Without ``version`` the target the status showed is installed, pinned exactly.
    """

    model_config = ConfigDict(extra="forbid")
    version: str | None = Field(None, max_length=40)
    wheel: str | None = Field(None, max_length=512)
    find_links: str | None = Field(None, max_length=512)


class RollbackBody(BaseModel):
    """A rollback must be confirmed: ``confirm: true``."""

    model_config = ConfigDict(extra="forbid")
    confirm: bool = False


class SelfUpdateResult(BaseModel):
    """One finished or running self-update or rollback, from its result file."""

    ts: str
    state: Literal["pending", "running", "ok", "rolled_back", "failed"]
    version_from: str | None
    version_to: str | None
    reason: str | None
    kind: Literal["update", "rollback"] = "update"
    auto: bool = False


class NoteOut(BaseModel):
    """One version's section of the packaged release notes (Markdown), with its warning marker if it has one."""

    version: str
    text: str
    risk: Risk | None = None


class NotesPreviewOut(BaseModel):
    """The target's notes before the update.

    ``state``: ``ready``, ``not_checked`` (ask with ``preview=true``), ``unavailable`` (``reason`` says why)
    or ``none`` (no target).
    """

    state: Literal["ready", "not_checked", "unavailable", "none"]
    reason: str | None
    notes: list[NoteOut]
    risk: Risk | None = None  # the strongest warning among the notes: shown red before the update


class WhatsNewOut(BaseModel):
    """The notes of every version above ``from_version`` up to the running one, after an update."""

    from_version: str | None
    to_version: str
    notes: list[NoteOut]
    seen: bool
    risk: Risk | None = None  # the strongest warning the installed span carried


class ChangedSince(BaseModel):
    """What a database restore would lose: jobs and activity rows since the update's backup."""

    jobs: int
    activity: int


class RollbackOut(BaseModel):
    """Whether the last update can be rolled back now (``refused_reason`` when not)."""

    available: bool
    to_version: str | None
    from_version: str | None
    finished: float | None
    db_restore: bool | None
    refused_reason: str | None
    changed_since: ChangedSince | None
    warning: str | None
    segment_revert: bool = False  # the stack networks are reverted before the swap


class AutoUpdateOut(BaseModel):
    """The automatic self-update (``updates.self_update_auto``) and what holds it now."""

    enabled: bool
    blocked: str | None
    reason: str | None


class SelfUpdateOut(BaseModel):
    """The self-update card: what runs, the newest release (null when PyPI is unreachable) and the last result."""

    current: str
    latest: str | None
    update_available: bool
    in_progress: bool
    last: SelfUpdateResult | None
    target: str | None = None  # the exact version an update installs now (null: up to date or unknown)
    bump: Literal["major", "minor", "patch"] | None = None
    auto_update: AutoUpdateOut | None = None
    preview: NotesPreviewOut | None = None
    whats_new: WhatsNewOut | None = None
    rollback: RollbackOut | None = None


class SelfUpdateAccepted(JobAccepted):
    """The job, and the id of the result file the finisher will write."""

    ts: str


class RollbackAccepted(SelfUpdateAccepted):
    """The rollback job, what it returns to, and what it costs."""

    to_version: str | None
    from_version: str | None
    warning: str | None


class SeenOut(BaseModel):
    """The running version's notes are marked seen."""

    version: str
    seen: bool


def _result(d: dict[str, Any]) -> dict[str, Any]:
    return {"ts": d["ts"], "state": d["state"], "version_from": d.get("from"), "version_to": d.get("to"),
            "reason": d.get("reason"), "kind": d.get("kind", "update"), "auto": bool(d.get("auto"))}  # fmt: skip


def _notes(notes: list[release_notes.Note]) -> list[dict[str, Any]]:
    out = []
    for n in notes:
        hit = release_notes.risk(n.text)
        out.append({"version": n.version, "text": n.text,
                    "risk": {"kind": hit[0], "note": hit[1]} if hit else None})  # fmt: skip
    return out


def _top_risk(notes: list[dict[str, Any]]) -> dict[str, str] | None:
    """Return the strongest warning among the notes: a required migration outranks a breaking change."""
    found = [n["risk"] for n in notes if n.get("risk")]
    for kind in ("migration", "breaking"):
        hit = next((r for r in found if r["kind"] == kind), None)
        if hit is not None:
            return hit
    return None


def _preview(target: str | None, ask: bool) -> dict[str, Any]:
    if target is None:
        return {"state": "none", "reason": None, "notes": [], "risk": None}
    got = (release_notes.preview(target, __version__, release_doc=selfupdate.release_doc) if ask
           else release_notes.cached_preview(target, __version__))  # fmt: skip
    if got is None:
        return {"state": "not_checked", "reason": NOT_CHECKED, "notes": [], "risk": None}
    notes, reason = got
    if notes is None:
        return {"state": "unavailable", "reason": f"{reason}; {NOTES_AFTER}", "notes": [], "risk": None}
    rows = _notes(notes)
    return {"state": "ready", "reason": None, "notes": rows, "risk": _top_risk(rows)}


def whats_new(rt: Any) -> dict[str, Any] | None:
    """Return the notes since the last update when it installed the running version, else ``None``.

    ``None`` too when the packaged notes hold nothing for the span (a local build such as ``1.3.1+rc1``): the
    check line, ``--notes`` and the dashboard then agree that there is nothing new to read.
    """
    point = selfupdate.last_ok_update(rt.paths)
    if point is None or point.get("to") != __version__ or point.get("reverted"):
        return None
    notes = release_notes.between(release_notes.packaged(), point.get("from"), __version__)
    if not notes:
        return None
    rows = _notes(notes)
    return {"from_version": point.get("from"), "to_version": __version__, "notes": rows,
            "seen": __version__ in selfupdate.notices(rt.paths)["seen"], "risk": _top_risk(rows)}  # fmt: skip


def _rollback(rt: Any) -> dict[str, Any]:
    try:
        return selfrollback.preview(rt, selfupdate.install_root()).out()
    except Exception as exc:  # a status must never fail on the rollback preview
        return selfrollback.Preview(from_version=__version__,
                                    refused_reason=f"could not check ({type(exc).__name__})").out()  # fmt: skip


@router.get("/system/self-update", response_model=SelfUpdateOut)
def self_update_status(rt: Runtime, refresh: bool = False, preview: bool = False) -> dict[str, Any]:
    """Report the versions, the exact target, the notes, the automatic update, the rollback and the last result.

    ``refresh`` re-asks PyPI. ``preview`` downloads the target's wheel (capped, sha256-checked, never run) to
    read its release notes; without it a preview read within the hour is reused.
    """
    latest = selfupdate.cached_latest(refresh)
    target = latest if selfupdate.newer(latest) else None
    rows = selfupdate.all_results(rt.paths)
    return {
        "current": __version__, "latest": latest, "update_available": target is not None,
        "in_progress": selfupdate.in_progress(rt.paths), "last": _result(rows[-1]) if rows else None,
        "target": target, "bump": selfupdate.bump(__version__, target),
        "auto_update": self_auto.status(rt, target), "preview": _preview(target, preview),
        "whats_new": whats_new(rt), "rollback": _rollback(rt),
    }  # fmt: skip


@router.post("/system/self-update", response_model=SelfUpdateAccepted, status_code=202,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})
def self_update(body: SelfUpdateBody, request: Request, response: Response, rt: Runtime) -> dict[str, Any]:
    """Queue the self-update job; ``wheel`` and ``find_links`` are refused from a cookie session."""
    if (body.wheel or body.find_links) and getattr(request.state, "principal", None) != "operator":
        raise ApiError(ErrorCode.FORBIDDEN, "a local wheel is installed from the host with the local token only")
    if body.find_links and not body.wheel:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "find_links needs a wheel")
    params: dict[str, Any] = body.model_dump(exclude_none=True)
    if body.version is not None:
        try:
            wanted = selfupdate.version_key(body.version)
        except selfupdate.SelfUpdateError as exc:
            raise ApiError(ErrorCode.VALIDATION_ERROR, str(exc)) from None
        if wanted <= selfupdate.version_key(__version__):
            raise ApiError(ErrorCode.CONFLICT, f"{body.version} is not higher than the running version {__version__}")
    elif not body.wheel:
        latest = selfupdate.cached_latest(False)
        if not selfupdate.newer(latest) and not selfupdate.newer(latest := selfupdate.cached_latest(True)) and latest:
            # the cached answer is re-asked before refusing, so a release published within the hour is not missed
            raise ApiError(ErrorCode.CONFLICT, f"already up to date: running {__version__} (latest {latest})")
        if selfupdate.newer(latest):
            params["version"] = latest  # the exact target the card showed, never "latest when the job runs"
    if selfupdate.migration_running(rt.paths.root):
        raise ApiError(ErrorCode.CONFLICT, "a migration is running; try again when it has finished")
    if selfupdate.in_progress(rt.paths):
        raise ApiError(ErrorCode.CONFLICT, "a self-update is already in progress")
    ts = selfupdate.new_ts()
    try:
        job_id = rt.runner.submit(selfupdate.KIND, {"ts": ts, **params},
                                  actor=getattr(request.state, "principal", "operator"))  # fmt: skip
    except JobConflict:
        raise ApiError(ErrorCode.CONFLICT, "a self-update is already in progress") from None
    return {**accepted(response, job_id), "ts": ts}


@router.post("/system/self-update/rollback", response_model=RollbackAccepted, status_code=202,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def self_update_rollback(body: RollbackBody, request: Request, response: Response, rt: Runtime) -> dict[str, Any]:
    """Queue the manual rollback of the last update (``confirm: true``); 409 with the reason when it is refused."""
    if not body.confirm:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "a rollback needs confirm: true")
    p = selfrollback.preview(rt, selfupdate.install_root())
    if not p.available:
        raise ApiError(ErrorCode.CONFLICT, f"the rollback is refused: {p.refused_reason}")
    ts = selfupdate.new_ts()
    try:
        job_id = rt.runner.submit(selfupdate.KIND, {"ts": ts, "action": selfrollback.ACTION, "confirm": True},
                                  actor=getattr(request.state, "principal", "operator"))  # fmt: skip
    except JobConflict:
        raise ApiError(ErrorCode.CONFLICT, "a self-update is already in progress") from None
    return {**accepted(response, job_id), "ts": ts, "to_version": p.to_version, "from_version": p.from_version,
            "warning": p.warning}  # fmt: skip


@router.post("/system/self-update/whats-new/seen", response_model=SeenOut)
def self_update_notes_seen(rt: Runtime) -> dict[str, Any]:
    """Mark the running version's release notes seen, so they are shown once."""
    selfupdate.mark_notice(rt.paths, "seen", __version__)
    return {"version": __version__, "seen": True}
