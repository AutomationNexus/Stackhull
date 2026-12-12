"""Update routes: the digest-check rows, check now and the auto-update policy.

The routes read ``updates`` rows and queue jobs (check, apply, rollback); the jobs do the work.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from urllib.parse import quote
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict

from stackhull.apps.generations import manifest_for
from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.core import activity
from stackhull.lifecycle import records
from stackhull.migrate import ledger
from stackhull.updates import app_notes as app_notes_source
from stackhull.updates import apply, check, policy, release_notes

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


REFUSALS = {  # the ``error_class`` of an apply refusal -> the sentence the operator reads
    "downgrade_refused": "That version is older than the one running, so nothing was changed.",
    "blocked": "This update would reach a version the catalog blocks, so nothing was changed. "
               "Update StackHull; a release that handles this raises the tested version.",
    "major_requires_allow": "This is a major update: read the release notes and confirm it to apply it.",
    "unidentified": "The new image matches no known release, so nothing was changed.",
    "untested_requires_allow": "This version is newer than StackHull has tested: confirm it to apply it anyway.",
    "unverified_version": "The running version could not be identified, so this may be older than what runs now: "
                          "confirm it to apply it.",
}
_NOTICE_ACTIONS = ("update.refused", "update.skipped", "update.applied")


class Risk(BaseModel):
    """A warning a version move carries: ``breaking`` or ``migration``, with the sentence to show (red)."""

    kind: Literal["breaking", "migration"]
    note: str


class UpdateNotice(BaseModel):
    """The last thing that kept a version move from happening on an app (cleared by a later applied update)."""

    kind: str  # refused (a manual apply) or skipped (a scheduled run)
    at: str
    error_class: str | None  # downgrade_refused, blocked, major_requires_allow, untested_requires_allow, unidentified, unverified_version
    message: str  # the mapped sentence for a known class, else the recorded text


class UpdateOut(BaseModel):
    """One ``updates`` row (an app's container) with its policy."""

    app: str
    container: str
    image: str
    tag: str
    current_digest: str | None
    available_digest: str | None
    checked_at: str | None
    last_result: str | None  # up_to_date, available or error:<class>, per container
    profile: str  # pinned, notify, safe or manual (derived when never set)
    auto_update_app: bool
    auto_update_effective: bool
    follows_release: bool
    quarantined_until: str | None
    held_digest: str | None  # rolled back from by hand: scheduled updates and --all skip it
    current_tag: str  # the running release (an identified floating tag shows its release)
    available_tag: str | None  # the offered version tag, if any
    available_version: str | None
    bump: str | None  # patch, minor, major, track, track_manual (manual only); None without an offer
    blocked_reason: str | None
    skipped_tag: str | None
    held_tag: str | None  # a manual apply overrides it, the schedule never applies it
    tags_checked_at: str | None
    tags_error: str | None  # rate_limited, truncated, series_mismatch, unidentified or a registry error class
    notice: UpdateNotice | None = None
    release_notes_url: str | None = None  # the manifest's link template filled for the offer; never fetched
    notes_source: str | None = None  # the GitHub repository the app's own notes are read from
    risk: Risk | None = None  # the manifest's warning for this move (breaking or migration); shown red
    ceiling: str | None = None  # the newest line StackHull has tested; None: no ceiling applies
    ceiling_exempt: str | None = None  # why no ceiling applies to this container (rolling browsers, helper images)
    untested_tag: str | None = None  # a newer release above the ceiling: offered, never applied automatically
    untested_version: str | None = None
    untested_bump: str | None = None
    untested_since: str | None = None  # when this tag was first seen above the ceiling (UTC)
    above_ceiling: bool = False  # the running release is above the ceiling (supported; never downgraded)
    sidecar: bool = False  # a supporting container (not main, or essential: false): it updates with its app


class CheckBody(BaseModel):
    """``app`` limits the check to one installed app."""

    model_config = ConfigDict(extra="forbid")
    app: str | None = None


HELD_WARNING = "a migration is not finalized: rolling it back returns this app to its v1 digest"


class ApplyBody(BaseModel):
    """Exactly one of ``app`` (a manual update of that app) or ``all`` (scheduled rules, every app)."""

    model_config = ConfigDict(extra="forbid")
    app: str | None = None
    all: bool = False
    safe: bool = False  # with all: the safe version offers only (patch/minor/track at or below the ceiling)
    allow_major: bool = False  # a manual update may include a major or an unverified move (the UI confirms first)
    allow_untested: bool = False  # a manual update may include a release above the tested ceiling


class TagBody(BaseModel):
    """The offered tag to skip or hold."""

    model_config = ConfigDict(extra="forbid")
    tag: str


class TagOut(BaseModel):
    """The app's stored skip or hold after the change."""

    app: str
    skipped_tag: str | None = None
    held_tag: str | None = None


class GatedOffer(BaseModel):
    """A version offer an "update all" left alone: apply it by hand (major, unverified: allow_major)."""

    app: str
    container: str
    tag: str
    reason: Literal["major", "unverified", "held", "untested"]


class ApplyAccepted(BaseModel):
    """The ``update.apply`` jobs that were queued, in the order they run (empty: nothing to update).

    ``skipped`` (``all`` only, omitted when empty): the gated version offers no job was queued for.
    """

    job_ids: list[int]
    warning: str | None = None
    skipped: list[GatedOffer] | None = None  # omitted when empty


class PlanEntry(BaseModel):
    """One safe version offer "apply all safe" would take."""

    app: str
    container: str
    image: str
    current: str
    target: str
    version: str | None = None
    bump: str | None = None


class SafePlanOut(BaseModel):
    """What "apply all safe" would do now, with the offers it leaves for a manual apply."""

    entries: list[PlanEntry] = []
    gated: list[GatedOffer] = []
    health_timeout: int | None = None  # the health gate each update runs before it commits
    window: str | None = None  # the update window the schedule uses


class RollbackPreview(BaseModel):
    """What a rollback to previous would restore."""

    app: str
    snapshot_job: int
    source_rev: int
    created_at: str
    age_seconds: int
    current: dict[str, str]
    restored: dict[str, str]
    warnings: list[str]


class PolicyBody(BaseModel):
    """One of the app's update profile or the legacy auto-update toggle (exactly one)."""

    model_config = ConfigDict(extra="forbid")
    profile: Literal["pinned", "notify", "safe", "manual"] | None = None
    auto_update: bool | None = None


class PolicyOut(BaseModel):
    """The stored profile and its auto-update bit."""

    app: str
    auto_update: bool
    profile: str


def _notice(rt: Any, row: Any) -> dict[str, Any] | None:
    """Return this container's latest refusal or scheduled skip while it still applies.

    A row without a container is app-wide. An applied update ends the search. The note is stale, so ignored,
    when the recorded tag is no longer the current offer, or a held note's tag is no longer held.
    """
    for r in rt.db.connection().execute(
        "SELECT ts, action, detail_json FROM activity WHERE target = ? AND action IN (?, ?, ?) ORDER BY id DESC",
        (row["app_id"], *_NOTICE_ACTIONS)):  # fmt: skip
        if r["action"] == "update.applied":
            return None
        detail = json.loads(r["detail_json"])
        if detail.get("container") not in (None, row["container"]):
            continue
        tag, text = detail.get("tag"), detail.get("message") or detail.get("reason") or ""
        if tag is not None and (row["available_tag"] != tag or row["skipped_tag"] == tag):
            return None
        if text.startswith("held:") and tag is not None and row["held_tag"] != tag:
            return None
        cls = detail.get("error") or (text.split(":", 1)[0] if ":" in text else None)
        known = cls in REFUSALS
        return {"kind": "refused" if r["action"] == "update.refused" else "skipped", "at": r["ts"],
                "error_class": cls if known else None, "message": REFUSALS[cls] if known else text}  # fmt: skip
    return None


def release_notes_url(rt: Any, row: Any) -> str | None:
    """Return the offer's release-notes link (the container's template with its tag and version), or ``None``."""
    if not row["available_tag"] and not row["available_version"]:
        return None
    try:
        spec = manifest_for(rt, row["app_id"]).all_containers[row["container"]].update
    except (ValueError, KeyError, AttributeError):
        return None
    if spec is None or not spec.release_notes:
        return None
    values = {"tag": row["available_tag"], "version": row["available_version"]}
    if any(f"{{{k}}}" in spec.release_notes and not v for k, v in values.items()):
        return None
    out = spec.release_notes
    for k, v in values.items():
        out = out.replace(f"{{{k}}}", quote(v or "", safe=""))
    return out


def notes_source(rt: Any, row: Any) -> str | None:
    """Return the GitHub repository the app's own notes are read from, or ``None``.

    The panel shows the notes disclosure only where this is set, so an app with no source never offers a
    button that can only answer "no source".
    """
    try:
        spec = manifest_for(rt, row["app_id"]).all_containers[row["container"]].update
    except (ValueError, KeyError, AttributeError):
        return None
    return spec.notes.repo if spec is not None and spec.notes is not None else None


def is_sidecar(rt: Any, row: Any) -> bool:
    """Return whether the row's container is supporting: not ``main``, or an ``essential: false`` sidecar."""
    if row["container"] != "main":
        return True
    try:
        return not getattr(manifest_for(rt, row["app_id"]).all_containers[row["container"]], "essential", True)
    except (ValueError, KeyError, AttributeError):
        return False


def ceiling_fields(rt: Any, row: Any) -> dict[str, Any]:
    """Return the tested-ceiling fields of one row.

    The ceiling is read from the manifest each time, so raising it takes effect at once: a stored untested tag the
    ceiling now covers is hidden (all four columns), and ``above_ceiling`` is about the running release.
    """
    none: dict[str, Any] = {"ceiling": None, "ceiling_exempt": None, "untested_tag": None, "untested_version": None,
                            "untested_bump": None, "untested_since": None, "above_ceiling": False}  # fmt: skip
    try:
        spec = manifest_for(rt, row["app_id"]).all_containers[row["container"]].update
    except (ValueError, KeyError, AttributeError):
        return none
    if spec is None:
        return none
    out = {**none, "ceiling": spec.ceiling, "ceiling_exempt": spec.ceiling_exempt}
    if spec.ceiling is None:
        return out
    out["above_ceiling"] = policy.above_ceiling(rt, row["app_id"], row["container"], row["tag"])
    if row["untested_tag"] and policy.above_ceiling(rt, row["app_id"], row["container"], row["untested_tag"]):
        out.update(untested_tag=row["untested_tag"], untested_version=row["untested_version"],
                   untested_bump=row["untested_bump"], untested_since=row["untested_since"])  # fmt: skip
    return out


def offer_risk(rt: Any, row: Any) -> dict[str, str] | None:
    """Return the manifest's warning for the offered move (``{"kind", "note"}``), or ``None``.

    The warning is the highest one the move crosses (``UpdateSpec.risk_for``); a row without an offer has none.
    """
    if not row["available_tag"] and not row["available_version"]:
        return None
    try:
        spec = manifest_for(rt, row["app_id"]).all_containers[row["container"]].update
    except (ValueError, KeyError, AttributeError):
        return None
    if spec is None:
        return None
    hit = spec.risk_for(row["current_tag"] if "current_tag" in row.keys() else row["tag"], row["available_version"] or row["available_tag"])  # noqa: SIM118 - sqlite3.Row: `in row` tests values, not column names
    return {"kind": hit.kind, "note": hit.note} if hit else None


class AppNote(BaseModel):
    """One release of the app's own notes, with its warning marker if it has one."""

    version: str
    text: str
    risk: Risk | None = None


class AppNotesOut(BaseModel):
    """The app's own release notes for one container's offered move."""

    state: Literal["ready", "none", "unavailable", "no_offer"]
    reason: str | None = None
    source: str | None = None  # the GitHub repository the notes were read from
    from_version: str | None = None
    to_version: str | None = None
    notes: list[AppNote] = []
    risk: Risk | None = None
    read_at: str | None = None  # when the notes shown were read from GitHub (UTC)
    stale: str | None = None  # why a newer read failed while these older notes are shown


@router.get("/updates/{app}/notes", response_model=AppNotesOut)
def notes_for(rt: Runtime, app: str, container: str = "main", refresh: bool = False) -> dict[str, Any]:
    """Return the app's own release notes for the offered move, read from its GitHub releases.

    User-triggered, never part of the scheduled check; the answer is cached for six hours (``refresh``
    bypasses it). An app whose definition names no source answers ``none`` with the reason.

    The move's warning is ranked over *every* release the move crosses, while at most ``MAX_NOTES`` are
    displayed. A manifest ``update.risks`` entry is curated against the notes, so it outranks a marker read
    from them — except that a migration read from a note outranks a curated breaking entry, as in self-update.
    Notes kept over a failed re-read carry ``stale`` (the failure) and ``read_at`` (when they were read).
    """
    _known_app(rt, app)
    try:
        spec = manifest_for(rt, app).all_containers[container].update
    except (KeyError, AttributeError):
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown container {container}") from None
    except ValueError:  # the generation this host runs does not load: no source can be named
        return {"state": "none", "reason": "this app's definition could not be read"}
    if spec is None or spec.notes is None:
        return {"state": "none", "reason": "this app's definition names no release-notes source"}
    repo = spec.notes.repo
    row = rt.db.connection().execute(
        "SELECT * FROM updates WHERE app_id = ? AND container = ?", (app, container)).fetchone()
    target = (row["available_version"] or row["available_tag"]) if row is not None else None
    if row is None or not target:
        return {"state": "no_offer", "reason": None, "source": repo}
    answer = app_notes_source.read(repo, refresh=refresh)
    fetched, reason = answer.notes, answer.reason
    seen = {"read_at": _stamp(answer.read_at), "stale": answer.stale}
    if fetched is None:
        return {"state": "unavailable", "reason": reason, "source": repo}
    crossed = app_notes_source.between(fetched, row["tag"], target, prefer=row["available_tag"])
    if not crossed:
        return {"state": "none", "reason": "no published note covers this move", "source": repo,
                "from_version": row["tag"], "to_version": target, **seen}  # fmt: skip
    notes, top = [], None
    for n in crossed:
        hit = release_notes.risk(n.text)
        risk = {"kind": hit[0], "note": hit[1]} if hit else None
        if risk is not None and (top is None or (top["kind"] != "migration" and risk["kind"] == "migration")):
            top = risk
        notes.append({"version": n.version, "text": n.text, "risk": risk})
    declared = spec.risk_for(row["tag"], target)
    if declared is not None and (top is None or top["kind"] != "migration" or declared.kind == "migration"):
        top = {"kind": declared.kind, "note": declared.note}
    return {"state": "ready", "reason": None, "source": repo, "from_version": row["tag"],
            "to_version": target, "notes": notes[:app_notes_source.MAX_NOTES], "risk": top, **seen}  # fmt: skip


def _stamp(epoch: float | None) -> str | None:
    """Return a wall-clock epoch as a UTC ISO stamp (``2026-11-25T09:00:00Z``), or ``None``."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


@router.get("/updates/plan", response_model=SafePlanOut)
def safe_plan(rt: Runtime) -> dict[str, Any]:
    """Preview "apply all safe": the safe version offers, and the gated ones it leaves for a manual apply."""
    settings = rt.settings.updates
    return {"entries": apply.safe_plan(rt), "gated": apply.gated_offers(rt),
            "health_timeout": settings.health_timeout, "window": settings.window}  # fmt: skip


@router.get("/updates", response_model=list[UpdateOut])
def list_updates(rt: Runtime) -> list[dict[str, Any]]:
    """Return every stored check result; helper images (Traefik) have no row."""
    rows = rt.db.connection().execute("SELECT * FROM updates ORDER BY app_id, container").fetchall()
    out = []
    for r in rows:
        app = records.get_app(rt.db, r["app_id"])
        out.append({
            "app": r["app_id"], "container": r["container"], "image": r["image"], "tag": r["tag"],
            "current_digest": r["current_digest"], "available_digest": r["available_digest"],
            "checked_at": r["checked_at"], "last_result": r["last_result"],
            "profile": policy.profile_of(rt, r["app_id"]),
            "auto_update_app": bool(app and app.auto_update),
            "auto_update_effective": policy.effective_auto_update(rt, r["app_id"], r["container"]),
            "follows_release": policy.follows_release(f"{r['image']}:{r['tag']}"),
            "quarantined_until": r["quarantined_until"], "held_digest": r["held_digest"],
            "current_tag": r["tag"], "available_tag": r["available_tag"],
            "available_version": r["available_version"], "bump": r["bump"],
            "blocked_reason": r["blocked_reason"], "skipped_tag": r["skipped_tag"], "held_tag": r["held_tag"],
            "tags_checked_at": r["tags_checked_at"], "tags_error": r["tags_error"],
            "notice": _notice(rt, r), "release_notes_url": release_notes_url(rt, r),
            "notes_source": notes_source(rt, r), "risk": offer_risk(rt, r), "sidecar": is_sidecar(rt, r), **ceiling_fields(rt, r),
        })  # fmt: skip
    return out


def _known_app(rt: Any, app_id: str) -> None:
    try:
        rt.registry.get(app_id)
    except ValueError:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown app {app_id}") from None


@router.post("/updates/check", response_model=JobAccepted, status_code=202)
def check_now(response: Response, rt: Runtime, body: CheckBody | None = None) -> dict[str, int]:
    """Queue the digest check (all installed apps, or one), or return the running one's id."""
    app_id = (body or CheckBody()).app
    if app_id is not None:
        _known_app(rt, app_id)
        if app_id not in records.installed_apps(rt.db):
            raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} is not installed")
    return accepted(response, check.run_check(rt, app_id, actor="operator"))


@router.put("/updates/policy/{app_id}", response_model=PolicyOut)
def put_policy(app_id: str, body: PolicyBody, rt: Runtime) -> dict[str, Any]:
    """Set the app's update profile (or the legacy toggle; exactly one).

    ``safe`` is the only profile that turns the schedule on. ``pinned`` also drops the app's stored offers:
    pinning stops tracking, and unpinning starts a fresh check. A builtin follows the manager release.
    """
    if (body.profile is None) == (body.auto_update is None):
        raise ApiError(ErrorCode.VALIDATION_ERROR, "send exactly one of profile or auto_update")
    _known_app(rt, app_id)
    manifest = rt.registry.get(app_id)
    if manifest.group == "builtin":
        raise ApiError(ErrorCode.CONFLICT, f"{manifest.name} follows the manager release")
    if records.get_app(rt.db, app_id) is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} is not installed")
    profile = body.profile or ("safe" if body.auto_update else "notify")
    records.set_update_profile(rt.db, app_id, profile)
    if profile == "pinned":
        with rt.db.transaction() as conn:
            conn.execute("DELETE FROM updates WHERE app_id = ?", (app_id,))
    activity.record(rt.db, actor="operator", action="updates.policy", target=app_id,
                    detail={"profile": profile})  # fmt: skip
    return {"app": app_id, "auto_update": profile == "safe", "profile": profile}


def _installed(rt: Any, app_id: str) -> None:
    _known_app(rt, app_id)
    if app_id not in records.installed_apps(rt.db):
        raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} is not installed")


@router.post("/updates/apply", response_model=ApplyAccepted, response_model_exclude_none=True, status_code=202)
def apply_now(body: ApplyBody, response: Response, rt: Runtime, request: Request) -> dict[str, Any]:
    """Queue a manual update of one app (toggles ignored), or the scheduled rules for every app.

    409 ``migration_running`` while a migration runs. Until it is finalized or rolled back an update needs
    recent re-auth and the answer carries a warning: a rollback returns the app to its v1 digest. ``allow_major``
    needs a recent re-auth too, and so does ``allow_untested`` (a release above the tested ceiling).
    """
    if ledger.is_running(rt.paths.root):
        raise ApiError(ErrorCode.MIGRATION_RUNNING, "a migration is running; try again when it has finished")
    held = ledger.is_unfinalized(rt.paths.root)
    if held or body.allow_major or body.allow_untested:  # a major or an unverified move is a confirmed, re-authed choice
        require_recent_reauth(request)
    if (body.app is None) == (not body.all):
        raise ApiError(ErrorCode.VALIDATION_ERROR, "send exactly one of app or all")
    if body.safe and body.app is not None:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "safe applies to all, not to one app")
    if body.all and body.allow_major:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "allow_major applies to one app, not to all")
    if body.all and body.allow_untested:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "allow_untested applies to one app, not to all")
    if body.app is not None:
        _installed(rt, body.app)
        ids = [apply.apply_update(rt, body.app, actor="operator", manual=True, allow_major=body.allow_major,
                                  allow_untested=body.allow_untested)]
    elif body.safe:
        ids = apply.apply_safe_all(rt, actor="operator")  # --all --safe: safe version offers only
    else:
        ids = apply.apply_all(rt, actor="operator")  # a gated offer is never a candidate (``auto_offer``)
    response.status_code = 202
    if ids:
        response.headers["Location"] = f"/api/jobs/{ids[0]}"
    return {"job_ids": ids, "warning": HELD_WARNING if held else None,
            "skipped": (apply.gated_offers(rt) or None) if body.all else None}  # fmt: skip


def _rollback_source(rt: Any, app_id: str, **kw: Any) -> Any:
    _installed(rt, app_id)
    try:
        return apply.rollback_to_previous(rt, app_id, **kw)
    except apply.NothingToRollBack as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None


@router.post("/updates/rollback/{app_id}/preview", response_model=RollbackPreview)
def rollback_preview(app_id: str, rt: Runtime) -> Any:
    """Return what rolling back would restore; changes nothing (409 without a snapshot)."""
    return _rollback_source(rt, app_id, dry_run=True)


@router.post(
    "/updates/rollback/{app_id}", response_model=JobAccepted, status_code=202,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # fmt: skip
def rollback(app_id: str, response: Response, rt: Runtime) -> dict[str, int]:
    """Queue the rollback to the previous version (needs a recent re-auth; 409 without a snapshot)."""
    return accepted(response, _rollback_source(rt, app_id))


_OFFER_SQL = {  # fixed statements; the WHERE re-checks the offer so a concurrent check is never overwritten
    "skip": "UPDATE updates SET skipped_tag = ?, available_tag = NULL, available_version = NULL, bump = NULL"
            " WHERE app_id = ? AND available_tag = ?",
    "hold": "UPDATE updates SET held_tag = ? WHERE app_id = ? AND available_tag = ?",
}


def _set_for_offer(rt: Any, app_id: str, tag: str, action: str) -> None:
    """Skip or hold ``tag`` on every row that still offers it; 409 when no row does."""
    _installed(rt, app_id)
    with rt.db.transaction() as conn:
        n = conn.execute(_OFFER_SQL[action], (tag, app_id, tag)).rowcount
    if n == 0:
        raise ApiError(ErrorCode.CONFLICT, f"{tag} is not the offered version of {app_id}")


_SENSITIVE: dict[str, Any] = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True}}


@router.post("/updates/{app_id}/skip", response_model=TagOut, **_SENSITIVE)
def skip_version(app_id: str, body: TagBody, rt: Runtime) -> dict[str, Any]:
    """Skip the offered version: it is no longer offered until a newer one appears (409 if it is not offered)."""
    _set_for_offer(rt, app_id, body.tag, "skip")
    activity.record(rt.db, actor="operator", action="updates.skip", target=app_id, detail={"tag": body.tag})
    return {"app": app_id, "skipped_tag": body.tag}


@router.post("/updates/{app_id}/hold", response_model=TagOut, **_SENSITIVE)
def hold_version(app_id: str, body: TagBody, rt: Runtime) -> dict[str, Any]:
    """Hold the offered version: the schedule never applies it; a manual apply still can (409 if not offered)."""
    _set_for_offer(rt, app_id, body.tag, "hold")
    activity.record(rt.db, actor="operator", action="updates.hold", target=app_id, detail={"tag": body.tag})
    return {"app": app_id, "held_tag": body.tag}


@router.delete("/updates/{app_id}/hold", response_model=TagOut, **_SENSITIVE)
def unhold_version(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Clear the app's hold (a no-op without one)."""
    _installed(rt, app_id)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET held_tag = NULL WHERE app_id = ?", (app_id,))
    activity.record(rt.db, actor="operator", action="updates.unhold", target=app_id)
    return {"app": app_id, "held_tag": None}
