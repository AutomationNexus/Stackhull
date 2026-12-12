"""Link routes: list, mode, test, sync, take over, provider choice.

The reconciler (``links.reconcile``) decides everything; these routes only validate the path,
map its ``LinkError`` to the one error shape and queue the job.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.links import reconcile
from stackhull.links.reconcile import LinkError

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
_CODES = {"not_found": ErrorCode.NOT_FOUND, "conflict": ErrorCode.CONFLICT}


class ManagedRefOut(BaseModel):
    """An entry StackHull created in the consumer; mode ``off`` deletes exactly these."""

    kind: str
    id: str
    name: str


class LinkOut(BaseModel):
    """One link row; ``hint`` is set for the states the operator resolves (take over, or redeploy the consumer)."""

    id: int
    consumer: str
    provider: str
    capability: str
    mode: str
    status: str
    last_sync: str | None
    last_error: str | None
    last_writes: int
    hint: str | None
    managed: list[ManagedRefOut] = []


class ModeBody(BaseModel):
    """``PUT /api/links/{id}/mode``; the value is checked by the reconciler (422)."""

    model_config = ConfigDict(extra="forbid")
    mode: str


class SyncBody(BaseModel):
    """``POST /api/links/{id}/sync``."""

    model_config = ConfigDict(extra="forbid")
    force_secrets: bool = False


class SyncAllBody(SyncBody):
    """``POST /api/links/sync-all``; ``app`` narrows it to the links that app consumes or provides."""

    app: str | None = None


class ProviderBody(BaseModel):
    """``PUT /api/apps/{id}/links/provider``."""

    model_config = ConfigDict(extra="forbid")
    capability: str
    provider: str


class LinkJob(BaseModel):
    """The queued job; ``job_id`` is null when nothing needed doing (mode or provider unchanged)."""

    job_id: int | None


class TestOut(BaseModel):
    """The read-only link test (``writes`` is always 0); ``checked`` is false when no probe could run."""

    __test__ = False
    ok: bool
    message: str
    writes: int
    checked: bool = True


def _out(row: Any) -> dict[str, Any]:
    d: dict[str, Any] = {k: row[k] for k in LinkOut.model_fields if k not in ("hint", "managed")}
    d["managed"] = [{"kind": r.kind, "id": r.id, "name": r.name} for r in reconcile.stored_refs(row)]
    d["hint"] = (reconcile.HINT_TAKEOVER if row["status"] in ("conflict", "exists-unmanaged")
                 else reconcile.HINT_JOIN if reconcile.join_deferred(row) else None)
    return d


def _fail(exc: LinkError, field: str | None = None) -> ApiError:
    if exc.kind == "invalid":
        loc = ["body", field] if field else ["body"]
        return ApiError(ErrorCode.VALIDATION_ERROR, "request validation failed",
                        {"errors": [{"loc": loc, "msg": str(exc), "type": "value_error"}]})  # fmt: skip
    return ApiError(_CODES[exc.kind], str(exc))


def _known(rt: Any, app_id: str) -> None:
    try:
        rt.registry.get(app_id)
    except Exception:  # RegistryError: unknown app
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown app {app_id}") from None


def _job(response: Response, job_id: int | None) -> dict[str, int | None]:
    if job_id is None:
        return {"job_id": None}
    return accepted(response, job_id)


@router.get("/links", response_model=list[LinkOut])
def list_links(rt: Runtime) -> list[dict[str, Any]]:
    """Return every link row."""
    return [_out(r) for r in reconcile.rows(rt)]


@router.get("/apps/{app_id}/links", response_model=list[LinkOut])
def app_links(app_id: str, rt: Runtime) -> list[dict[str, Any]]:
    """Return the links the app consumes or provides."""
    _known(rt, app_id)
    return [_out(r) for r in reconcile.rows(rt, app_id)]


@router.put("/links/{link_id}/mode", response_model=LinkJob, status_code=202)
def put_mode(link_id: int, body: ModeBody, response: Response, rt: Runtime) -> dict[str, int | None]:
    """Set the mode; ``off`` queues the unlink and ``auto`` a sync."""
    try:
        job = reconcile.set_mode(rt, link_id, body.mode)
    except LinkError as exc:
        raise _fail(exc, "mode") from None
    response.status_code = 202 if job else 200
    return _job(response, job)


@router.post("/links/{link_id}/test", response_model=TestOut)
def test_link(link_id: int, rt: Runtime) -> dict[str, Any]:
    """Check both apps and the stored key; synchronous, at most 30 seconds, no writes."""
    try:
        return reconcile.test_link(rt, link_id)
    except LinkError as exc:
        raise _fail(exc) from None


@router.post("/links/{link_id}/sync", response_model=JobAccepted, status_code=202)
def sync_link(link_id: int, response: Response, rt: Runtime, body: SyncBody | None = None) -> dict[str, int]:
    """Queue a sync of one link."""
    try:
        reconcile.row(rt, link_id)
    except LinkError as exc:
        raise _fail(exc) from None
    job = reconcile.request_sync(rt, {"link_id": link_id}, force_secrets=(body or SyncBody()).force_secrets)
    return accepted(response, job)


@router.post("/links/{link_id}/take-over", response_model=JobAccepted, status_code=202)
def take_over(link_id: int, response: Response, rt: Runtime) -> dict[str, int]:
    """Adopt the conflicting entry (only from ``exists-unmanaged`` or ``conflict``)."""
    try:
        return accepted(response, reconcile.take_over(rt, link_id))
    except LinkError as exc:
        raise _fail(exc) from None


@router.post("/links/sync-all", response_model=JobAccepted, status_code=202)
def sync_all(response: Response, rt: Runtime, body: SyncAllBody | None = None) -> dict[str, int]:
    """Queue a sync of every link, or of one app's (the job creates that app's missing rows first)."""
    body = body or SyncAllBody()
    if body.app:
        _known(rt, body.app)
    return accepted(response, reconcile.request_sync(rt, {"app": body.app}, force_secrets=body.force_secrets))


@router.put("/apps/{app_id}/links/provider", response_model=LinkJob, status_code=202)
def put_provider(app_id: str, body: ProviderBody, response: Response, rt: Runtime) -> dict[str, int | None]:
    """Choose the provider of a ``cardinality: one`` slot; null job when it already is."""
    _known(rt, app_id)
    try:
        job = reconcile.set_provider(rt, app_id, body.capability, body.provider)
    except LinkError as exc:
        raise _fail(exc, "provider") from None
    response.status_code = 202 if job else 200
    return _job(response, job)
