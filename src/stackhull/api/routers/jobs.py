"""``jobs`` routes: list, get, cancel and the event stream."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from stackhull.api import sse
from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.core.jobs import JobConflict
from stackhull.core.redaction import redact

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
Status = Literal["queued", "running", "succeeded", "failed", "cancelled", "interrupted"]
ActorName = Literal["operator", "scheduler", "system"]


class JobOut(BaseModel):
    """One job; the log file path stays server-side."""

    id: int
    kind: str
    app_id: str | None
    status: Status
    progress: int
    created_at: str
    started_at: str | None
    finished_at: str | None
    actor: str
    error: str | None


class JobList(BaseModel):
    """Newest first."""

    jobs: list[JobOut]


def _out(job: Any) -> dict[str, Any]:
    d = {k: getattr(job, k) for k in JobOut.model_fields}
    d["error"] = redact(d["error"]) if d["error"] else None
    return d


def _get(rt: Any, job_id: int) -> Any:
    try:
        return rt.runner.get(job_id)
    except KeyError:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown job {job_id}") from None


@router.get("/jobs", response_model=JobList)
def list_jobs(
    rt: Runtime, app_id: str | None = None, status: Status | None = None,
    kind: Annotated[str | None, Query(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9._-]*$")] = None,
    actor: ActorName | None = None,
    before: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict[str, Any]:  # fmt: skip
    """List jobs, newest first."""
    found = rt.runner.list(app_id=app_id, status=status, kind=kind, actor=actor, before=before, limit=limit)
    return {"jobs": [_out(j) for j in found]}


@router.get("/jobs/{job_id}", response_model=JobOut)
def get_job(job_id: int, rt: Runtime) -> dict[str, Any]:
    """Return one job."""
    return _out(_get(rt, job_id))


@router.post("/jobs/{job_id}/cancel", response_model=JobOut)
def cancel_job(job_id: int, rt: Runtime) -> dict[str, Any]:
    """Cancel a queued job, or flag a running one here for its next step."""
    job = _get(rt, job_id)
    if job.status in sse.TERMINAL or not rt.runner.cancel(job_id):
        raise ApiError(ErrorCode.NOT_CANCELLABLE, f"job {job_id} cannot be cancelled",
                       {"status": job.status})  # fmt: skip
    return _out(rt.runner.get(job_id))


@router.post("/jobs/{job_id}/retry", status_code=202, response_model=JobOut,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def retry_job(job_id: int, rt: Runtime, response: Response) -> dict[str, Any]:
    """Queue a fresh copy of a failed, cancelled or interrupted retriable job (recovery, not replay)."""
    _get(rt, job_id)
    try:
        new_id = rt.runner.retry(job_id)
    except JobConflict as exc:
        raise ApiError(ErrorCode.JOB_CONFLICT, str(exc)) from None
    except ValueError as exc:
        raise ApiError(ErrorCode.NOT_RETRIABLE, str(exc)) from None
    response.headers["Location"] = f"/api/jobs/{new_id}"
    return _out(rt.runner.get(new_id))


@router.get("/jobs/{job_id}/events")  # SSE: the one route without a response model
async def job_events(
    job_id: int, request: Request, rt: Runtime,
    last_event_id: Annotated[str | None, Header()] = None,
) -> StreamingResponse:  # fmt: skip
    """Stream a job's status, log lines and progress as unnamed JSON events."""
    _get(rt, job_id)
    try:
        resume = int(last_event_id or 0)
    except ValueError:
        resume = 0
    state = request.app.state
    stream = sse.job_events(
        rt.runner, sse.hub_for(request.app, rt.runner), job_id, resume,
        heartbeat=getattr(state, "sse_heartbeat", sse.HEARTBEAT),
        queue_size=getattr(state, "sse_queue_size", sse.QUEUE_SIZE),
    )  # fmt: skip
    return StreamingResponse(
        stream, media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )
