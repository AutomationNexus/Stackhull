"""Image cleanup routes: preview, then apply as a job.

A separate module because ``routers.system`` cannot import ``JobAccepted`` from ``routers.apps``
(``apps`` already imports ``ContainerStats`` from ``system``). The paths stay under ``/api/system``.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.lifecycle import cleanup

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class CleanupCandidate(BaseModel):
    """One image a cleanup would remove."""

    repo: str
    tag: str
    digest: str
    size: int
    reason: str


class KeptRollback(BaseModel):
    """The image digests kept so one app can roll back without a pull."""

    app: str
    digests: list[str]


class CleanupPreview(BaseModel):
    """What ``apply`` would do; ``preview_id`` is good for ``expires_in`` seconds."""

    preview_id: str
    candidates: list[CleanupCandidate]
    kept_rollback: list[KeptRollback]
    left_alone: int  # images of repositories StackHull does not use: never deleted
    expires_in: int


class CleanupApply(BaseModel):
    """``POST /api/system/cleanup/apply``."""

    model_config = ConfigDict(extra="forbid")
    preview_id: str


@router.post("/system/cleanup/preview", response_model=CleanupPreview)
def cleanup_preview(rt: Runtime) -> dict[str, Any]:
    """List the images a cleanup would remove; nothing is deleted."""
    return cleanup.preview(rt)


@router.post("/system/cleanup/apply", response_model=JobAccepted, status_code=202)
def cleanup_apply(body: CleanupApply, rt: Runtime, response: Response) -> dict[str, int]:
    """Start ``system.cleanup`` for a preview; an unknown or expired id is 404 ``not_found``."""
    if not rt.cleanup_previews.peek(body.preview_id):
        raise ApiError(ErrorCode.NOT_FOUND, "the cleanup preview is unknown or expired; preview again")
    job_id = rt.runner.submit(cleanup.KIND, {"preview_id": body.preview_id}, actor="operator")
    return accepted(response, job_id)
