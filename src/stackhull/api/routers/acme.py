"""The ACME HTTP-01 webroot: ``/.well-known/acme-challenge/<token>``, unauthenticated by design."""

from __future__ import annotations

import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode

router = APIRouter()  # outside /api; the full path is on the route (see app.ROUTERS)
Runtime = Annotated[Any, Depends(get_runtime)]
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_MAX_BYTES = 4096


@router.get("/.well-known/acme-challenge/{token}", response_class=Response)
def challenge(token: str, rt: Runtime) -> Response:
    """Serve a pending challenge file as ``text/plain``; anything else is a 404."""
    webroot = (rt.paths.root / "acme" / "webroot" / ".well-known" / "acme-challenge").resolve()
    path = webroot / token
    if not _TOKEN.match(token) or path.is_symlink() or not path.is_file() or path.resolve().parent != webroot:
        raise ApiError(ErrorCode.NOT_FOUND, "not found")
    with path.open("rb") as f:
        body = f.read(_MAX_BYTES)
    return Response(body, media_type="text/plain")
