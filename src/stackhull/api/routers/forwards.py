"""``/api/system/forwards``: the ports that need a router forward, and the hand-tick."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.net import forward

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class CellOut(BaseModel):
    """One cell of a forward's matrix (family x vantage); ids and codes only, never an address."""

    cell: Literal["v4_tunnel", "v6_tunnel", "v4_hairpin", "v6_hairpin"]
    family: Literal["v4", "v6"]
    vantage: Literal["tunnel", "hairpin"]
    state: Literal["verified", "failed", "inconclusive", "no_vantage", "config_ok", "config_bad"]
    reason: str | None = None  # why it is not live (or, for config_bad, what is wrong)
    proof: Literal["arrival", "tls", "http-acme", "tcp", "quic"] | None = None  # what verified it
    since: str | None = None  # when this state began
    checked_at: str | None = None
    live_at: str | None = None  # the last live (verified) result


class ForwardOut(BaseModel):
    """One port that needs a forward; it never names an address or a domain."""

    id: str
    app: str
    port: int
    proto: Literal["tcp", "udp"]
    need: Literal["required", "optional"]
    probe: Literal["tls", "http-acme", "tcp", "quic", "none"]
    families: list[str]
    verifiable: bool
    state: Literal["open", "verified", "broken", "done"]
    open: bool
    reason: Literal["no_vantage", "unreachable", "untested", "config_bad"] | None = None  # why an open port is not proven
    vantage: Literal["tunnel", "inside"] | None = None
    label: str | None = None  # "verified from outside" | "verified from inside"
    since: str | None = None
    cells: list[CellOut] = Field(default_factory=list)  # last matrix; optional in the schema
    proven: list[str] = Field(default_factory=list)  # families with a verified cell (all of them = verified)


class ForwardsOut(BaseModel):
    """Every forward notice, sorted by app and port."""

    forwards: list[ForwardOut]


class ForwardIn(BaseModel):
    """Hand-tick (``done: true``) or untick a forward."""

    model_config = ConfigDict(extra="forbid")

    done: bool


@router.get("/system/forwards", response_model=ForwardsOut)
def get_forwards(rt: Runtime) -> dict[str, Any]:
    """List the ports that need a router forward and their state (no probe runs here)."""
    return {"forwards": forward.notices(rt)}


@router.put("/system/forwards/{app_id}/{port}/{proto}", response_model=ForwardsOut)
def put_forward(app_id: str, port: int, proto: str, body: ForwardIn, rt: Runtime) -> dict[str, Any]:
    """Tick a forward done (no probe reopens it) or untick it; the state is an activity row."""
    found = next((t for t in forward.targets(rt) if t.id == f"{app_id}:{port}/{proto}"), None)
    if found is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no forward notice {app_id} {port}/{proto}")
    forward.tick(rt, found, body.done)
    return {"forwards": forward.notices(rt)}
