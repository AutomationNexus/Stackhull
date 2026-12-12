"""The shared VPN tunnel: its settings, its members and its redeploy."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.apps import vpn
from stackhull.core import activity
from stackhull.lifecycle import shared_vpn

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]


class VpnProblem(BaseModel):
    """One reason the tunnel cannot be joined yet."""

    path: str
    message: str


class SharedVpnOut(BaseModel):
    """The shared tunnel; credential fields are ``{"set": bool}``, never a value."""

    options: dict[str, Any]
    problems: list[VpnProblem]  # empty when an app can join
    members: list[str]  # installed apps whose VPN is on
    deployed: list[str]  # the members cs-vpn was last rendered with
    running: bool
    pending_redeploy: bool  # saved settings have not reached the running tunnel


class SharedVpnSaved(SharedVpnOut):
    """The result of a ``PUT``: nothing is redeployed."""

    changed: list[str]


@router.get("/vpn", response_model=SharedVpnOut)
def get_vpn(rt: Runtime) -> dict[str, Any]:
    """Return the shared tunnel's settings, members and state."""
    return shared_vpn.view(rt)


@router.put("/vpn", response_model=SharedVpnSaved)
def put_vpn(body: dict[str, Any], rt: Runtime, request: Request) -> dict[str, Any]:
    """Validate and store the shared tunnel's settings; an omitted credential keeps its value. Never redeploys.

    Setting a credential or changing the endpoint needs a recent re-auth; the rest stays free.
    """
    if vpn.needs_reauth(shared_vpn.group(rt), body):
        require_recent_reauth(request)
    # ``acknowledge`` is a request control, not a tunnel field; remove it before validation.
    acknowledge = body.pop("acknowledge", [])
    if not isinstance(acknowledge, list):
        raise field_errors({"acknowledge": ["must be a list of option paths"]}, "invalid VPN settings")
    if errors := shared_vpn.validate(rt, body):
        raise field_errors(errors, "invalid VPN settings")
    stored = shared_vpn.group(rt)
    need = vpn.unacknowledged_lan_subnets(vpn.merge(stored, body), stored,
                                          rt.settings.network.trusted_proxy_cidrs)  # fmt: skip
    if need and "vpn.lan_subnets" not in acknowledge:  # before anything is stored
        raise ApiError(ErrorCode.GUARDRAIL_CONFIRMATION_REQUIRED,
                       "a new LAN subnet contains the StackHull network: its apps would skip the VPN",
                       {"lan_subnets": need})
    saved = shared_vpn.store(rt, body)
    if saved["changed"]:
        activity.record(rt.db, actor="operator", action="vpn.options", target=shared_vpn.ID,
                        detail={"changed": saved["changed"]})  # fmt: skip
    return {**shared_vpn.view(rt), **saved}


@router.post("/vpn/redeploy", response_model=JobAccepted, status_code=202)
def redeploy_vpn(rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``vpn.redeploy``: re-render ``cs-vpn`` and restart every member onto it."""
    return accepted(response, rt.runner.submit("vpn.redeploy", {}, actor="operator"))


class VpnVerifyIn(BaseModel):
    """Optional ``vpn.verify`` input: the bypass probe's target (default: gluetun's own health target)."""

    model_config = ConfigDict(extra="forbid")
    target: str | None = Field(default=None, pattern=r"^[A-Za-z0-9.\-:\[\]_]{1,253}:[0-9]{1,5}$")


# It probes inside every VPN app's namespace and may connect to an operator-given target, so a panel session
# needs a recent re-auth. The CLI's local token passes; the panel's client opens its re-auth dialog
# on ``reauth_required`` and retries once. (A comment, not the docstring: that is the OpenAPI description.)
@router.post("/vpn/verify", response_model=JobAccepted, status_code=202,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def verify_vpn(rt: Runtime, response: Response, body: VpnVerifyIn | None = None) -> dict[str, int]:
    """Queue ``vpn.verify``: the leak self-test of every VPN app; its log is a table with no addresses in it."""
    params = {"target": body.target} if body and body.target else {}
    return accepted(response, rt.runner.submit("vpn.verify", params, actor="operator"))
