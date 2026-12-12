"""Per-app settings for the panel: options, the login mode and the icon."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors, lan_risk_error
from stackhull.api.routers.apps import AckList, JobAccepted, _not_migrating, accepted, require_no_update
from stackhull.apps import checklist, vpn
from stackhull.apps.generations import manifest_for
from stackhull.core import activity, naming
from stackhull.lifecycle import exposure_default, exposure_move, gpu, login_guard, options, records
from stackhull.links import reconcile

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
ICON_MAX = 256 * 1024
_TYPES = {"svg": "image/svg+xml", "png": "image/png"}


class GpuModeOut(BaseModel):
    """Whether the host can serve one ``gpu`` mode; ``hint`` is the failing check's summary and fix."""

    available: bool
    hint: str | None = None


class SettingOut(BaseModel):
    """One manifest setting; its current value is ``options.settings[key]``, else the default."""

    key: str
    env: str
    container: str
    type: str
    default: bool | int | str | None = None
    choices: list[str] | None = None
    min: int | None = None
    max: int | None = None
    max_length: int
    label: str
    help: str | None = None


class OptionsOut(BaseModel):
    """The stored options; credential fields are ``{"set": bool}``."""

    app: str
    options: dict[str, Any]
    gpu_modes: dict[str, GpuModeOut] | None = None  # only for an app with the gpu capability
    settings_schema: list[SettingOut] = []  # the manifest's editable settings (empty: the panel hides the section)
    extra_env_enabled: bool = False  # the manifest takes free-form ``options.extra_env`` entries


class OptionsSaved(OptionsOut):
    """The result of a ``PUT``: nothing is redeployed."""

    changed: list[str]
    pending_redeploy: bool
    warnings: list[str] = []  # e.g. a WireGuard key shared with another app


class AuthModeIn(BaseModel):
    """The new login mode."""

    model_config = ConfigDict(extra="forbid")
    mode: str


class AuthModeOut(BaseModel):
    """The mode now in force and the app's exposure."""

    app: str
    auth_mode: str
    exposure: str


def _manifest(rt: Any, app_id: str) -> Any:
    return manifest_for(rt, app_id)  # RegistryError -> 404 (api/errors.py)


def _stored(rt: Any, m: Any) -> dict[str, Any]:
    rec = records.get_app(rt.db, m.id)
    return {"app": m.id, "options": options.view(rt, m.id, dict(rec.options) if rec else {}),
            "gpu_modes": gpu.modes(rt, m), "settings_schema": [x.model_dump(mode="json") for x in m.settings],
            "extra_env_enabled": m.settings_extra_env.enabled}  # fmt: skip


@router.get("/apps/{app_id}/options", response_model=OptionsOut)
def get_options(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Return the stored options (credentials as ``{"set": bool}``)."""
    return _stored(rt, _manifest(rt, app_id))


@router.put("/apps/{app_id}/options", response_model=OptionsSaved)
def put_options(app_id: str, body: dict[str, Any], rt: Runtime, request: Request) -> dict[str, Any]:
    """Validate and store options; an omitted credential keeps its value. Never redeploys.

    Setting a credential, or moving a kept one (the VPN endpoint, the pcd mirror), needs a recent re-auth.
    """
    m = _manifest(rt, app_id)
    require_no_update(rt, app_id)
    # ``acknowledge`` is a request control, not an option key; remove it before validation.
    acknowledge = body.pop("acknowledge", [])
    if not isinstance(acknowledge, list):
        raise field_errors({"acknowledge": ["must be a list of option paths"]}, "invalid options")
    if options.needs_reauth(rt, m, body):
        require_recent_reauth(request)
    if errors := options.validate(rt, m, body):
        raise field_errors(errors, "invalid options")
    incoming = body.get("vpn")
    if isinstance(incoming, dict):
        rec = records.get_app(rt.db, app_id)
        stored = rec.options.get("vpn") if rec and isinstance(rec.options, dict) else None
        stored = stored if isinstance(stored, dict) else None
        merged = vpn.merge_app(stored, incoming)
        if vpn.is_on(merged.get("enabled")):
            need = vpn.unacknowledged_lan_subnets(merged, stored, rt.settings.network.trusted_proxy_cidrs)
            if need and "vpn.lan_subnets" not in acknowledge:  # before anything is stored
                raise ApiError(ErrorCode.GUARDRAIL_CONFIRMATION_REQUIRED,
                               "a new LAN subnet contains the StackHull network: its apps would skip the VPN",
                               {"lan_subnets": need})
    saved = options.store(rt, m, body)
    if saved["changed"]:
        activity.record(rt.db, actor="operator", action="app.options", target=app_id,
                        detail={"changed": saved["changed"]})  # fmt: skip
    return {**_stored(rt, m), **saved}


def _state(rt: Any, m: Any) -> str:
    """Probe the app's own login readiness exactly as ``login_guard.own_login_ready`` decides it.

    A staged install answers with its setup check first and, when it also declares a ``login_check`` (autobrr),
    with that too; every other app answers with its login check.
    """
    def probe(kind: str, cache: dict[str, str]) -> str:
        job = rt.runner.run_inline(kind, {"app": m.id}, app_id=m.id, actor="operator")
        return cache.get(m.id, "unknown") if job.status == "succeeded" else "unknown"

    if m.install_auth is None:
        return probe(login_guard.CHECK_KIND, login_guard.LAST)
    state = probe(login_guard.SETUP_CHECK_KIND, login_guard.SETUP_LAST)
    if state != "on" or m.login_check is None:
        return state
    return probe(login_guard.CHECK_KIND, login_guard.LAST)


@router.put(
    "/apps/{app_id}/auth-mode", response_model=AuthModeOut,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # fmt: skip
def put_auth_mode(app_id: str, body: AuthModeIn, rt: Runtime) -> dict[str, Any]:
    """Switch the app's login mode; ``app`` needs the app's own login to be on."""
    m = _manifest(rt, app_id)
    require_no_update(rt, app_id)
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise ApiError(ErrorCode.CONFLICT, f"{app_id} is not installed")
    if body.mode not in m.auth_allowed or (body.mode == "app" and not m.own_login):
        raise field_errors({"mode": [f"{body.mode!r} is not allowed for {app_id} (allowed: {', '.join(m.auth_allowed)})"]},
                   "invalid login mode")  # fmt: skip
    if body.mode != rec.auth_mode:
        if body.mode == "app" and (state := _state(rt, m)) != "on":
            if state == "deferred":  # still on its adopted v1 image
                raise ApiError(ErrorCode.APP_LOGIN_OFF, f"{m.name}: {login_guard.DEFERRED}.", {"app": app_id})
            raise ApiError(ErrorCode.APP_LOGIN_OFF, f"{m.name}'s own login is off or could not be checked. "
                           "Turn it on in the app, then try again.", {"app": app_id})  # fmt: skip
        job = rt.runner.run_inline("edge.set_app", {"app": app_id, "auth": body.mode}, app_id=app_id,
                                   actor="operator")  # fmt: skip
        if job.status != "succeeded":
            raise ApiError(ErrorCode.CONFLICT, f"could not switch {app_id}: {job.error or job.status}")
        activity.record(rt.db, actor="operator", action="app.auth_mode", target=app_id,
                        detail={"from": rec.auth_mode, "to": body.mode})  # fmt: skip
    now = records.get_app(rt.db, app_id)
    return {"app": app_id, "auth_mode": m.effective_auth_mode(now.auth_mode), "exposure": now.exposure}


class ExposureIn(BaseModel):
    """Where to move the app; ``acknowledge`` names it once the operator was shown the risk of the landing place."""

    model_config = ConfigDict(extra="forbid")
    exposure: str = Field(min_length=1, max_length=16)
    acknowledge: AckList = []


class PortOut(BaseModel):
    """One published port of an exposure option: what the landing publishes, and what it closes."""

    container: str
    container_port: int
    proto: str
    host_port: int | None = None
    forward: Literal["required", "optional"] | None = None


class LegacyPortOut(PortOut):
    """One grandfathered published port of an internal app: the address families it binds, too."""

    families: list[str] = []


class ExposureOptionOut(BaseModel):
    """One exposure the app can be moved to: the login it would have, its risks and its address, or why it is refused."""

    exposure: str
    current: bool
    refusal: str | None = None  # why the app cannot go here, whatever is acknowledged (a sentence the panel shows as it is)
    refusal_code: Literal["not_allowed", "needs_domain", "lan_no_login"] | None = None
    auth_mode: str  # the mode the app has there
    signin: Literal[naming.SIGNIN_PRODUCT, "own", "none"]  # StackHull sign-in / the app's own login / none to speak of
    risks: list[exposure_default.LanRisk] = []  # to acknowledge before the move
    messages: dict[str, str] = {}  # the sentence of each risk
    url: str | None = None  # https address on a domain
    lan_port: int | None = None  # the host port on a LAN port
    # a factory, so the schema carries no default and the generated type keeps the new fields optional:
    # that is what makes them additive for the dashboard, whose typed fixtures predate them
    published: list[PortOut] = Field(default_factory=list)  # the host ports the landing publishes
    would_close: list[PortOut] = Field(default_factory=list)  # the current host ports the landing stops publishing


class ExposureOut(BaseModel):
    """The app's exposure and every exposure it can have, as ``exposure_move.view`` works them out."""

    app: str
    exposure: str
    auth_mode: str
    domain: bool  # the host has a domain
    # an internal app that keeps its host ports until the operator closes them; factories as above
    publish_legacy: bool = Field(default_factory=bool)
    legacy_ports: list[LegacyPortOut] = Field(default_factory=list)  # those ports
    options: list[ExposureOptionOut]


def _installed(rt: Any, app_id: str) -> Any:
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise ApiError(ErrorCode.CONFLICT, f"{app_id} is not installed")
    return rec


@router.get("/apps/{app_id}/exposure", response_model=ExposureOut)
def get_exposure(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Return where the app is and, for each exposure it could have, the sign-in, the risks and the address."""
    m = _manifest(rt, app_id)
    return exposure_move.view(rt, m, _installed(rt, app_id))


@router.put(
    "/apps/{app_id}/exposure", response_model=JobAccepted, status_code=202,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # fmt: skip
def put_exposure(app_id: str, body: ExposureIn, rt: Runtime, response: Response) -> dict[str, int]:
    """Move an installed app between internal, LAN and domain; queue the job that makes the rest follow.

    The server decides the sign-in (``exposure_move.plan``); the client only names the exposure. A move is a 422 when
    the manifest does not allow it, when ``domain`` has no domain to be on, when a LAN port would have no login behind
    it, and when the landing place is risky and the app is not in ``acknowledge`` (the install's 422). The job
    redeploys the app once, applies the edge, checks the result and puts the app back if the check fails; DNS, the
    certificate names and the app's links follow. It needs recent re-auth: a domain move puts the app on the internet.
    """
    _not_migrating(rt)
    m = _manifest(rt, app_id)
    require_no_update(rt, app_id)
    rec = _installed(rt, app_id)
    try:
        move = exposure_move.plan(m, rt.settings, rec, body.exposure)
    except exposure_move.MoveRefused as exc:
        raise field_errors({"exposure": [str(exc)]}, "invalid exposure") from None
    if not move.changed:
        raise field_errors({"exposure": [f"{m.name} is already on {body.exposure}"]}, "invalid exposure")
    try:
        exposure_move.require_acknowledged(m, move, body.acknowledge, settings=rt.settings)
    except exposure_default.LanRiskUnacknowledged as exc:
        raise lan_risk_error(exc) from None
    job_id = rt.runner.submit("edge.set_app", {"app": app_id, "exposure": body.exposure,
                                               "acknowledge": list(body.acknowledge)},
                              app_id=app_id, actor="operator")  # fmt: skip
    return accepted(response, job_id)


@router.post(
    "/apps/{app_id}/ports/close", response_model=JobAccepted, status_code=202,
    dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True},
)  # fmt: skip
def close_ports(app_id: str, rt: Runtime, response: Response) -> dict[str, int]:
    """Stop publishing a grandfathered internal app's host ports; queue ``app.close_ports``.

    The one way a published port is closed: the job clears the grandfather flag, redeploys the app and checks the
    result, and puts the flag back if the redeploy is rolled back. A 409 when the app publishes no legacy host ports
    (nothing to close). It needs recent re-auth: closing the ports takes a service off the network.
    """
    _not_migrating(rt)
    m = _manifest(rt, app_id)
    require_no_update(rt, app_id)
    rec = _installed(rt, app_id)
    if not rec.publish_legacy:
        raise ApiError(ErrorCode.CONFLICT, f"{m.name} publishes no legacy host ports: nothing to close")
    job_id = rt.runner.submit("app.close_ports", {"app": app_id}, app_id=app_id, actor="operator")
    return accepted(response, job_id)


class ChecklistItemOut(BaseModel):
    """One manual step and whether the operator ticked it."""

    id: str
    title: str
    url: str | None
    done: bool


class ChecklistOut(BaseModel):
    """The steps still worth showing for an app."""

    app: str
    items: list[ChecklistItemOut]


class ChecklistIn(BaseModel):
    """Tick or untick a step."""

    model_config = ConfigDict(extra="forbid")
    done: bool


@router.get("/apps/{app_id}/checklist", response_model=ChecklistOut)
def get_checklist(app_id: str, rt: Runtime) -> dict[str, Any]:
    """List the app's manual steps (a step is hidden once its secret exists)."""
    return {"app": app_id, "items": checklist.items(rt, _manifest(rt, app_id))}


@router.put("/apps/{app_id}/checklist/{item_id}", response_model=ChecklistOut)
def put_checklist(app_id: str, item_id: str, body: ChecklistIn, rt: Runtime) -> dict[str, Any]:
    """Tick or untick one step; the state is an activity row, reset by a reinstall."""
    m = _manifest(rt, app_id)
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise ApiError(ErrorCode.CONFLICT, f"{app_id} is not installed")
    # The "own login unconfirmed" step is computed, not declared: it can be dismissed like any other
    dynamic = item_id == checklist.LOGIN_UNCONFIRMED and checklist.login_unconfirmed(rt, app_id)
    if item_id not in {c.id for c in m.checklist} and not dynamic:
        raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} has no checklist step {item_id}")
    activity.record(rt.db, actor="operator", action=checklist.DONE if body.done else checklist.UNDONE,
                    target=checklist.target(app_id, item_id), detail=None)  # fmt: skip
    reconcile.on_checklist_changed(rt, app_id)  # a link waiting on the step follows the tick
    return {"app": app_id, "items": checklist.items(rt, m)}


@router.get("/apps/{app_id}/icon")
def icon(app_id: str, rt: Runtime) -> Response:
    """Serve a bundled app's icon; it cannot run script (nosniff, no-script CSP) and is size-capped."""
    _manifest(rt, app_id)
    found = rt.registry.icon_file(app_id)
    if found is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} has no icon")
    f, ext = found
    data = f.read_bytes()
    if len(data) > ICON_MAX:
        raise ApiError(ErrorCode.NOT_FOUND, f"{app_id} has no icon")
    return Response(data, media_type=_TYPES[ext], headers={
        "X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=3600",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})  # fmt: skip
