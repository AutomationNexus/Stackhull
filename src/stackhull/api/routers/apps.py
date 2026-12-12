"""``apps`` routes: list, get, install and remove (preview, apply) and the power actions."""

from __future__ import annotations

import time
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from stackhull.api import sse
from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors, lan_risk_error
from stackhull.apps import custom, vpn
from stackhull.apps import switch as app_switch
from stackhull.apps.generations import manifest_for
from stackhull.apps.manifest import ID_RE, secret_label
from stackhull.api.routers.system import ContainerStats
from stackhull.core import activity
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.stats import sampler_for
from stackhull.lifecycle import exposure_default, external_routes, options, preview, records, route_takeover, status
from stackhull.lifecycle.health import container_name
from stackhull.lifecycle.install import (
    kernel_modules_message,
    missing_kernel_modules,
    modules_detail,
    one_shot_inputs,
)
from stackhull.lifecycle.order import install_plan, removal_blockers
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.lifecycle.remove import remove_preview
from stackhull.net.ports import APP_LABEL

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]

# An ``apps`` list of a request body is bounded before the handler runs: an app id is spelled as a
# manifest spells it (at most 32 characters), and no real selection comes near 64 of them
MAX_APPS = 64
AppId = Annotated[str, Field(min_length=1, max_length=32, pattern=ID_RE.pattern)]
# the apps whose risk the operator was shown, as a request body carries them
AckList = Annotated[list[AppId], Field(max_length=MAX_APPS)]


class SwitchInfo(BaseModel):
    """An app's switchable group: who is in it, who holds it and who can be switched from."""

    group: str
    title: str
    exclusive: bool
    members: list[str]
    installed_member: str | None
    parked_by: str | None
    can_switch_from: list[str]


class GroupConflictOut(BaseModel):
    """What blocks an install: the exclusive group and the member that holds it."""

    group: str
    installed: str
    message: str


class AppSummary(BaseModel):
    """One catalog app with its live state."""

    id: str
    name: str
    group: str
    installed: bool
    state: str
    unhealthy: bool = False  # a running container reports an unhealthy healthcheck (the state alone reads running)
    url: str | None = None  # a domain app's HTTPS address
    lan_port: int | None = None  # a lan app's published host port
    update_available: bool = False  # any container has an available digest or version
    update_manual_only: bool = False  # every available update is manual only: a floating tag's digest
    source: Literal["bundled", "custom", "fixture", "pack"] = "bundled"  # the catalog source
    has_icon: bool = False  # GET /api/apps/{id}/icon serves one (bundled apps only)
    switch: SwitchInfo | None = None  # the app's switchable group, when it is in one
    # where a new install lives when nothing is chosen (the manifest default, or LAN on a host with no
    # domain); null: it needs a domain
    install_exposure: Literal["internal", "lan", "domain"] | None = None
    needs_domain: bool = False
    # the risks of that new install (a LAN port with no login, a first-visitor admin, no https) and the
    # sentence of each risk the app has on a LAN port; a new install with a risk needs the app in ``acknowledge``.
    # a domain with no SSO in front (``auth: app``) has the first-visitor risk too, and
    # ``domain_risk_messages`` are the sentences the app has on a domain once it runs on its own login. The field
    # names keep the LAN name they shipped under.
    lan_risks: list[exposure_default.LanRisk] = []
    lan_risk_messages: dict[str, str] = {}
    domain_risk_messages: dict[str, str] = {}
    # an internal app that keeps the host ports it published before ports followed the exposure
    publish_legacy: bool = False
    # Phase 5: the host features the manifest declares (``certs``, ``gpu``, ``vpn``), for the store's compatibility
    # badges, and its one advisory line about what an install costs (as on ``InstallPreview``)
    capabilities: list[str] = []
    install_note: str | None = None


class AppList(BaseModel):
    """Sorted by id."""

    apps: list[AppSummary]


class DeploymentOut(BaseModel):
    """The active deployment."""

    rev: int
    status: str
    images: dict[str, Any]
    created_at: str | None


class ContainerOut(BaseModel):
    """One container of the app."""

    name: str
    state: str | None
    health: str | None
    started_at: str | None


class LastJob(BaseModel):
    """The newest job of the app."""

    id: int
    kind: str
    status: str
    finished_at: str | None


class AppBind(BaseModel):
    """One effective host bind (a ``ports`` row)."""

    container: str
    container_port: int
    proto: str
    family: str
    host_ip: str
    host_port: int


class AppAddress(BaseModel):
    """One static address (an ``addresses`` row)."""

    container: str
    network: str
    family: str
    address: str


class AppDetail(BaseModel):
    """``cs status <app>`` plus the manifest facts."""

    id: str
    name: str
    group: str
    requires: list[str]
    installed: bool
    has_icon: bool = False
    capabilities: list[str] = []  # the host capabilities the manifest declares: certs, gpu, vpn
    manifest_version: int | None
    deployment: DeploymentOut | None
    containers: list[ContainerOut]
    last_job: LastJob | None
    binds: list[AppBind]
    addresses: list[AppAddress]
    vpn_namespace_stale: bool = False  # restart the app: it holds a replaced gluetun's namespace
    vpn_applied: bool = True  # false: the main container is not in a tunnel namespace although the VPN is on
    vpn_unsupported: str | None = None  # why it cannot run behind a VPN; null when it can


class InstallPreview(BaseModel):
    """What an install would do; ``order`` ends with the app itself."""

    app: str
    installed: bool
    missing_requires: list[str]
    order: list[str]
    capabilities: list[str] = []  # as on AppDetail
    vpn_unsupported: str | None = None  # as on AppDetail
    conflict: GroupConflictOut | None = None  # an exclusive switch group already holds a member
    one_shot: list[str] = []  # secrets the install needs as input
    one_shot_labels: dict[str, str] = {}  # their human names, keyed like ``one_shot``
    requires: list[dict[str, Any]] = []  # the five sections of the panel's install dialog
    will_connect_to: list[dict[str, str]] = []
    route_takeovers: list[str] = []  # stored external route hosts this app serves (a takeover may replace)
    storage: dict[str, Any] = {}
    exposure: dict[str, Any] = {}
    auth: dict[str, Any] = {}
    # the manifest's one advisory line about the install's cost (Immich's RAM); shown, never a gate
    install_note: str | None = None
    # the host ports this install would clash over (the holder, the hint, and a lan web port's move)
    port_conflicts: list[dict[str, Any]] = []


class InstallRequest(BaseModel):
    """Install options."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    with_requires: bool = False
    secrets: dict[str, SecretStr] = {}  # one-shot inputs by name; stored before the job, never in its params
    exposure: str | None = None  # install-time choices; refused for an installed app
    auth_mode: str | None = None
    options: dict[str, Any] | None = None  # the PUT /options body; stored before the job, never in its params
    take_over_route: str | None = None  # an external route host this app takes over (restored on failure)
    import_: str | None = Field(default=None, alias="import")  # a tar in the state dir's imports/ to seed config
    # a new app that lands on a risky placement (``exposure_default.exposure_risks``: a LAN port, or a domain
    # with no SSO in front) must be named here; the dialog sends it once it has shown the warning. An app with no
    # risk, or one that is installed already, is ignored. The job enforces it too
    acknowledge: AckList = []


class RemovePreview(BaseModel):
    """What a remove would do and keep, one line each."""

    app: str
    lines: list[str]
    required_by: list[str]
    links: list[dict[str, Any]] = []  # what the app provides, with the refs the remove would delete
    releases: dict[str, Any] = {}
    keeps: str = ""


class AppDependents(BaseModel):
    """Who a stop or restart of this app would affect; every list is sorted app ids."""

    app: str
    required_by: list[str]
    linked_by: list[str]
    confirm_required: bool


class JobAccepted(BaseModel):
    """The job that was queued."""

    job_id: int


def _manifest(rt: Any, app_id: str) -> Any:
    try:
        return manifest_for(rt, app_id)
    except Exception:  # RegistryError: unknown app
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown app {app_id}") from None


def require_no_update(rt: Any, app_id: str) -> None:
    """409 while the app's update or rollback runs: a config write now is lost on rollback."""
    from stackhull.updates import apply  # late: the updates package imports this layer's peers

    if apply.in_progress(rt, app_id):
        raise ApiError(ErrorCode.CONFLICT, f"an update of {app_id} is in progress; try again when it finishes",
                       {"app": app_id})  # fmt: skip


def accepted(response: Response, job_id: int) -> dict[str, int]:
    """Answer 202 with the job's id and ``Location``."""
    response.status_code = 202
    response.headers["Location"] = f"/api/jobs/{job_id}"
    return {"job_id": job_id}


def _not_migrating(rt: Any) -> None:
    from stackhull.migrate.ledger import is_running  # inside: migrate imports lifecycle

    if is_running(rt.paths.root):
        raise ApiError(ErrorCode.MIGRATION_RUNNING, "a migration is running; try again when it has finished")


def _submit(rt: Any, response: Response, kind: str, app_id: str, **params: Any) -> dict[str, int]:
    job_id = rt.runner.submit(kind, {"app": app_id, **params}, app_id=app_id, actor="operator")
    return accepted(response, job_id)


def _missing(rt: Any, app_id: str) -> tuple[list[str], list[str]]:
    plan = install_plan(rt.registry, app_id, records.installed_apps(rt.db))
    return plan[:-1], plan


@router.get("/apps", response_model=AppList)
def list_apps(rt: Runtime, installed: bool | None = None) -> dict[str, Any]:
    """List the catalog, optionally only installed (or only not installed) apps."""
    apps = status.app_summaries(rt, links=True)["apps"]
    flags = {r["id"]: bool(r["publish_legacy"])
             for r in rt.db.connection().execute("SELECT id, publish_legacy FROM apps")}  # fmt: skip
    for a in apps:
        a["publish_legacy"] = flags.get(a["id"], False)  # the row's flag, which the summary does not carry
        if a["state"] == status.DEFINITION_MISSING:  # an installed app the registry no longer ships has no manifest facts
            a["capabilities"], a["install_note"] = [], None
            continue
        m = manifest_for(rt, a["id"])  # from the in-memory registry: the manifest facts the store badges read
        a["capabilities"], a["install_note"] = list(m.capabilities), m.install_note
    return {"apps": [a for a in apps if installed is None or a["installed"] == installed]}


@router.get("/apps/{app_id}", response_model=AppDetail)
def get_app(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Return one app's record, deployment, containers and last job."""
    m = _manifest(rt, app_id)
    return {**status.app_status(rt, app_id), "name": m.name, "group": m.group,
            "requires": list(m.requires), "capabilities": list(m.capabilities),
            "vpn_unsupported": vpn.unsupported(m)}  # fmt: skip


@router.post("/apps/{app_id}/install/preview", response_model=InstallPreview)
def install_preview(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Show what an install would add."""
    m = _manifest(rt, app_id)
    missing, plan = _missing(rt, app_id)
    inputs = one_shot_inputs(rt, m)
    return {"app": app_id, "installed": app_id in records.installed_apps(rt.db),
            "missing_requires": missing, "order": plan, "capabilities": list(m.capabilities),
            "vpn_unsupported": vpn.unsupported(m),
            "one_shot": [x.name for x in inputs], "one_shot_labels": {x.name: secret_label(x.name, x.label) for x in inputs},
            "route_takeovers": [h for h in external_routes.manifest_hosts(m)
                                if external_routes.get_route(rt.db, h) is not None],
            **preview.install_sections(rt, m)}  # fmt: skip


def _takeover_options(rt: Any, m: Any, body: InstallRequest, installed: bool, request: Request) -> dict[str, str]:
    """Validate ``take_over_route`` and ``import``; return the job params they add (422 per field)."""
    errors: dict[str, list[str]] = {}
    params: dict[str, str] = {}
    if (body.take_over_route or body.import_) and installed:
        raise ApiError(ErrorCode.CONFLICT, f"{m.id} is installed; take_over_route and import are for a new install")
    if body.take_over_route:
        host = route_takeover.normalize_host(rt, body.take_over_route)
        if why := route_takeover.check_request(rt, m.id, host):
            errors["body.take_over_route"] = [why]
        else:
            params["take_over_route"] = host
    if body.import_:
        if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in body.import_):
            errors["body.import"] = ["the import file name holds a control character"]
        else:
            try:
                params["import"] = str(route_takeover.check_import(rt, m.id, body.import_))
            except (LifecycleError, ValueError, OSError) as exc:
                errors["body.import"] = [str(exc)]
    if errors:
        raise field_errors(errors, "invalid install options")
    if body.import_:
        require_recent_reauth(request)  # an import writes the operator's data into the app: it needs a recent re-auth
    return params


def _chosen(body: InstallRequest) -> dict[str, str]:
    """Return the install-time ``exposure`` and ``auth_mode`` the request chose (the job's ``choices``)."""
    return {k: v for k, v in (("exposure", body.exposure), ("auth_mode", body.auth_mode)) if v is not None}


def _require_acknowledged(placed: Any, acknowledge: Any, settings: Any) -> None:
    """Answer the 422 of a new app on a risky placement that ``acknowledge`` does not cover.

    ``placed`` are ``(manifest, exposure, auth_mode, options)`` rows (``exposure_default.placement``); the options
    are the merge the install will store, so an ``internal`` landing that closes host ports is a risk too.
    The install and the switch share it, so both answer the same code and shape; the job enforces the same rule
    (``install.require_risk_acknowledged``).
    """
    try:
        exposure_default.require_acknowledged(placed, acknowledge, settings=settings)
    except exposure_default.LanRiskUnacknowledged as exc:
        raise lan_risk_error(exc) from None


def _choices(rt: Any, m: Any, body: InstallRequest, request: Request) -> dict[str, str] | None:
    """Validate the install-time settings, store the options and return the job's ``choices`` (no option values)."""
    chosen = _chosen(body)
    if not chosen and not body.options:
        return None
    if m.id in records.installed_apps(rt.db):
        raise ApiError(ErrorCode.CONFLICT, f"{m.id} is installed; change it from its Settings tab")
    given = body.options or {}
    errors = {k: ["set it on the install request, not in options"] for k in chosen if k in given}
    errors = errors or options.validate(rt, m, {**given, **chosen}, installing=True)
    if errors:
        raise field_errors(errors, "invalid install settings")
    if (chosen.get("auth_mode") == "app" and m.auth.default != "app") or options.needs_reauth(rt, m, given):
        require_recent_reauth(request)  # the same re-auth rule as the Login toggle; credentials as PUT /options
    if given and (saved := options.store(rt, m, given))["changed"]:
        activity.record(rt.db, actor="operator", action="app.options", target=m.id,
                        detail={"changed": saved["changed"]})  # fmt: skip
    return chosen or None


@router.post("/apps/{app_id}/install", response_model=JobAccepted, status_code=202)
def install(
    app_id: str, rt: Runtime, response: Response, request: Request, body: InstallRequest = InstallRequest()
) -> dict[str, int]:  # fmt: skip
    """Queue an install job; missing requires need ``with_requires``.

    ``exposure``, ``auth_mode`` and ``options`` are the dialog's Advanced settings for a new install (a 409 once
    installed). With no domain a new install takes the LAN fallback of ``exposure_default``; an app that needs a
    domain and has no ``exposure`` chosen is a 422. A new app (a missing ``requires`` too) that lands on a
    risky placement (a LAN port, or a domain with no SSO in front) and is not in ``acknowledge`` is a 422 naming the
    apps and risks; the job refuses it as well, so a stale row or a retry cannot get past it. ``auth_mode: app``
    needs recent re-auth unless it is the manifest's default. The app is not up yet,
    so no login check runs here: ``login_guard`` checks it after the job succeeds and sends it back to SSO if the
    app's own login is off. Option values (and their credentials) never enter the job params.
    """
    _not_migrating(rt)
    m = _manifest(rt, app_id)
    missing, plan = _missing(rt, app_id)
    if missing and not body.with_requires:
        raise ApiError(ErrorCode.REQUIRES_MISSING, f"{app_id} requires: {', '.join(missing)}",
                       {"missing": missing})  # fmt: skip
    installed = app_id in records.installed_apps(rt.db)
    for new in plan:  # before anything is stored or queued
        if clash := app_switch.group_conflict(rt, new):
            raise ApiError(ErrorCode.GROUP_CONFLICT, clash.message, clash.detail)
    if not installed and (absent := missing_kernel_modules(rt, plan)):  # refused before queuing
        raise ApiError(ErrorCode.VALIDATION_ERROR, kernel_modules_message(absent), modules_detail(absent))
    if not installed:  # no domain and nothing chosen leaves the app with no route; refuse before anything is stored
        for new in plan:
            if (body.exposure is None or new != app_id) and exposure_default.needs_domain(
                found := rt.registry.get(new), rt.settings
            ):
                raise ApiError(ErrorCode.VALIDATION_ERROR, exposure_default.needs_domain_message(found), {"apps": [new]})
    if not installed:  # a risky placement needs the operator's acknowledgement; refuse before anything is stored
        chosen = _chosen(body)
        placed = []
        for new in plan:
            found = rt.registry.get(new)
            existing = records.get_app(rt.db, new)
            # the same merge the install will store, so a closing port is judged here too (the job re-checks)
            choices = ({**chosen, "options": options.effective(existing.options if existing else {}, body.options or {})}
                       if new == app_id else None)  # fmt: skip
            placed.append((found, *exposure_default.placement(found, rt.settings, existing, choices)))
        _require_acknowledged(placed, body.acknowledge, rt.settings)
    if body.secrets and installed:  # it would stay in .env: nothing spends it
        raise ApiError(ErrorCode.CONFLICT, f"{app_id} is installed; one-shot inputs are for a new install only")
    specs = {x.name: x for x in m.secrets if x.one_shot}
    if unknown := sorted(set(body.secrets) - set(specs)):
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"{app_id} takes no input named: {', '.join(unknown)}")
    if m.group == "custom" and (open_ := custom.unconfirmed(rt, m.id)):  # before anything is stored or queued
        raise ApiError(ErrorCode.GUARDRAIL_CONFIRMATION_REQUIRED, f"{m.id} needs its guardrails confirmed again",
                       {"guardrails": [g.model_dump() for g in open_]})  # fmt: skip
    takeover = _takeover_options(rt, m, body, installed, request)  # before anything is stored
    choices = _choices(rt, m, body, request)
    for name, value in body.secrets.items():  # the value never goes into the job params or its log
        rt.secrets.set(f"{app_id}.{name}", value.get_secret_value(), kind=specs[name].kind, owner_app=app_id)
    params: dict[str, Any] = {"choices": choices} if choices else {}
    params.update(takeover)
    return _submit(rt, response, "app.install", app_id, with_requires=body.with_requires,
                   acknowledge=list(body.acknowledge), **params)  # the job enforces the acknowledgement too


@router.post("/apps/{app_id}/takeover/undo", response_model=JobAccepted, status_code=202)
def takeover_undo(app_id: str, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the undo of an install's external route takeover (within 7 days): remove the app, restore the route."""
    _not_migrating(rt)
    _manifest(rt, app_id)
    try:
        route_takeover.check_undo(rt, app_id)
    except LifecycleError as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    return _submit(rt, response, "app.takeover_undo", app_id)


def _refuse_builtin(manifest: Any) -> None:
    if manifest.group == "builtin":
        raise ApiError(ErrorCode.BUILTIN_APP, f"{manifest.id} is built in and cannot be removed")


def _blockers(rt: Any, app_id: str) -> list[str]:
    return removal_blockers(rt.registry, app_id, records.installed_apps(rt.db))


@router.post("/apps/{app_id}/remove/preview", response_model=RemovePreview)
def remove_preview_route(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Show what a remove would do and keep."""
    _refuse_builtin(_manifest(rt, app_id))
    return {"app": app_id, "lines": remove_preview(rt, app_id), "required_by": _blockers(rt, app_id),
            **preview.remove_sections(rt, app_id)}  # fmt: skip


@router.post("/apps/{app_id}/remove", response_model=JobAccepted, status_code=202)
def remove(app_id: str, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue a remove job unless an installed app requires this one."""
    _not_migrating(rt)
    _refuse_builtin(_manifest(rt, app_id))
    if blockers := _blockers(rt, app_id):
        raise ApiError(ErrorCode.HAS_DEPENDENTS, f"{app_id} is required by: {', '.join(blockers)}",
                       {"required_by": blockers})  # fmt: skip
    return _submit(rt, response, "app.remove", app_id)


# -- switch --------------------------------------------------------------------------------


class SwitchPorts(BaseModel):
    """``<port>/<proto>`` strings: only ``from`` held them, only ``to`` binds them, or both."""

    released: list[str]
    new: list[str]
    shared: list[str]


class SwitchPreviewOut(BaseModel):
    """What a switch from ``from_app`` to ``to_app`` does; the confirm repeats ``preview_hash``."""

    from_app: str
    to_app: str
    group: str
    title: str
    carries: list[str]
    drops: list[str]
    files: list[dict[str, Any]]  # src, dst, kind, required, present
    ports: SwitchPorts
    forwards: dict[str, list[dict[str, Any]]]  # new (each starts unverified) | no_longer_needed
    dns: dict[str, Any]  # mode, group_name, names_added, names_dropped, aliases_added, aliases_kept
    relinks: list[dict[str, Any]]  # consumer, capability, to_provides
    keep_days: int
    rollback_note: str
    warnings: list[str]
    preview_hash: str


class SwitchRequest(BaseModel):
    """The confirm: the app switched from, the preview's hash and the rollback window shown."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_: str = Field(alias="from")
    preview_hash: str = Field(min_length=1, max_length=128)
    keep_days: int = Field(default=7, ge=1, le=365)
    # the target is a new install, so a risky placement of it needs the operator's acknowledgement (a 422)
    acknowledge: AckList = []


def _switch_pair(rt: Any, from_id: str, to_id: str) -> Any:
    """Refuse a pair that cannot be switched; return the recipe."""
    from_m, to_m = _manifest(rt, from_id), _manifest(rt, to_id)
    if from_id == to_id or from_m.switch is None or to_m.switch is None or from_m.switch.group != to_m.switch.group:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"{from_id} and {to_id} are not in one switch group")
    recipe = app_switch.recipe(rt.registry, from_id, to_id)
    if recipe is None:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"{to_id} has no recipe to switch from {from_id}",
                       {"group": to_m.switch.group})  # fmt: skip
    installed = records.installed_apps(rt.db)
    if from_id not in installed:
        raise ApiError(ErrorCode.CONFLICT, f"{from_id} is not installed", {"app": from_id})
    if to_id in installed:
        raise ApiError(ErrorCode.CONFLICT, f"{to_id} is already installed", {"app": to_id})
    return recipe


def _switch_refusals(rt: Any, from_id: str, to_id: str) -> None:
    """Refuse, with their own codes, what phase 0 would refuse that the operator can act on (nothing is queued)."""
    from stackhull.lifecycle import switch_state  # inside: lifecycle imports peers of this layer

    sw = rt.registry.get(to_id).switch
    installed = records.installed_apps(rt.db)
    if (busy := switch_state.active_for_group(rt.db, sw.group)) is not None:
        raise ApiError(ErrorCode.GROUP_CONFLICT, f"the {sw.group} group already has a switch ({busy.from_app} -> "
                       f"{busy.to_app}, {busy.state}); roll it back or finalize it first",
                       {"group": sw.group, "installed": busy.from_app, "switch_id": busy.id})  # fmt: skip
    if sw.exclusive:
        for other in app_switch.members(rt.registry, sw.group):
            if other not in (from_id, to_id) and other in installed:
                raise ApiError(ErrorCode.GROUP_CONFLICT, f"{other} is also installed in the {sw.group} group; "
                               "remove it first", {"group": sw.group, "installed": other})  # fmt: skip
    if blockers := removal_blockers(rt.registry, from_id, installed):
        raise ApiError(ErrorCode.HAS_DEPENDENTS, f"{from_id} is required by: {', '.join(blockers)}",
                       {"required_by": blockers})  # fmt: skip
    if missing := install_plan(rt.registry, to_id, [a for a in installed if a != from_id])[:-1]:
        raise ApiError(ErrorCode.REQUIRES_MISSING, f"{to_id} requires: {', '.join(missing)}",
                       {"missing": missing})  # fmt: skip


@router.get("/apps/{app_id}/switch/preview", response_model=SwitchPreviewOut)
def switch_preview_route(
    app_id: str, rt: Runtime, from_: Annotated[str, Query(alias="from")],
    keep_days: Annotated[int, Query(ge=1, le=365)] = 7,
) -> dict[str, Any]:  # fmt: skip
    """Show what switching ``from`` to this app does (read-only); a busy group is one of its warnings."""
    from stackhull.lifecycle import switch_preview  # inside: lifecycle.switch imports the install path

    _switch_pair(rt, from_, app_id)
    return switch_preview.build(rt, from_, app_id, keep_days).as_dict()


@router.post("/apps/{app_id}/switch", response_model=JobAccepted, status_code=202,
             dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def switch(app_id: str, body: SwitchRequest, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue an ``app.switch`` job from ``from`` to this app: the confirm of an unchanged preview.

    409 ``preview_stale`` when ``preview_hash`` is not the hash of the preview now, so the operator previews again.
    """
    from stackhull.lifecycle import switch_preview

    _not_migrating(rt)
    _switch_pair(rt, body.from_, app_id)
    _switch_refusals(rt, body.from_, app_id)
    target = rt.registry.get(app_id)  # a new install of the target: its placement may be risky
    _require_acknowledged([(target, *exposure_default.placement(target, rt.settings, records.get_app(rt.db, app_id), None))],
                          body.acknowledge, rt.settings)  # fmt: skip
    if body.preview_hash != switch_preview.build(rt, body.from_, app_id, body.keep_days).preview_hash:
        raise ApiError(ErrorCode.PREVIEW_STALE, "the switch preview is stale: preview it again and confirm",
                       {"from": body.from_, "to": app_id})  # fmt: skip
    return _submit(rt, response, "app.switch", app_id, **{"from": body.from_, "to": app_id, "keep_days": body.keep_days,
                   "preview_hash": body.preview_hash, "acknowledge": list(body.acknowledge)})  # fmt: skip


class AppStats(BaseModel):
    """The cached figures of one app's running containers; ``age_seconds`` is null before the first sample."""

    containers: list[ContainerStats]
    age_seconds: float | None


@router.get("/apps/{app_id}/stats", response_model=AppStats)
def app_stats(app_id: str, request: Request, rt: Runtime) -> dict[str, Any]:
    """Return the sampler's cached rows for this app; never waits on the Docker daemon."""
    _manifest(rt, app_id)
    rows, age = sampler_for(request.app, rt.docker).poll()
    return {"containers": [r for r in rows if r["app"] == app_id], "age_seconds": age}


def app_container(rt: Any, app_id: str, key: str) -> str:
    """Resolve a container key of this app to its name; only a managed container carrying the app's label counts."""
    name = container_name(app_id, key)
    found = rt.docker.list_containers({MANAGED_LABEL: "true", APP_LABEL: app_id}, all=True)
    if name not in {c.name for c in found}:
        raise ApiError(ErrorCode.NOT_FOUND, f"app {app_id} has no container {key}")
    return name


@router.get("/apps/{app_id}/logs")
async def app_logs(
    app_id: str, request: Request, rt: Runtime,
    container: str = "main", tail: Annotated[int, Query(ge=0)] = 200, follow: bool = False,
    since: Annotated[int, Query(ge=0, le=2_592_000)] | None = None,
    grep: Annotated[str, Query(max_length=200)] = "",
) -> StreamingResponse:  # fmt: skip
    """Stream a container's log as unnamed JSON events (``log``, then ``end`` or ``error``).

    ``since`` looks back that many seconds (``tail`` still counts before ``grep``); ``grep`` drops lines
    that do not contain it as a plain substring, applied after redaction.
    """
    _manifest(rt, app_id)
    name = await run_in_threadpool(app_container, rt, app_id, container)
    session = getattr(request.state, "session", None)
    release = request.app.state.log_streams.acquire(getattr(session, "id_hash", None) or "operator")
    if release is None:
        raise ApiError(ErrorCode.RATE_LIMITED, "too many open log streams",
                       {"limit": sse.MAX_STREAMS})  # fmt: skip
    tail = min(tail, sse.TAIL_CAP)
    since_epoch = int(time.time()) - since if since else None
    stream = sse.log_events(
        lambda: rt.docker.log_stream(name, tail=tail, follow=follow, since=since_epoch), release,
        heartbeat=getattr(request.app.state, "sse_heartbeat", sse.HEARTBEAT), grep=grep,
    )  # fmt: skip
    return StreamingResponse(stream, media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


def _dependents(rt: Any, app_id: str) -> dict[str, Any]:
    """Read-only: who a stop or restart of ``app_id`` takes down (no lock, no Docker call)."""
    from stackhull.links import reconcile  # inside: links imports lifecycle

    installed = set(records.installed_apps(rt.db))
    required_by = sorted(_blockers(rt, app_id))
    linked_by = sorted(a for a in reconcile.active_consumers_of(rt, app_id) if a in installed and a != app_id)
    return {"app": app_id, "required_by": required_by, "linked_by": linked_by,
            "confirm_required": bool(required_by or linked_by)}  # fmt: skip


@router.get("/apps/{app_id}/dependents", response_model=AppDependents)
def app_dependents(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Preview the apps a stop or restart would affect."""
    _manifest(rt, app_id)
    return _dependents(rt, app_id)


def _action(verb: str, *, guarded: bool = False) -> None:
    kind = f"app.{verb}"

    def submit(app_id: str, rt: Runtime, response: Response) -> dict[str, int]:
        _manifest(rt, app_id)
        return _submit(rt, response, kind, app_id)

    def guarded_submit(app_id: str, rt: Runtime, response: Response, confirm: bool = False) -> dict[str, int]:
        _manifest(rt, app_id)
        if not confirm and (d := _dependents(rt, app_id))["confirm_required"]:
            ids = sorted({*d["required_by"], *d["linked_by"]})
            raise ApiError(ErrorCode.HAS_DEPENDENTS, f"{app_id} is needed by: {', '.join(ids)}",
                           {k: d[k] for k in ("required_by", "linked_by")})  # fmt: skip
        return _submit(rt, response, kind, app_id)

    endpoint = guarded_submit if guarded else submit
    endpoint.__name__ = endpoint.__qualname__ = f"app_{verb}"
    endpoint.__doc__ = f"Queue an ``{kind}`` job." + (" Needs ``confirm=true`` when other apps depend on this one." if guarded else "")
    router.add_api_route(f"/apps/{{app_id}}/{verb}", endpoint, methods=["POST"],
                         response_model=JobAccepted, status_code=202, name=f"app_{verb}")  # fmt: skip


for _verb in ("redeploy", "restart", "start", "stop"):
    _action(_verb, guarded=_verb in ("restart", "stop"))
