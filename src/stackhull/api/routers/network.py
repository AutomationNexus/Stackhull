"""``network`` routes: the static address and port tables, port checks and the app network options.

The extra-network routes (``/network/extra``) preview unless ``apply`` is true, then queue a job (202).
The per-app options route here is the ``network`` group only; the general
``PUT /api/apps/{id}/options`` must call ``alloc.validate_network_options`` for that group.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import AppAddress, AppBind, JobAccepted, accepted, require_no_update
from stackhull.apps import vpn
from stackhull.core import naming
from stackhull.core.jobs import JobConflict
from stackhull.core.settings import ExtraNetwork
from stackhull.lifecycle import alloc, net_grants, records, segment, stack_net, status
from stackhull.lifecycle import network_map as network_map_lib
from stackhull.net import extra, extra_jobs
from stackhull.net.ports import HostBind, HostListenerProbe, PortAllocator, PortError

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
_PATH = re.compile(r"[^.\[\]]+")


class AddressRow(AppAddress):
    """One static address with its owner."""

    app_id: str


class PortRow(AppBind):
    """One effective host bind with its owner."""

    app_id: str


class AddressList(BaseModel):
    """Every ``addresses`` row."""

    addresses: list[AddressRow]


class PortList(BaseModel):
    """Every ``ports`` row."""

    ports: list[PortRow]


class PortCheck(BaseModel):
    """A port to check; ``app`` is the app whose own binds do not count."""

    model_config = ConfigDict(extra="forbid")
    proto: Literal["tcp", "udp"]
    port: int = Field(ge=1, le=65535)
    family: Literal["v4", "v6", "both"] = "both"
    host_ip: str | None = None
    app: str | None = None


class PortCheckOut(BaseModel):
    """The conflicts (their messages) and the next free port above the checked one."""

    conflicts: list[str]
    suggestion: int | None


class NetworkPreview(BaseModel):
    """``- before`` / ``+ after`` lines; nothing was changed."""

    app: str
    lines: list[str]


class NetworkApplied(BaseModel):
    """``job_id`` is the redeploy job, or null when the app is not installed (options stored)."""

    app: str
    job_id: int | None = None


class SegmentIn(BaseModel):
    """The migration trigger: ``retry`` re-runs a migration that ended partial (the CLI's flag, default off)."""

    model_config = ConfigDict(extra="forbid")
    retry: bool = False


class SegmentAppOut(BaseModel):
    """One app's recorded migration row; ``last_error`` is the job's masked text."""

    app_id: str
    status: str
    attempts: int
    last_error: str | None = None


class SegmentStateOut(BaseModel):
    """The migration's phase and every app's recorded status."""

    phase: str
    apps: list[SegmentAppOut]


@router.post("/network/segment", response_model=JobAccepted, status_code=202)
def start_segment(rt: Runtime, response: Response, body: SegmentIn | None = None) -> dict[str, int]:
    """Queue ``net.segment``; on a reverted host set the phase back to ``pending`` first (the operator chose again)."""
    if segment.active(rt):  # check the conflict BEFORE touching the phase: a refused call must change nothing
        raise ApiError(ErrorCode.CONFLICT, "the migration is already queued or running")
    if segment.pre_swap_venv():
        raise ApiError(ErrorCode.CONFLICT, "this process still runs the pre-update code; the migration starts "
                                           "after the restart")  # fmt: skip
    current = stack_net.phase(rt.db)
    if current == "reverting":  # a rollback's revert stopped midway: finish it, never re-migrate over half of it
        raise ApiError(ErrorCode.CONFLICT, "a rollback is still reverting the stack networks; retry the rollback "
                                           f"({naming.cmd('self-update', '--rollback')}) before migrating again")  # fmt: skip
    if current in segment.NO_PHASE:
        stack_net.set_phase(rt.db, "pending")
    retry = False if body is None else body.retry
    try:
        job_id = segment.submit(rt, {"retry": retry, "source": "api"}, actor="operator")
    except JobConflict:
        raise ApiError(ErrorCode.CONFLICT, "the migration is already queued or running") from None
    except segment.SegmentRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None
    return accepted(response, job_id)


@router.get("/network/segment", response_model=SegmentStateOut)
def segment_state(rt: Runtime) -> dict[str, Any]:
    """Return the migration's phase and every app's recorded status (names, never addresses)."""
    return {"phase": stack_net.phase(rt.db),
            "apps": [{"app_id": r["app_id"], "status": r["status"], "attempts": r["attempts"],
                      "last_error": r["last_error"]} for r in stack_net.app_states(rt.db)]}  # fmt: skip


class MapMembership(BaseModel):
    """One join: ``via`` is ``home``, ``link_net``, ``extra_hosts``, ``edge``, ``tunnel``, ``provider`` or ``grant``.

    ``live`` is true only for ``provider`` and ``grant``: joins made outside compose, lost on a recreate until the
    reconcile re-applies them. ``provider``, ``grant_id``, ``expires_at`` and ``seconds_left`` are null elsewhere.
    """

    network: str
    via: str
    live: bool
    provider: str | None
    grant_id: int | None
    expires_at: str | None
    seconds_left: int | None


class MapPort(BaseModel):
    """One stored host bind; ``wildcard`` is a ``0.0.0.0``/``::`` bind, ``p2p`` a declared peer-to-peer port."""

    container: str
    container_port: int
    proto: str
    family: str
    host_ip: str
    host_port: int
    wildcard: bool
    p2p: bool


class MapApp(BaseModel):
    """One installed app's configured place: its home, joins, ports and the two DNAT facts."""

    id: str
    stack: str | None
    exposure: str
    home: str
    segment: str | None
    vpn: bool
    memberships: list[MapMembership]
    ports: list[MapPort]
    wildcard_published: bool
    publish_legacy: bool


class MapNetwork(BaseModel):
    """One network node: ``kind`` is ``core``, ``stack``, ``custom``, ``link`` or ``extra`` (a plain string)."""

    name: str
    kind: str
    stack: str | None
    v4_subnet: str | None
    v6_subnet: str | None
    home_apps: list[str]
    visitors: list[str]


class MapVpn(BaseModel):
    """The shared tunnel's membership and the networks it joins (booleans and names only, never a credential)."""

    deployed: bool
    members: list[str]
    deployed_members: list[str]
    networks: list[str]
    port_forwarding: bool


class MapSegmentation(BaseModel):
    """The migration's phase, whether its job is active, and every recorded app row (the segment route's shape)."""

    phase: str
    job_active: bool
    apps: list[SegmentAppOut]


class MapHost(BaseModel):
    """The operator's publish addresses; null is the wildcard bind (today's behaviour)."""

    publish_ip_v4: str | None
    publish_ip_v6: str | None


class MapError(BaseModel):
    """One source the map could not read; ``message`` is fixed text, never an exception's."""

    source: str
    message: str


class NetworkMapOut(BaseModel):
    """The configured network picture: which networks exist, who is meant to be on each, and what is published."""

    generated_at: str
    core: str
    phase: str
    networks: list[MapNetwork]
    apps: list[MapApp]
    grants: list[GrantOut]
    vpn: MapVpn
    segmentation: MapSegmentation
    host: MapHost
    errors: list[MapError]


@router.get("/network/map", response_model=NetworkMapOut)
def network_map(rt: Runtime) -> dict[str, Any]:
    """Return one configured picture of the networks, apps, grants and ports (read-only; never Docker state)."""
    return network_map_lib.build(rt)


class GrantIn(BaseModel):
    """A timed grant: ``minutes`` is checked by the lifecycle guards (1..1440, default 60)."""

    model_config = ConfigDict(extra="forbid")
    tool: str
    app: str
    minutes: int = net_grants.DEFAULT_MINUTES


class GrantOut(BaseModel):
    """One grant: what it opens (the whole network), its countdown and the apps on that network."""

    id: int
    tool: str
    app: str
    network: str
    expires_at: str
    seconds_left: int
    reachable_apps: list[str]


class GrantList(BaseModel):
    """Every active grant, soonest expiry first."""

    grants: list[GrantOut]


def _actor() -> str:
    """Return the activity actor: grant routes are admin-only, so it is ``operator`` (the activity table checks it)."""
    return "operator"


@router.get("/network/grants", response_model=GrantList)
def list_grants(rt: Runtime) -> dict[str, Any]:
    """List the active timed grants (an expired or revoked one is not listed)."""
    return {"grants": [net_grants.view(rt, r) for r in net_grants.active(rt.db)]}


@router.post("/network/grants", response_model=GrantOut)
def create_grant(body: GrantIn, rt: Runtime) -> dict[str, Any]:
    """Grant ``tool`` access to ``app``'s whole network for ``minutes``.

    The join is attempted now; when the app's lock stays busy for 5 s it is left to the queued ``net.stack_reconcile``.
    """
    try:
        return net_grants.create(rt, body.tool, body.app, body.minutes, actor=_actor())
    except net_grants.GrantRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None


@router.delete("/network/grants/{grant_id}", response_model=GrantOut)
def revoke_grant(grant_id: int, rt: Runtime) -> dict[str, Any]:
    """Revoke an active grant; the join is removed now, or by the queued ``net.stack_reconcile`` if the app is busy."""
    if net_grants.row(rt.db, grant_id) is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no grant {grant_id}")
    try:
        return net_grants.revoke(rt, grant_id, actor=_actor())
    except net_grants.GrantRefused as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None


@router.get("/network/addresses", response_model=AddressList)
def addresses(rt: Runtime) -> dict[str, Any]:
    """List every static address with its app, container, family and network."""
    return {"addresses": status.network_rows(rt.db)["addresses"]}


@router.get("/network/ports", response_model=PortList)
def ports(rt: Runtime) -> dict[str, Any]:
    """List every host bind."""
    return {"ports": status.network_rows(rt.db)["binds"]}


def _bad(field: str, message: str) -> ApiError:
    return ApiError(ErrorCode.VALIDATION_ERROR, "invalid port check",
                    {"errors": [{"loc": ["body", field], "msg": message, "type": "value_error"}]})  # fmt: skip


@router.post("/network/ports/check", response_model=PortCheckOut)
def check_port(body: PortCheck, rt: Runtime) -> dict[str, Any]:
    """Return the conflicts a host bind would meet, plus the next free port."""
    fams = ["v4", "v6"] if body.family == "both" else [body.family]
    if body.host_ip and body.family == "both":
        raise _bad("family", "a host IP needs family v4 or v6")
    try:
        binds = [HostBind(body.proto, body.port, f, alloc.bind_ip(f, body.host_ip, alloc.publish_default(rt.settings, f))) for f in fams]
    except PortError as exc:
        raise _bad("host_ip", str(exc)) from None
    pa = PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    found = pa.check(binds, body.app or "", pa.snapshot())
    hint = max((n for n in (pa.suggest(b.proto, b.host_port, b.family, b.host_ip)
                            for b in binds if any(c.bind == b for c in found)) if n), default=None)  # fmt: skip
    return {"conflicts": [c.message for c in found], "suggestion": hint}


def _manifest(rt: Any, app_id: str) -> Any:
    try:
        return rt.registry.get(app_id)
    except Exception:  # RegistryError: unknown app
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown app {app_id}") from None


def _validated(rt: Any, app_id: str, group: dict[str, Any]) -> Any:
    m = _manifest(rt, app_id)
    errors = dict(alloc.validate_network_options(rt, m, group))
    app = records.get_app(rt.db, app_id)
    if app and vpn.is_shared(app.options.get("vpn")):  # a shared-VPN member has no address of its own
        from stackhull.lifecycle import shared_vpn

        for path, msg in shared_vpn.address_problems({"network": group}):
            errors.setdefault(path, []).append(msg)
    if errors:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR, "invalid network options",
            # loc items are strings, as in every other 422 (api/errors.py)
            {"errors": [{"loc": _PATH.findall(path), "msg": msg, "type": "value_error"}
                        for path, msgs in errors.items() for msg in msgs]},
        )  # fmt: skip
    return m


@router.get("/apps/{app_id}/options/network")
def stored(app_id: str, rt: Runtime) -> dict[str, Any]:
    """Return the stored ``network`` group (empty when none was set); the CLI edits a copy of it."""
    _manifest(rt, app_id)
    app = records.get_app(rt.db, app_id)
    return (app.options if app else {}).get("network") or {}


@router.post("/apps/{app_id}/options/network/preview", response_model=NetworkPreview)
def preview(app_id: str, body: dict[str, Any], rt: Runtime) -> dict[str, Any]:
    """Validate a ``network`` group and show what it would change; stores nothing."""
    m = _validated(rt, app_id, body)
    return {"app": app_id, "lines": alloc.preview_lines(rt, m, body)}


@router.put("/apps/{app_id}/options/network", response_model=NetworkApplied)
def apply(app_id: str, body: dict[str, Any], rt: Runtime, response: Response) -> dict[str, Any]:
    """Store the ``network`` group (other groups untouched) and redeploy an installed app (202)."""
    m = _validated(rt, app_id, body)
    require_no_update(rt, app_id)
    app = records.get_app(rt.db, app_id)
    options = {**(app.options if app else {}), "network": body}
    records.upsert_app(rt.db, app_id, options=options, exposure=alloc.exposure_of(rt, m),
                       auth_mode=app.auth_mode if app else m.auth.default)  # fmt: skip
    if not (app and app.installed):
        return {"app": app_id, "job_id": None}  # applied at install
    try:
        job_id = rt.runner.submit("app.redeploy", {"app": app_id}, app_id=app_id, actor="operator")
    except JobConflict:
        records.upsert_app(rt.db, app_id, options=app.options, exposure=app.exposure,
                           auth_mode=app.auth_mode)  # fmt: skip
        raise
    return {"app": app_id, **accepted(response, job_id)}


class FindingOut(BaseModel):
    """One validation result: ``fail`` blocks the change, ``warn`` does not."""

    status: Literal["fail", "warn"]
    code: str
    message: str
    hint: str | None = None
    path: str = ""


class ExtraOut(ExtraNetwork):
    """An extra network with the apps attached to it and its standing warnings."""

    attached_apps: list[str]
    warnings: list[FindingOut]


class ExtraList(BaseModel):
    """Every ``network.extra_networks[]`` entry."""

    extras: list[ExtraOut]


class ExtraChange(BaseModel):
    """The wanted network; nothing happens until ``apply`` is true."""

    model_config = ConfigDict(extra="forbid")
    network: ExtraNetwork
    apply: bool = False


class ExtraPreview(BaseModel):
    """What a change would do; ``job_id`` is set only when it was applied."""

    name: str
    findings: list[FindingOut]
    lines: list[str]
    job_id: int | None = None


def _out(f: extra.Finding) -> dict[str, Any]:
    return {"status": f.status, "code": f.code, "message": f.text, "hint": f.hint, "path": f.path}


def _describe(e: ExtraNetwork) -> str:
    parts = [f"{e.driver} network {e.name}"]
    if e.parent:
        parts.append(f"on {e.parent}" + (f" ({e.ipvlan_mode})" if e.driver == "ipvlan" else ""))
    parts += [f"{f} {getattr(e, f + '_subnet')}" + (f" range {r}" if (r := getattr(e, f + "_ip_range")) else "")
              for f in ("v4", "v6") if getattr(e, f + "_subnet")]  # fmt: skip
    return " ".join(parts)


def _known(rt: Any, name: str) -> ExtraNetwork:
    if name == rt.settings.network.name:  # only core is special; a cs-<stack> name is just not an extra network
        raise ApiError(ErrorCode.CONFLICT, "the default network cannot be changed or deleted here")
    found = next((e for e in rt.settings.network.extra_networks if e.name == name), None)
    if found is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no extra network named {name}")
    return found


def _refused(message: str) -> ApiError:
    return ApiError(ErrorCode.CONFLICT, message)


def _submit(response: Response, name: str, findings: list[extra.Finding], lines: list[str],
            queue: Any) -> dict[str, Any]:  # fmt: skip
    """Apply: any ``fail`` is a 422 with the findings; otherwise queue and answer 202."""
    if bad := [f for f in findings if f.status == "fail"]:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "; ".join(f.text for f in bad),
                       {"errors": [{"loc": ["body", "network", *_PATH.findall(f.path)], "msg": f.text,
                                    "type": "value_error"} for f in bad]})  # fmt: skip
    try:
        job_id = queue()
    except extra_jobs.ExtraNetworkError as exc:
        raise _refused(str(exc)) from None
    out = {"name": name, "findings": [_out(f) for f in findings], "lines": lines, "job_id": job_id}
    if job_id is not None:
        accepted(response, job_id)
    return out


@router.get("/network/extra", response_model=ExtraList)
def list_extra(rt: Runtime) -> dict[str, Any]:
    """List the extra networks with their attached apps and warnings."""
    v6 = {r[0] for r in rt.db.connection().execute("SELECT DISTINCT network FROM addresses WHERE family = 'v6'")}
    return {"extras": [
        {**e.model_dump(mode="json"), "attached_apps": extra_jobs.attached_apps(rt.db, e.name),
         "warnings": [_out(w) for w in extra.standing_warnings(e, e.name in v6)]}
        for e in rt.settings.network.extra_networks]}  # fmt: skip


@router.post("/network/extra", response_model=ExtraPreview)
def create_extra(body: ExtraChange, rt: Runtime, response: Response) -> dict[str, Any]:
    """Preview creating an extra network, or with ``apply`` queue the create job (202)."""
    spec = body.network
    findings = extra_jobs.preview_create(rt, spec)
    lines = [f"+ {_describe(spec)}"]
    if not body.apply:
        return {"name": spec.name, "findings": [_out(f) for f in findings], "lines": lines}
    return _submit(response, spec.name, findings, lines,
                   lambda: extra_jobs.submit_create(rt, spec, actor="operator"))  # fmt: skip


@router.put("/network/extra/{name}", response_model=ExtraPreview)
def update_extra(name: str, body: ExtraChange, rt: Runtime, response: Response) -> dict[str, Any]:
    """Replace an unattached network (removed and re-created); an identical spec is a no-op.

    Renames are refused, and so is any change while apps are attached (Docker cannot alter a network).
    """
    spec = body.network
    if spec.name != name:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "a network cannot be renamed",
                       {"errors": [{"loc": ["body", "network", "name"], "msg": "renames are refused",
                                    "type": "value_error"}]})  # fmt: skip
    current = _known(rt, name)
    try:
        findings = extra_jobs.preview_update(rt, spec)
    except extra_jobs.ExtraNetworkError as exc:
        raise _refused(str(exc)) from None
    lines = ["no change"] if current == spec else [f"- {_describe(current)}", f"+ {_describe(spec)}"]
    if not body.apply:
        return {"name": name, "findings": [_out(f) for f in findings], "lines": lines}
    return _submit(response, name, findings, lines, lambda: extra_jobs.submit_update(rt, spec, actor="operator"))


@router.delete("/network/extra/{name}", response_model=ExtraPreview)
def delete_extra(name: str, rt: Runtime, response: Response, detach: bool = False,
                 apply: bool = False) -> dict[str, Any]:  # fmt: skip
    """Preview deleting a network (its attached apps are listed), or with ``apply`` queue the job (202).

    Refused (409) while apps are attached unless ``detach`` is true.
    """
    _known(rt, name)
    try:
        lines = extra_jobs.preview_delete(rt, name, detach)
    except extra_jobs.ExtraNetworkError as exc:
        raise _refused(str(exc)) from None
    if not apply:
        return {"name": name, "findings": [], "lines": lines}
    return _submit(response, name, [], lines, lambda: extra_jobs.submit_delete(rt, name, detach, actor="operator"))
