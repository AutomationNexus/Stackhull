"""``settings`` routes: one GET and PUT per group, plus the storage routes (ARCH section 21).

No ``from __future__ import annotations`` here: the per-group routes are built in a loop and
FastAPI must see their model classes as real annotations, not strings.
"""

from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, ValidationError, create_model

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.api.routers.system import Doctor
from stackhull.certs import swap
from stackhull.core.checks import checks_document, run_checks
from stackhull.core.setup import domain_step_ever_done
from stackhull.core.settings import AUTH_CAPS, GROUPS
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import media_needs, records
from stackhull.lifecycle.edge import edge_apps
from stackhull.render.traefik import EdgeRenderError, check_raw_route_ports
from stackhull.storage import layout_job as _layout_job  # noqa: F401  (registers the kind)
from stackhull.storage import ownership
from stackhull.storage.layout import create_layout, validate_segment
from stackhull.storage.ownership import Budget, Chown

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
# the route walk in tests/unit/test_reauth.py checks the tag against the dependency, so they travel together
_SENSITIVE: dict[str, Any] = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True}}

STORAGE_CHECKS = (
    "storage.roots", "storage.free_space", "storage.fs_type", "storage.same_device",
    "storage.hardlink", "storage.root_squash", "storage.layout", "storage.ownership",
)  # fmt: skip
_chown: Chown | None = None  # tests inject one; the daemon runs as root and uses os.chown
NETWORK_FIXED = ("name", "v4_subnet", "v6_mode", "v6_subnet")  # fixed once the network exists
OWN_ROUTES = {  # fields with their own sensitive route (WP-34f0): the generic PUT can't change them
    "backups": ("encrypt", "Change it with the encryption switch; it needs re-auth."),
    "registries": ("entries", "Use Settings → Registries; it keeps the password and the Docker login in step."),
}


def read_only_reasons(rt: Any, group: str) -> dict[str, str]:
    """Fields of ``group`` that can't change right now (derived ones always), each with the reason."""
    model = GROUPS[group]
    fixed = {name: "Worked out from other settings, so it can't be edited." for name in model.model_computed_fields}
    if group == "paths" and records.installed_apps(rt.db):
        fixed |= dict.fromkeys(model.model_fields, "Apps are installed, so this can't change; remove them first.")
    elif group == "network" and _network_may_exist(rt):
        why = "The Docker network already exists (or Docker can't say), so this can't change."
        fixed |= dict.fromkeys(NETWORK_FIXED, why)
    elif group in OWN_ROUTES:
        field, why = OWN_ROUTES[group]
        fixed[field] = why
    return fixed


def read_only_fields(rt: Any, group: str) -> list[str]:
    """Fields of ``group`` that can't change right now (derived ones always)."""
    return list(read_only_reasons(rt, group))


def _network_may_exist(rt: Any) -> bool:
    """Say whether the network may exist: only Docker can say no, so settings read without it."""
    try:
        return rt.docker.network_inspect(rt.settings.network.name) is not None
    except DockerUnavailable:
        return True  # can't tell: keep the subnets fixed


def _auth_sensitive(patch: dict[str, Any], current: Any) -> bool:
    """Say whether the patch needs a re-auth: the shell turning on (S9) or a session-policy change (S8, AUD-1)."""
    if patch.get("shell_enabled") and not current.shell_enabled:
        return True
    return any(k in patch and patch[k] != getattr(current, k) for k in AUTH_CAPS)


def _domain_choice_changes(patch: dict[str, Any], now: dict[str, Any]) -> bool:
    """Say whether an ``edge`` patch changes the domain or reopens a skipped domain step (WP-214)."""
    return ("domain" in patch and patch["domain"] != now["domain"]) or (
        "domain_skipped" in patch and not patch["domain_skipped"] and bool(now["domain_skipped"]))


def _self_update_sensitive(patch: dict[str, Any], now: dict[str, Any]) -> bool:
    """Say whether an ``updates`` patch needs a re-auth (WP-234): auto self-update turning on, or a new window.

    Turning the automatic self-update off never needs one. The window decides when it may install.
    """
    turning_on = bool(patch.get("self_update_auto")) and not now["self_update_auto"]
    return turning_on or ("window" in patch and patch["window"] != now["window"])


EDGE_PORT_FIELDS = ("tcp_entrypoints", "raw_tcp", "http_port", "https_port")  # what a raw route's host port depends on


def _check_edge_ports(rt: Any, patch: dict[str, Any]) -> None:
    """Refuse an ``edge`` patch whose raw TCP host port collides with another edge listener (the render's own rule).

    Without this the save answers 200 and only the later apply job fails. An invalid patch is left to the store's
    validation, which names the field. The check also runs when a patch carries a domain choice (``domain`` or
    ``domain_skipped``): ports stored while nothing was rendered can collide once the domain makes the render real.
    """
    keys = [k for k in EDGE_PORT_FIELDS if k in patch]
    if not keys and "domain" not in patch and "domain_skipped" not in patch:
        return
    try:
        new = rt.store.merged("edge", patch)[1]  # the store's own merge, so both see the same settings
    except ValidationError:
        return
    if not new.domain:
        return  # without a domain the render does nothing, so there is no conflict to refuse
    try:
        check_raw_route_ports(rt.settings.model_copy(update={"edge": new}), edge_apps(rt))
    except EdgeRenderError as exc:
        field = keys[0] if keys else "domain"
        raise field_errors({field: [str(exc)]}, str(exc)) from None


def _patch_model(model: type[BaseModel]) -> type[BaseModel]:
    """Every field optional (keeping its validators), unknown fields refused."""
    fields = {}
    for name, info in model.model_fields.items():
        ann = Annotated[(info.annotation, *info.metadata)] if info.metadata else info.annotation
        fields[name] = (Optional[ann], None)  # noqa: UP045
    return create_model(f"{model.__name__}Patch", __config__=ConfigDict(extra="forbid"), **fields)


def _response_model(name: str, model: type[BaseModel], *, put: bool = False) -> type[BaseModel]:
    extra = {"created": (list[str], []), "left_in_place": (list[str], [])} if put and name == "media" else {}
    return create_model(f"{model.__name__}{'Put' if extra else ''}Response", values=(model, ...),
                        read_only=(list[str], ...), read_only_reasons=(dict[str, str], {}), **extra)  # fmt: skip


def _media_apply(rt: Any, old: Any) -> dict[str, list[str]]:
    """Create the folders of new categories/libraries, queue the torrent-client sync; never delete (ADR-035).

    The work is ``lifecycle.media_needs.apply_change`` (an install of an app that needs a category shares it, WP-264);
    this module's ``create_layout`` and ``_chown`` are passed in, so a test can still replace them here.
    """
    try:
        return media_needs.apply_change(rt, old, create=create_layout, chown=_chown)
    except media_needs.MediaApplyError as exc:
        raise ApiError(ErrorCode.CONFLICT, str(exc)) from None


RESPONSES = {name: _response_model(name, m) for name, m in GROUPS.items()}
PUT_RESPONSES = {name: _response_model(name, m, put=True) for name, m in GROUPS.items()}
PATCHES = {name: _patch_model(m) for name, m in GROUPS.items()}
AllSettings = create_model("AllSettings", **{n: (r, ...) for n, r in RESPONSES.items()})


def _group_out(rt: Any, group: str) -> dict[str, Any]:
    reasons = read_only_reasons(rt, group)
    return {"values": rt.store.get(group), "read_only": list(reasons), "read_only_reasons": reasons}


@router.get("/settings", response_model=AllSettings)
def get_all(rt: Runtime) -> dict[str, Any]:
    """Return every group."""
    return {name: _group_out(rt, name) for name in GROUPS}


def _routes(group: str) -> None:
    patch_model, response_model, put_model = PATCHES[group], RESPONSES[group], PUT_RESPONSES[group]

    def read(rt: Runtime) -> dict[str, Any]:
        return _group_out(rt, group)

    def write(body: patch_model, rt: Runtime, request: Request) -> dict[str, Any]:  # type: ignore[valid-type]
        patch = body.model_dump(exclude_unset=True)  # type: ignore[attr-defined]
        current = rt.store.get(group)
        now = current.model_dump()  # plain values, to compare with the plain patch
        if group == "auth" and _auth_sensitive(patch, current):
            require_recent_reauth(request)
        if group == "dns" and any(v != now[k] for k, v in patch.items()):
            require_recent_reauth(request)  # WP-205 S1: every dns change can write or delete public records
        if group == "edge" and _domain_choice_changes(patch, now) and domain_step_ever_done(rt.db, current):
            require_recent_reauth(request)  # WP-205 S1: the domain names the zone; WP-214: not in the first-run wizard
        if group == "updates" and _self_update_sensitive(patch, now):
            require_recent_reauth(request)  # WP-234: the manager installs its own code, like the manual POST
        locked = set(read_only_fields(rt, group))
        blocked = sorted(k for k, v in patch.items() if k in locked and v != now[k])
        if blocked:
            raise ApiError(ErrorCode.READ_ONLY, f"{group}: {', '.join(blocked)} can't change now",
                           {"fields": blocked})  # fmt: skip
        names = [*patch.get("categories", []), *patch.get("libraries", [])] if group == "media" else []
        for n in names:
            try:
                validate_segment(n)
            except ValueError as exc:
                raise ApiError(ErrorCode.VALIDATION_ERROR, "invalid media settings", {"errors": [
                    {"loc": ["media"], "msg": str(exc), "type": "value_error"}]}) from None  # fmt: skip
        before = list(rt.settings.certs.consumers)
        if group == "certs" and "consumers" in patch:  # needs the registry and the certs table
            try:
                swap.validate_consumers(rt, patch["consumers"])
            except ValueError as exc:
                raise ApiError(ErrorCode.VALIDATION_ERROR, f"invalid certs settings: {exc}") from None
        if group == "edge":
            _check_edge_ports(rt, patch)
        try:
            rt.store.update(group, patch, actor="operator")
        except ValidationError as exc:  # never echo the input values
            errors = [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"], "type": e["type"]}
                      for e in exc.errors()]  # fmt: skip
            raise ApiError(ErrorCode.VALIDATION_ERROR, f"invalid {group} settings",
                           {"errors": errors}) from None  # fmt: skip
        if group == "certs" and "consumers" in patch:
            swap.queue_membership(rt, before, list(rt.settings.certs.consumers))
        if group == "auth" and current.shell_enabled and not rt.settings.auth.shell_enabled:
            request.app.state.shell_sessions.close_all("disabled")  # blocks briefly: joins the shells' threads
        extra = _media_apply(rt, current) if group == "media" and (
            list(current.categories), list(current.libraries)) != (
            list(rt.settings.media.categories), list(rt.settings.media.libraries)) else {}  # fmt: skip
        return {**_group_out(rt, group), **extra}

    read.__doc__, write.__doc__ = f"Return the {group} group.", f"Patch the {group} group."
    router.add_api_route(f"/settings/{group}", read, methods=["GET"], response_model=response_model,
                         name=f"get_{group}_settings")  # fmt: skip
    router.add_api_route(f"/settings/{group}", write, methods=["PUT"],
                         response_model=put_model, name=f"put_{group}_settings")  # fmt: skip


for _group in GROUPS:
    _routes(_group)


class OwnershipRequest(BaseModel):
    """Options for the ownership preview and apply."""

    model_config = ConfigDict(extra="forbid")
    cross_mounts: bool = False


class RootScanOut(BaseModel):
    """One root's dry-run numbers."""

    root: str
    entries: int
    wrong: int
    wrong_bytes: int
    samples: list[str]


class OwnershipPreview(BaseModel):
    """The bounded dry run (10,000 entries or 5 s, whichever ends first)."""

    roots: list[RootScanOut]
    entries: int
    wrong: int
    skipped_mounts: int
    truncated: bool


@router.post("/settings/storage/check", response_model=Doctor)
def storage_check(rt: Runtime) -> dict[str, Any]:
    """Run the ``storage.*`` checks."""
    return checks_document(run_checks(rt.check_context, phase="doctor", ids=STORAGE_CHECKS))


@router.post("/settings/storage/layout", response_model=JobAccepted, status_code=202, **_SENSITIVE)
def storage_layout(rt: Runtime, response: Response) -> dict[str, int]:
    """Queue the job that creates the data tree (re-auth needed)."""
    return accepted(response, rt.runner.submit("storage.layout", {}, actor="operator"))


@router.post("/settings/storage/ownership/preview", response_model=OwnershipPreview)
def ownership_preview(
    rt: Runtime, body: OwnershipRequest = OwnershipRequest()
) -> dict[str, Any]:  # fmt: skip
    """Count wrong-owner entries within the scan budget."""
    s = rt.settings
    roots = ownership.resolve_roots(s, ownership.app_dirs())
    report = ownership.scan(roots, s.media.puid, s.media.pgid, cross_mounts=body.cross_mounts,
                            budget=Budget())  # fmt: skip
    return {"roots": [vars(r) for r in report.roots], "entries": report.entries,
            "wrong": report.wrong, "skipped_mounts": report.skipped_mounts,
            "truncated": report.truncated}  # fmt: skip


@router.post("/settings/storage/ownership", response_model=JobAccepted, status_code=202, **_SENSITIVE)
def storage_ownership(
    rt: Runtime, response: Response, body: OwnershipRequest = OwnershipRequest()
) -> dict[str, int]:  # fmt: skip
    """Queue the ownership job (re-auth needed); a second one while it runs is a 409 ``job_conflict``."""
    job_id = rt.runner.submit("storage.ownership", {"cross_mounts": body.cross_mounts},
                              actor="operator")  # fmt: skip
    return accepted(response, job_id)
