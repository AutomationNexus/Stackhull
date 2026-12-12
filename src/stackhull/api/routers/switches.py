"""``switches`` routes: the switch rows, the switch groups and their aliases.

A switch row's report holds what a rollback restores, ``from``'s options among it: it is never returned as
it is. ``SwitchOut`` names every field it shows (an allowlist); option values, image refs and the key file
digests stay in the database. Rollback and finalize queue jobs behind a recent re-auth.
"""

from __future__ import annotations

import contextlib
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.apps import switch as groups
from stackhull.core import activity
from stackhull.core.jobs import JobConflict
from stackhull.core.redaction import redact
from stackhull.lifecycle import records, switch_state

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
DNS_KIND = "dns.reconcile"


class SwitchOut(BaseModel):
    """One switch: its row and the shown part of its report (never ``options``, images or key digests)."""

    id: int
    group: str
    from_app: str
    to_app: str
    job_id: int | None
    state: str
    phase: str
    snapshot_id: str | None
    retained_path: str | None
    window_end: str | None
    window_expired: bool
    keep_days: int | None
    carried: list[str]
    not_carried: list[str]
    aliases: list[str]
    warnings: list[str]
    error: str | None
    failed_phase: str | None
    restored: bool | None
    rollback_error: str | None  # the last failed rollback, cleared when one succeeds
    rollback_warnings: list[str]
    aliases_dropped: list[str]  # the aliases the rollback released
    degraded: bool  # a relink after the switch failed: its links need a sync
    degraded_apps: list[str]
    created_at: str
    updated_at: str


class SwitchList(BaseModel):
    """Newest first."""

    switches: list[SwitchOut]


class AliasOut(BaseModel):
    """A name ``from`` kept after a switch until the operator removes it."""

    label: str
    name: str | None  # ``<label>.<zone>``; null without a domain
    from_app: str
    switch_id: int | None
    created_at: str


class SwitchGroupOut(BaseModel):
    """One switch group: its members, who holds it, its stable name and its aliases."""

    group: str
    title: str
    exclusive: bool
    name: str | None  # the group's stable label (``desk``), when it has one
    fqdn: str | None  # ``<name>.<zone>``; null without a name or a domain
    members: list[str]
    installed: list[str]
    installed_member: str | None
    parked: list[str]
    active_switch: int | None
    aliases: list[AliasOut]


class SwitchGroupList(BaseModel):
    """Sorted by group id."""

    groups: list[SwitchGroupOut]


class AliasRemoved(BaseModel):
    """The alias is gone from the route; the DNS record waits in the review (``dns_note``)."""

    group: str
    label: str
    dns_job_id: int | None
    dns_note: str


def _strings(value: Any) -> list[str]:
    return [redact(str(v)) for v in value] if isinstance(value, list) else []


def switch_out(s: switch_state.Switch) -> dict[str, Any]:
    """Return the allowlisted view of a row: every report field is named here, nothing else passes."""
    r = s.report if isinstance(s.report, dict) else {}
    keep = r.get("keep_days")
    restored = r.get("restored")
    return {
        "id": s.id, "group": s.group_id, "from_app": s.from_app, "to_app": s.to_app, "job_id": s.job_id,
        "state": s.state, "phase": s.phase, "snapshot_id": s.snapshot_id, "retained_path": s.retained_path,
        "window_end": s.window_end, "window_expired": s.state == "parked" and switch_state.window_expired(s.window_end),
        "keep_days": keep if isinstance(keep, int) and not isinstance(keep, bool) else None,
        "carried": _strings(r.get("carried")), "not_carried": _strings(r.get("not_carried")),
        "aliases": _strings(r.get("aliases")), "warnings": _strings(r.get("warnings")),
        "error": redact(str(r["error"])) if r.get("error") else None,
        "failed_phase": str(r["failed_phase"]) if r.get("failed_phase") else None,
        "restored": restored if isinstance(restored, bool) else None,
        "rollback_error": redact(str(r["rollback_error"])) if r.get("rollback_error") else None,
        "rollback_warnings": _strings(r.get("rollback_warnings")), "aliases_dropped": _strings(r.get("aliases_dropped")),
        "degraded": r.get("degraded") is True, "degraded_apps": _strings(r.get("degraded_apps")),
        "created_at": s.created_at, "updated_at": s.updated_at,
    }  # fmt: skip


def _group(group: str) -> groups.SwitchGroup:
    g = groups.GROUPS.get(group)
    if g is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"unknown switch group {group}")
    return g


def _name(rt: Any, label: str | None) -> str | None:
    domain = rt.settings.edge.domain
    return f"{label}.{domain}" if label and domain else None


@router.get("/switches", response_model=SwitchList)
def list_switches(
    rt: Runtime, state: Annotated[str | None, Query(max_length=32)] = None,
    group: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:  # fmt: skip
    """List the switches, newest first, optionally of one ``state`` and/or ``group``."""
    if state is not None and state not in switch_state.STATES:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"unknown switch state {state}")
    return {"switches": [switch_out(s) for s in switch_state.list_(rt.db, state=state, group=group)]}


@router.get("/switches/{switch_id}", response_model=SwitchOut)
def get_switch(switch_id: int, rt: Runtime) -> dict[str, Any]:
    """Return one switch."""
    s = switch_state.get(rt.db, switch_id)
    if s is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no switch {switch_id}")
    return switch_out(s)


class FinalizeSwitchBody(BaseModel):
    """The typed phrase ``FINALIZE <the parked app>`` (``from`` while parked, ``to`` once rolled back)."""

    model_config = ConfigDict(extra="forbid")
    confirm: str = Field(max_length=128)


_SENSITIVE = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True},
              "response_model": JobAccepted, "status_code": 202}  # fmt: skip


def _row(rt: Any, switch_id: int) -> switch_state.Switch:
    s = switch_state.get(rt.db, switch_id)
    if s is None:
        raise ApiError(ErrorCode.NOT_FOUND, f"no switch {switch_id}")
    return s


def _submit(rt: Any, response: Response, kind: str, params: dict[str, Any]) -> dict[str, int]:
    try:
        return accepted(response, rt.runner.submit(kind, params, actor="operator"))
    except JobConflict:
        raise ApiError(ErrorCode.CONFLICT, "a switch job for these apps is already queued or running") from None


@router.post("/switches/{switch_id}/rollback", **_SENSITIVE)
def rollback_switch(switch_id: int, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``app.switch.rollback``: a parked or interrupted switch only; the job verifies the rest."""
    from stackhull.lifecycle import switch  # inside: lifecycle.switch imports the install path

    s = _row(rt, switch_id)
    if s.state not in switch.ROLLBACK_FROM:
        raise ApiError(ErrorCode.CONFLICT, f"switch {switch_id} is {s.state}; only a parked or interrupted switch "
                       "can be rolled back")  # fmt: skip
    return _submit(rt, response, switch.ROLLBACK_KIND, {"switch_id": switch_id})


@router.post("/switches/{switch_id}/finalize", **_SENSITIVE)
def finalize_switch(switch_id: int, body: FinalizeSwitchBody, rt: Runtime, response: Response) -> dict[str, int]:
    """Queue ``app.switch.finalize`` after the typed phrase ``FINALIZE <the parked app>``.

    The job deletes the parked app's retained config, unpins its snapshot and retires its secrets; aliases are
    kept.
    """
    from stackhull.lifecycle import switch  # inside: lifecycle.switch imports the install path

    s = _row(rt, switch_id)
    if s.state not in switch.FINALIZE_FROM:
        raise ApiError(ErrorCode.CONFLICT, f"switch {switch_id} is {s.state}; only a parked or rolled back switch "
                       "can be finalized")  # fmt: skip
    phrase = switch.finalize_phrase(s)
    if body.confirm.strip() != phrase:
        raise ApiError(ErrorCode.VALIDATION_ERROR, f"type the phrase: {phrase}")
    return _submit(rt, response, switch.FINALIZE_KIND, {"switch_id": switch_id, "app": switch.parked_side(s)})


@router.get("/switch-groups", response_model=SwitchGroupList)
def list_switch_groups(rt: Runtime) -> dict[str, Any]:
    """List each switch group with its members, who holds it, its name and its aliases."""
    installed = set(records.installed_apps(rt.db))
    out = []
    for gid in sorted(groups.GROUPS):
        g = groups.GROUPS[gid]
        members = sorted(groups.members(rt.registry, gid))
        held = [m for m in members if m in installed]
        busy = switch_state.active_for_group(rt.db, gid)
        out.append({
            "group": gid, "title": g.title, "exclusive": g.exclusive, "name": g.name, "fqdn": _name(rt, g.name),
            "members": members, "installed": held, "installed_member": held[0] if len(held) == 1 else None,
            "parked": list(switch_state.parked_members(rt.db, gid)),
            "active_switch": busy.id if busy is not None else None,
            "aliases": [{"label": a.host_label, "name": _name(rt, a.host_label), "from_app": a.from_app,
                         "switch_id": a.switch_id, "created_at": a.created_at}
                        for a in switch_state.aliases(rt.db, gid)],
        })  # fmt: skip
    return {"groups": out}


@router.delete("/switch-groups/{group}/aliases/{label}", response_model=AliasRemoved,
               dependencies=[Depends(require_recent_reauth)], openapi_extra={"x-sensitive": True})  # fmt: skip
def remove_alias(group: str, label: str, rt: Runtime) -> dict[str, Any]:
    """Drop an alias: its route goes with the next ``edge.apply``; its DNS record is never deleted here.

    ``dns.reconcile`` is queued (unless DNS is off): a record StackHull no longer wants is a delete, and every delete
    waits in the DNS review for the operator.
    """
    from stackhull.lifecycle.edge import trigger_apply  # edge imports the lifecycle modules

    _group(group)
    if label not in {a.host_label for a in switch_state.aliases(rt.db, group)}:
        raise ApiError(ErrorCode.NOT_FOUND, f"the {group} group has no alias {label}")
    switch_state.remove_alias(rt.db, label)
    activity.record(rt.db, actor="operator", action="switch.alias_removed", target=group,
                    detail={"host_label": label})  # fmt: skip
    with contextlib.suppress(JobConflict):  # one already queued writes the same routes
        trigger_apply(rt)
    job_id = None
    if rt.settings.dns.mode == "off":
        note = (f"{label} is no longer routed. DNS is off, so StackHull changes no record: delete it at your DNS provider "
                "if you no longer want it.")  # fmt: skip
    else:
        note = (f"{label} is no longer routed. StackHull deletes no DNS record by itself: the delete waits in the DNS "
                "review (Settings, DNS) for you to apply it.")  # fmt: skip
        with contextlib.suppress(JobConflict):  # one already queued plans the same delete
            job_id = rt.runner.submit(DNS_KIND, {"source": "trigger"}, actor="operator")
    return {"group": group, "label": label, "dns_job_id": job_id, "dns_note": note}
