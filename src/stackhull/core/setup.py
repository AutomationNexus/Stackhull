"""``cs setup``: validate, preflight, persist paths and network, create the layout and network."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from stackhull.core.checks import CheckContext, run_checks
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.mountinfo import read_table
from stackhull.core.settings import NetworkSettings, PathsSettings, Settings
from stackhull.lifecycle import records
from stackhull.net import ipam
from stackhull.net.network import ensure_network
from stackhull.storage.layout import MountUnavailableError, create_layout, require_mounts
from stackhull.storage.ownership_job import run_ownership


class SetupUsageError(ValueError):
    """The operator's values are invalid (exit 2)."""


class SetupError(Exception):
    """Setup cannot proceed or failed (exit 1)."""


class SetupValues(BaseModel):
    """Operator choices; ``None`` keeps the persisted value or picks a default."""

    model_config = ConfigDict(extra="forbid")

    config_root: str | None = None
    data_root: str | None = None
    v6_mode: Literal["nat66", "ula", "routed", "off"] | None = None
    v4_subnet: str | None = None
    v6_subnet: str | None = None


@dataclass(frozen=True)
class SetupPlan:
    """What setup will persist and create."""

    paths_patch: dict[str, Any]
    network_patch: dict[str, Any]
    candidate: Settings
    notes: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        """Return the plan as operator-facing lines."""
        p, n = self.candidate.paths, self.candidate.network
        out = [f"config root:  {p.config_root}", f"data root:    {p.data_root}",
               f"network:      {n.name}", f"v4 subnet:    {n.v4_subnet}",
               f"v6 mode:      {n.v6_mode}"]  # fmt: skip
        if n.v6_mode != "off":
            out.append(f"v6 subnet:    {n.v6_subnet}")
        return out + self.notes


@dataclass(frozen=True)
class SetupSummary:
    """The outcome of a setup run."""

    plan: SetupPlan
    network: str
    layout_created: int

    def lines(self) -> list[str]:
        """Return the summary as operator-facing lines."""
        return self.plan.lines()  # the network and layout lines were already logged by run_setup


def domain_step_done(edge: Any) -> bool:
    """Return whether the setup's domain step is complete: a domain is set or was skipped.

    ``GET /api/system/setup`` reports it as ``domain``; a domain change needs a re-auth only after it.
    """
    return bool(edge.domain or edge.domain_skipped)


DOMAIN_KEYS = frozenset({"domain", "domain_skipped"})
EDGE_HISTORY_SQL = "SELECT detail_json FROM activity WHERE action = 'settings.update' AND target = 'edge'"


def domain_step_ever_done(db: Any, edge: Any) -> bool:
    """Return whether the domain step is done now or was ever chosen, so a settings PUT can't reopen it.

    The marker is the append-only activity log: every ``edge`` change of ``domain`` or ``domain_skipped`` records
    a ``settings.update`` row naming the key. Only a host that never chose a domain or skipped one is in the
    first-run wizard's domain step.
    """
    if domain_step_done(edge):
        return True
    for (raw,) in db.connection().execute(EDGE_HISTORY_SQL):
        try:
            changed = json.loads(raw).get("changed") or []
        except (ValueError, AttributeError):
            return True  # an unreadable row: assume the step was done (the safe side asks for a re-auth)
        if DOMAIN_KEYS & set(changed):
            return True
    return False


def _first_error(exc: ValidationError) -> str:
    e = exc.errors()[0]
    loc = ".".join(str(x) for x in e["loc"])
    return f"{loc}: {e['msg']}" if loc else str(e["msg"])


def _live_subnets(live: dict) -> set[str]:
    out = set()
    for p in (live.get("IPAM") or {}).get("Config") or []:
        try:
            out.add(str(ipaddress.ip_network(p["Subnet"], strict=False)))
        except (KeyError, ValueError):
            continue
    return out


def plan_setup(rt: Any, values: SetupValues) -> SetupPlan:
    """Validate ``values`` against the persisted state; no side effects beyond reads."""
    cur = rt.settings
    roots = {"config_root": values.config_root or cur.paths.config_root,
             "data_root": values.data_root or cur.paths.data_root}  # fmt: skip
    try:
        new_paths = PathsSettings.model_validate({**cur.paths.model_dump(), **roots})
    except ValidationError as exc:
        raise SetupUsageError(_first_error(exc)) from None
    if records.installed_apps(rt.db) and (
        new_paths.config_root != cur.paths.config_root or new_paths.data_root != cur.paths.data_root
    ):
        raise SetupError("config_root and data_root are fixed once an app is installed")

    net, mode = cur.network, values.v6_mode or cur.network.v6_mode
    live = rt.docker.network_inspect(net.name)
    own = _live_subnets(live or {})  # the StackHull network's own subnets are not a clash
    taken = ipam.taken_for(rt, "core", own)  # the host, Docker (but this network), every stored subnet
    try:
        if values.v4_subnet and str(net.v4_subnet) != values.v4_subnet:
            v4 = ipam.validate_v4_subnet(values.v4_subnet, taken)
        else:
            v4 = net.v4_subnet or ipam.allocate(rt, "core", "core").v4
        if mode == "off":
            v6 = ipam.validate_v6_subnet("off", values.v6_subnet)
        elif values.v6_subnet and str(net.v6_subnet) != values.v6_subnet:
            v6 = ipam.validate_v6_subnet(mode, values.v6_subnet, taken)
        elif values.v6_subnet or (net.v6_subnet and mode == net.v6_mode):
            v6 = net.v6_subnet
        else:
            v6 = ipam.allocate(rt, "core", "core", v4=False, v6_mode=mode).v6  # routed raises ValueError
    except ValueError as exc:
        raise SetupUsageError(str(exc)) from None

    if live is not None:
        have = _live_subnets(live)
        if {str(s) for s in (v4, v6) if s is not None} != have:
            raise SetupError(
                f"network {net.name} exists with {', '.join(sorted(have)) or 'no subnets'}; "
                "subnets can't change after creation"
            )
    patch = {"v4_subnet": str(v4), "v6_mode": mode, "v6_subnet": str(v6) if v6 else None}
    if v4 != net.v4_subnet:
        patch["v4_gateway"] = None
    if v6 != net.v6_subnet:
        patch["v6_gateway"] = None
    try:
        merged = {**net.model_dump(exclude={"trusted_proxy_cidrs"}), **patch}
        candidate_net = NetworkSettings.model_validate(merged)
    except ValidationError as exc:
        raise SetupUsageError(_first_error(exc)) from None
    candidate = cur.model_copy(update={"paths": new_paths, "network": candidate_net})
    notes = [f"note: {ipam.ULA_WARNING}"] if mode == "ula" else []
    return SetupPlan(roots, patch, candidate, notes)


def run_setup(rt: Any, values: SetupValues, *, log: Callable[[str], None]) -> SetupSummary:
    """Run the setup steps in order; a failing setup-phase check stops before any write.

    A root declared ``required_external`` must be present and identity-matching before anything is
    persisted or created (R58): the ``storage.mountpoint`` check fails first, and the
    explicit gate below repeats the mount-table test so a race cannot reach the store or the tree.
    """
    plan = plan_setup(rt, values)
    ctx = CheckContext(plan.candidate, rt.docker, rt.paths, rt.bootstrap.port, rt.host)
    results = run_checks(ctx, phase="setup")
    for r in results:
        if r.status != "ok":
            log(f"{r.status}: {r.id}: {r.summary}" + (f" ({r.hint})" if r.hint else ""))
    failed = [r for r in results if r.status == "fail"]
    if failed:
        detail = "; ".join(f"{r.id}: {r.summary}" for r in failed)
        raise SetupError(f"preflight failed: {detail}; nothing was changed")
    try:
        require_mounts(
            plan.candidate, ("config_root", "data_root"), table=read_table(rt.host.read_text)
        )
    except MountUnavailableError as exc:
        raise SetupError(f"{exc}; nothing was changed") from None
    rt.store.update("paths", plan.paths_patch, actor="operator")
    rt.store.update("network", plan.network_patch, actor="operator")
    settings = rt.settings
    report = create_layout(settings)
    log(f"layout: {len(report.created)} created, {len(report.existing)} existing")
    if report.mode_fixed:
        log(f"layout: {len(report.mode_fixed)} existing directories raised to mode 0775")
    if report.mismatched:
        log(f"layout: {len(report.mismatched)} existing directories have another owner or mode")
    result = ensure_network(settings, rt.docker, paths=rt.paths)
    log(f"network {settings.network.name}: {result}")
    return SetupSummary(plan, result, len(report.created))


def _setup_job(ctx: JobContext, params: dict[str, Any]) -> None:
    ctx.step("setup")
    params = dict(params)
    fix_ownership = params.pop("fix_ownership", False)  # the wizard's option; not a setup value
    summary = run_setup(ctx.runtime, SetupValues(**params), log=ctx.log)
    for line in summary.lines():
        ctx.log(line)
    if fix_ownership:
        run_ownership(ctx, {})


# ``setup`` sorts before ``network``, which ensure_network takes itself (locks are not re-entrant).
register_kind("system.setup", _setup_job, locks=lambda params, runtime: ["setup"])
