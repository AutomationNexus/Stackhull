"""The shared VPN: one ``cs-vpn`` gluetun whose namespace member apps join (ADR-074, ARCH section 18).

The tunnel is the ``apps`` row ``vpn`` (never marked installed): ``options.vpn`` is its group,
``options.members`` the apps its last render carried. Membership moves only with a member's own
job (redeploy, install, remove) or ``vpn.redeploy``: each re-renders ``cs-vpn`` and, when gluetun
was recreated, restarts every other member onto the new namespace in the same job.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.apps import vpn
from stackhull.core import activity, locks
from stackhull.core.jobs import JobConflict, JobContext, register_kind
from stackhull.core.redaction import redact
from stackhull.core.scheduler import Interval
from stackhull.lifecycle import alloc, records, sidecar_net, stack_net, vpn_listeners
from stackhull.apps.manifest import DockerProbe
from stackhull.lifecycle.health import (POLL_S, _started_key, HealthGateFailed, _fail, _one, container_name, gluetun_name,
                                               health_gate, in_tunnel, namespace_gone, namespace_stale, old_gluetun,
                                               on_old_gluetun, on_shared, running, tunnel_ok)  # fmt: skip
from stackhull.lifecycle.hookctx import run_phase
from stackhull.lifecycle.order import cascade_order
from stackhull.lifecycle.redeploy import (LifecycleError, _compose, _repin_endpoint, require_app_mounts,
                                                 restart_onto_namespace)  # fmt: skip
from stackhull.docker.controller import DockerError, DockerUnavailable, label_value
from stackhull.net.ports import HostBind, PortError
from stackhull.net.preflight import supports_gw_priority
from stackhull.render.compose import AppAddress, RenderContext, RenderError, SharedMember, render_shared_vpn
from stackhull.render import port_filter as port_filter_mod
from stackhull.render.stack import _chown, _write_if_changed, write_stack

log = logging.getLogger(__name__)
ID = vpn.SHARED_ID
LOCK = f"app:{ID}"
STALE = "stale-gluetun"  # Change.modes key: the id of the old own gluetun the join stopped (D22)
# What a rollback puts back: gluetun's mount points at this path, so a file left over from the failed attempt
# would run a filter computed for another network plan the moment the restored tunnel starts (WP-294 S2).
_STACK_FILES = ("compose.yml", ".env", f"files/{port_filter_mod.POST_RULES}")
JOIN_FAILED = "vpn.join_failed_stopped"  # activity action: a failed join left the main stopped
PENDING_LOG = (f"{vpn.SHARED_CONTAINER}: the tunnel did not become healthy with the new settings; the previous "
               "settings run again and the new ones stay saved (pending)")  # WP-180
V6_REFUSED = ("the new tunnel's IPv6 does not route (IPv4 connects through it, IPv6 does not): fix its IPv6 "
              "address or remove it, then redeploy.")  # WP-184; the job error, followed by what still runs
V6_KEPT = "The previous tunnel keeps running."
V6_NONE = "No tunnel ran before, so none runs now and no app was moved onto it."
V6_PENDING_LOG = (f"{vpn.SHARED_CONTAINER}: the new settings' IPv6 does not route; the previous settings run again "
                  "and the new ones stay saved (pending)")  # WP-184, the WP-180 line for this cause
V6_TRIES, V6_GAP_S = 3, 10.0  # the IPv6 pre-check: a dead route fails every try, a flake passes a later one
TUNNEL_TIMEOUT_S = 300  # how long a recreated cs-vpn-gluetun may take to become healthy
OLD_TUNNEL_TIMEOUT_S = 120  # how long a failed joiner's restarted old own gluetun may take (REV-614)
_held = locks.held  # a seam for the tests
_clock, _sleep = time.monotonic, time.sleep  # seams for the tests


class Ipv6DoesNotRoute(HealthGateFailed):
    """The new tunnel is healthy on IPv4 but its IPv6 does not route (WP-184): a failed gate, rolled back as one."""


def secret_name(f: str) -> str:
    """Return the SecretStore name of one shared-tunnel credential (``vpn.<field>``)."""
    return f"{ID}.{f}"


def set_fields(store: Any) -> frozenset[str]:
    """Return the shared tunnel's credential fields that are set (names only; never reads a value)."""
    return frozenset(f for f in vpn.SECRET_FIELDS if store.exists(secret_name(f)))


def _row(rt: Any) -> dict[str, Any]:
    db = getattr(rt, "db", None)
    app = records.get_app(db, ID) if db is not None else None
    return dict(app.options) if app else {}


def group(rt: Any) -> dict[str, Any]:
    """Return the shared tunnel's stored ``vpn`` group (no credentials)."""
    return dict(_row(rt).get("vpn") or {})


def deployed(rt: Any) -> list[str]:
    """Return the members the last ``cs-vpn`` render carried."""
    return list(_row(rt).get("members") or [])


def is_member(rt: Any, app_id: str) -> bool:
    """Say whether the app's stored group chooses the shared tunnel (installed or still installing)."""
    db = getattr(rt, "db", None)
    app = records.get_app(db, app_id) if db is not None and app_id != ID else None
    return bool(app) and vpn.is_shared(app.options.get("vpn"))


def members(rt: Any) -> list[str]:
    """Return the installed apps whose stored group chooses the shared tunnel."""
    return [a for a in records.installed_apps(rt.db) if is_member(rt, a)]


def lock_names(rt: Any, ids: list[str], *, joining: bool = False) -> list[str]:
    """Return the extra locks a job on ``ids`` needs: the tunnel and every other member, or none."""
    if getattr(rt, "db", None) is None:
        return []
    involved = set(members(rt)) | set(deployed(rt))
    if not (joining or any(i in involved or is_member(rt, i) for i in ids)):
        return []
    return [LOCK, *(f"app:{a}" for a in sorted(involved - set(ids) - {ID}))]


def member_problems(rt: Any, m: Any, options: dict[str, Any]) -> list[tuple[str, str]]:
    """Return why ``m`` cannot join with ``options``: no tunnel yet, a port clash, or an address of its own."""
    out: list[tuple[str, str]] = []
    if bad := vpn.shared_problems(group(rt), set_fields(rt.secrets).__contains__):
        out.append(("vpn.mode", f"the shared VPN is not set up yet ({bad[0][0]} {bad[0][1]}); set it up first under Settings → Shared VPN"))
    others = {a: vpn.main_ports(rt.registry.get(a), shared=True) for a in sorted(set(members(rt)) | set(deployed(rt))) if a != m.id}
    return out + vpn.clashes(m, others) + address_problems(options)


def address_problems(options: dict[str, Any]) -> list[tuple[str, str]]:
    """Return the one problem a network save on a shared-VPN member can have: an address of its own."""
    if any(c == "main" for c, _ in alloc.requested_addresses(options)):
        return [("vpn.mode", "a shared-VPN member has no address of its own; clear network.static_v4/static_v6")]
    return []


def validate(rt: Any, body: Any) -> dict[str, list[str]]:
    """Return ``{path: [messages]}`` for a ``PUT /api/vpn`` body (empty when valid); pins a resolved endpoint."""
    errs: dict[str, list[str]] = {}

    def bad(path: str, msg: str) -> None:
        errs.setdefault(path, []).append(msg)

    if not isinstance(body, dict):
        bad("vpn", "must be an object")
        return errs
    from stackhull.lifecycle.options import _resolve_endpoint  # options imports this module lazily

    stored = group(rt)
    _resolve_endpoint(body, stored, bad)
    cred = vpn.credential_errors(body)
    for f, msg in cred.items():
        bad(f"vpn.{f}", msg)

    def have(f: str) -> bool:
        return (isinstance(body.get(f), str) and f not in cred) or rt.secrets.exists(secret_name(f))

    for path, msg in vpn.shared_problems(vpn.merge(stored, body), have):
        bad(path, msg)
    return errs


def store(rt: Any, body: dict[str, Any]) -> dict[str, Any]:
    """Store a validated body; return ``{"changed": [...], "pending_redeploy": bool}``. Never redeploys."""
    row, old = _row(rt), group(rt)
    secrets_set = []
    for f in vpn.SECRET_FIELDS:
        if isinstance(body.get(f), str):
            rt.secrets.set(secret_name(f), body[f], kind="password", owner_app=ID)
            secrets_set.append(f"vpn.{f}")
    new = vpn.merge(old, body)
    changed = sorted({f"vpn.{k}" for k in {*old, *new} if old.get(k) != new.get(k)} | set(secrets_set))
    if changed:
        records.upsert_app(rt.db, ID, options={**row, "vpn": new, "dirty": True}, exposure="internal",
                           auth_mode="none")  # fmt: skip
    return {"changed": changed, "pending_redeploy": pending(rt)}


def pending(rt: Any) -> bool:
    """Say whether stored settings have not reached the running tunnel yet."""
    return bool(_row(rt).get("dirty") and deployed(rt))


def member_pending(rt: Any, app_id: str) -> bool:
    """Say whether the app's shared-VPN change waits for its own job: joining, leaving, or the ports cs-vpn publishes."""
    on = app_id in deployed(rt)
    if is_member(rt, app_id) != on:
        return True
    if not on:
        return False
    app = records.get_app(rt.db, app_id)
    try:
        want = alloc.desired_binds(rt.registry.get(app_id), app.options, app.exposure, rt.settings,
                                   publish_legacy=bool(app.publish_legacy), on_shared_vpn=True)  # fmt: skip
    except PortError:
        return False  # allocate_app reports it
    rows = rt.db.connection().execute("SELECT * FROM ports WHERE app_id = ? AND container = 'main'", (app_id,))
    have = [HostBind(r["proto"], r["host_port"], r["family"], r["host_ip"], "main", r["container_port"]) for r in rows]

    p2p = alloc.p2p_ports(rt.registry.get(app_id))  # never published on the tunnel; a stale row is not a pending change

    def keys(binds: Any) -> set[tuple[Any, ...]]:
        return {(b.proto, b.host_port, b.family, b.ip(), b.container_port) for b in binds
                if b.container == "main" and ("main", b.container_port, b.proto) not in p2p}

    return keys(want) != keys(have)


def view(rt: Any) -> dict[str, Any]:
    """Return the tunnel for the panel: settings (credentials as ``{"set": bool}``), members and state."""
    have = set_fields(rt.secrets)
    info = rt.docker.inspect_container(vpn.SHARED_CONTAINER)
    return {
        "options": {**group(rt), **{f: {"set": f in have} for f in vpn.SECRET_FIELDS}},
        "problems": [{"path": p, "message": msg} for p, msg in vpn.shared_problems(group(rt), have.__contains__)],
        "members": members(rt), "deployed": deployed(rt),
        "running": bool(info and (info.get("State") or {}).get("Running")),
        "pending_redeploy": pending(rt),
    }


@dataclass
class Change:
    """One re-render of ``cs-vpn``: what a cascade restarts and what a rollback puts back."""

    app_id: str | None
    others: list[str]
    was: list[str]
    snapshot: dict[str, bytes | None] = field(default_factory=dict)
    stopped: list[str] = field(default_factory=list)  # the joiner's containers stopped to free its ports
    modes: dict[str, str] = field(default_factory=dict)  # each stopped container's NetworkMode (WP-149)
    upped: bool = False  # cs-vpn was brought up or down: without it Docker never changed
    dirty: bool = False  # the stored settings were pending when the job began: a rollback keeps them pending


def _member(rt: Any, app_id: str) -> SharedMember:
    app = records.get_app(rt.db, app_id)
    rows = rt.db.connection().execute(
        "SELECT proto, host_port, family, host_ip, container, container_port FROM ports WHERE app_id = ?"
        " ORDER BY container, container_port, proto, family", (app_id,),
    ).fetchall()  # fmt: skip
    found: dict[str, dict[str, str]] = {}
    homes: dict[str, str] = {}  # WP-289: an app's static lives on its home net (stack net while segmented)
    for r in rt.db.connection().execute("SELECT app_id, family, address, network FROM addresses"
                                        " WHERE container = 'main'"):  # fmt: skip
        if r["app_id"] not in homes:
            try:
                homes[r["app_id"]] = stack_net.home(rt.db, rt.registry.get(r["app_id"]), rt.settings.network.name)
            except Exception:  # an unknown app is legacy
                homes[r["app_id"]] = rt.settings.network.name
        if r["network"] == homes[r["app_id"]]:
            found.setdefault(r["app_id"], {})[r["family"]] = r["address"]
    ctx = RenderContext(settings=rt.settings, state=rt.paths, digests={}, rev=0,
                        options=app.options if app else {}, binds=[HostBind(**dict(r)) for r in rows],
                        app_addresses={a: AppAddress(f["v4"], f.get("v6")) for a, f in found.items() if "v4" in f},
                        vpn_subnets=alloc.vpn_subnets(rt.db, app_id),
                        stack_net=stack_net.app_network(rt.db, rt.registry.get(app_id)),
                        stack_nets=stack_net.vpn_nets(rt, rt.registry.get(app_id)))  # fmt: skip
    return SharedMember.of(rt.registry.get(app_id), ctx)


def _connected(rt: Any, members: list[SharedMember]) -> list[str]:
    """Return the subnets of the stack networks the tunnel joins (never listed in the firewall, WP-288)."""
    out: list[str] = []
    for n in sorted({n for m in members for n in m.nets}):
        row = stack_net.get_by_name(rt.db, n) or {}
        out += [s for s in (row.get("v4_subnet"), row.get("v6_subnet")) if s]
    return out


def _sidecar_subnets(rt: Any, m: SharedMember) -> tuple[str | None, str | None]:
    """Return ``(v4, v6)`` of a member's internal sidecar network, ``(None, None)`` when none is stored (WP-294).

    ``render_shared_vpn`` joins gluetun to ``cs-<app>-vpn`` for every member with sidecars, so that subnet is a
    way in to the namespace exactly like a stack net (WP-294 review B1): without a filter line there, a
    compromised helper (paperless's gotenberg or tika) reaches ``gluetun-IP:<any member port>``. The subnets are
    the ones the allocation persisted (``alloc.vpn_subnets``), the same rows ``ensure_sidecar_networks`` creates
    the network from; nothing is derived from the live network, which the filter render must not need Docker for.
    """
    subs = sidecar_net.wanted_subnets(rt, m.id)  # v4 always, v6 only while the Stackhull network wants IPv6
    v4 = next((s for s in subs if ":" not in s), None)
    v6 = next((s for s in subs if ":" in s), None)
    return v4, v6


def port_filter(rt: Any, members: list[SharedMember]) -> tuple[port_filter_mod.FilterNet, ...]:
    """Return gluetun's INPUT port filter for ``members`` (WP-294): their ports on each network they reach it by.

    A member is reached on every network it joins (``SharedMember.nets``, the same set ``render_shared_vpn`` gives
    the alias on) and on its own internal sidecar network (``SharedMember.sidecar_net``, which gluetun joins as
    external, ADR-079); core always gets the control port. Subnets come from the stored stack rows, the stored
    sidecar subnets and, for core, the settings; v6 only where the network has a v6 subnet.

    A sidecar network with no stored subnet is left out of the filter (fail safe: no rule can match a subnet we do
    not know, and a wrong guess would drop the helpers' own replies). ``render_shared_vpn`` still joins it, so the
    ``vpn.port_filter`` doctor reports it as unfiltered; the fix is a redeploy of the app, which stores its subnets.
    """
    core = str(rt.settings.network.name)
    net = rt.settings.network
    subnets: dict[str, tuple[str | None, str | None]] = {
        core: (str(net.v4_subnet) if net.v4_subnet else None,
               str(net.v6_subnet) if net.v6_subnet and net.v6_mode != "off" else None)}  # fmt: skip
    for n in {n for m in members for n in m.nets} - {core}:
        row = stack_net.get_by_name(rt.db, n) or {}
        subnets[n] = (row.get("v4_subnet"), row.get("v6_subnet"))
    for m in members:
        if m.sidecar_net:
            subnets[m.sidecar_net] = _sidecar_subnets(rt, m)
    got = port_filter_mod.compute([((*m.nets, m.sidecar_net) if m.sidecar_net else m.nets, m.ports)
                                   for m in members], subnets, core)  # fmt: skip
    if vpn.ipv4_only(vpn.VpnOptions.model_validate({**group(rt), "enabled": True})):
        got = port_filter_mod.without_v6(got)  # the doctor must expect what the render wrote
    return got


def _gw_priority_ok(rt: Any) -> bool:
    """Say whether the daemon's Compose takes ``gw_priority`` (WP-325); an unreachable daemon reads as no."""
    try:
        return supports_gw_priority(rt.docker)
    except DockerUnavailable:
        return False


def _render(rt: Any, want: list[str]) -> Any:
    members = [_member(rt, a) for a in want]
    return render_shared_vpn(group(rt), members, rt.settings, set_fields(rt.secrets),
                             connected=_connected(rt, members), port_filter=port_filter(rt, members),
                             files_dir=f"{rt.paths.stacks.as_posix()}/{ID}/files",
                             supports_gw_priority=_gw_priority_ok(rt),
                             forward_auth=all(rt.secrets.exists(s) for s in vpn.PF_SECRETS.values()))  # fmt: skip


def nets_drift(rt: Any) -> bool:
    """Say whether a fresh ``cs-vpn`` render differs from the running tunnel (same path as ``reconcile``, WP-288).

    False while no tunnel runs or deployed members are gone; a render problem is not drift (the redeploy reports it).
    """
    installed = set(records.installed_apps(rt.db))
    want = sorted(a for a in deployed(rt) if a in installed)
    if not want or (running := _running_hash(rt)) is None:
        return False
    try:
        return bool(_render(rt, want).render_hash != running)
    except RenderError:
        return False


def _create_sidecar_network(rt: Any, a: str, name: str) -> None:
    rt.docker.network_create(
        name, driver="bridge", enable_ipv6=sidecar_net.want_v6(rt), internal=True,
        ipam=[{"subnet": sub} for sub in sidecar_net.wanted_subnets(rt, a)],
        labels={"io.stackhull.managed": "true", "com.docker.compose.project": f"cs-{a}",
                "com.docker.compose.network": name})  # fmt: skip


def _recreate_as_was(rt: Any, name: str, net: dict[str, Any]) -> None:
    """Create ``name`` again with the settings an inspect of it showed (its driver, flags, pools and labels)."""
    pools = [{k: c[f] for k, f in (("subnet", "Subnet"), ("gateway", "Gateway"), ("ip_range", "IPRange"))
              if c.get(f)} for c in ((net.get("IPAM") or {}).get("Config") or []) if c.get("Subnet")]  # fmt: skip
    rt.docker.network_create(
        name, driver=str(net.get("Driver") or "bridge"), enable_ipv6=bool(net.get("EnableIPv6")), ipam=pools,
        labels=dict(net.get("Labels") or {}), options=dict(net.get("Options") or {}),
        internal=bool(net.get("Internal")))  # fmt: skip


def ensure_sidecar_networks(ctx: JobContext, ids: list[str]) -> list[str]:
    """Create the internal sidecar network of every member that has sidecars before ``cs-vpn`` joins it (ADR-079).

    ``cs-vpn`` is reconciled before the member's own ``up``, and it declares the network external, so the network
    must exist by then. It is created with the member project's Compose labels, so the member's ``up`` adopts it
    and its ``down`` removes it (``remove_app`` drops it again when cs-vpn still held it).

    An existing network whose settings differ from these (internal flag, IPv6, the stored subnets; a leftover of
    an earlier join, WP-178) is recreated while no container of any state is configured on it, else reported by
    name. When the new one cannot be created (e.g. its subnet overlaps another network) the old one is put back
    as it was, so the stack never loses an external network. Returns the networks created or recreated: no
    running ``cs-vpn-gluetun`` is on them yet.
    """
    rt, made = ctx.runtime, []
    for a in ids:
        if not rt.registry.get(a).vpn_sidecars:
            continue
        name = vpn.sidecar_network(a)
        net = rt.docker.network_inspect(name)
        if net is not None:
            if not (why := sidecar_net.drift(rt, a, net)):
                continue
            if users := sidecar_net.users(rt, a, net):
                fix = (f"redeploy {a} (cs redeploy {a}) to take over its subnets" if why == [sidecar_net.SUBNETS]
                       else f"turn {a}'s VPN off and on again to recreate it")
                ctx.log(f"warning: {name} differs from what {a} needs ({', '.join(why)}) but is in use by "
                        f"{', '.join(users)}; {fix}")  # fmt: skip
                continue
            ctx.log(f"recreating {name}: it differs from what {a} needs ({', '.join(why)})")
            try:
                rt.docker.network_remove(name)
            except Exception as exc:  # e.g. a network Stackhull does not manage: report, keep going
                ctx.log(f"warning: {name} could not be recreated: {type(exc).__name__}: {exc}")
                continue
            try:
                _create_sidecar_network(rt, a, name)
            except Exception as exc:  # put the old one back: cs-vpn declares it external
                ctx.log(f"warning: {name} could not be recreated ({type(exc).__name__}: {exc}); "
                        "restoring its previous settings")  # fmt: skip
                try:
                    _recreate_as_was(rt, name, net)
                except Exception as again:  # surfaced as the job's failure
                    raise LifecycleError(f"{name} was removed and could not be created again: "
                                         f"{type(again).__name__}: {again}") from exc  # fmt: skip
                continue
            made.append(name)
            continue
        ctx.log(f"creating {name}: the internal network of {a}'s sidecars")
        _create_sidecar_network(rt, a, name)
        made.append(name)
    return made


def drop_sidecar_network(ctx: JobContext, app_id: str) -> bool:
    """Remove an app's internal sidecar network by its exact name when nothing uses it; best effort.

    Used after a remove (its ``compose down`` leaves it while cs-vpn holds it) and after a leave (WP-178). A
    container of any state still configured on it keeps it (``sidecar_net.users``). Never a prune or
    ``--remove-orphans``: every app shares one Compose project name. A failure is logged, never raised.
    Returns True when the network is gone.
    """
    rt, name = ctx.runtime, vpn.sidecar_network(app_id)
    if not rt.registry.get(app_id).vpn_sidecars:
        return True
    try:
        net = rt.docker.network_inspect(name)
        if net is None:
            return True
        if users := sidecar_net.users(rt, app_id, net):
            ctx.log(f"warning: {name} is kept: still attached to {', '.join(users)}")
            return False
        rt.docker.network_remove(name)
        ctx.log(f"removed {name}: {app_id}'s sidecars are off the shared VPN")
        return True
    except Exception as exc:  # an orphan network is harmless; the removal must not fail on it
        ctx.log(f"warning: {name} could not be removed: {exc}")
        return False


def drop_left_network(ctx: JobContext, app_id: str) -> None:
    """After an app's own ``up``: remove its ``cs-<app>-vpn`` when it is not on the shared VPN (a leave, WP-178)."""
    rt = ctx.runtime
    try:
        if not rt.registry.get(app_id).vpn_sidecars or on_shared(rt, app_id):
            return
    except Exception:  # an app without a manifest has no sidecar network to drop
        return
    drop_sidecar_network(ctx, app_id)


def _running_hash(rt: Any) -> str | None:
    info = rt.docker.inspect_container(vpn.SHARED_CONTAINER) or {}
    if not (info.get("State") or {}).get("Running"):
        return None
    return label_value((info.get("Config") or {}).get("Labels"), "io.stackhull.render-hash")


def _record(rt: Any, ids: list[str], *, dirty: bool = False) -> None:
    records.upsert_app(rt.db, ID, options={**_row(rt), "members": ids, "dirty": dirty}, exposure="internal",
                       auth_mode="none")  # fmt: skip


def _read(path: Path) -> bytes | None:
    return path.read_bytes() if path.is_file() else None


def reconcile(ctx: JobContext, app_id: str | None, *, leaving: bool = False) -> Change | None:
    """Bring ``cs-vpn`` to its members (``app_id`` joins, leaves or changed); None when nothing moved.

    ``app_id=None`` re-renders for the stored settings (``vpn.redeploy``). A failure puts the
    previous stack back before it raises.
    """
    rt = ctx.runtime
    was = deployed(rt)
    joining = app_id is not None and not leaving and is_member(rt, app_id)
    if app_id is not None and not (joining or app_id in was):
        return None
    if LOCK not in _held():  # the job's lock list decides this; never recreate the tunnel under a member alone
        raise LifecycleError(f"changing the shared VPN needs the {LOCK} lock")
    installed = set(records.installed_apps(rt.db))
    # a member leaves only in its own job: until then it still runs on container:cs-vpn-gluetun (ADR-074)
    want = sorted({a for a in was if a != app_id and a in installed} | ({app_id} if joining else set()))
    stack = rt.paths.stacks / ID
    change = Change(app_id, [a for a in want if a != app_id], was, {n: _read(stack / n) for n in _STACK_FILES},
                    dirty=bool(_row(rt).get("dirty")))  # fmt: skip
    try:
        if not want:
            if (stack / "compose.yml").is_file():
                ctx.log(f"no app is on the shared VPN any more: removing {vpn.SHARED_CONTAINER}")
                change.upped = True
                _compose(ctx, "down", rt.docker.compose_down, ID)
            shutil.rmtree(stack, ignore_errors=True)
            _record(rt, [])
            return change if was else None
        if (rec := records.get_app(rt.db, ID)) is not None:
            _repin_endpoint(ctx, rec)
        try:
            result = _render(rt, want)
        except RenderError as exc:
            raise LifecycleError(str(exc)) from None
        sw = write_stack(result, SimpleNamespace(id=ID, secrets=()), rt.secrets, rt.paths,
                         files_gid=rt.settings.media.pgid)  # fmt: skip
        same = want == was and not sw.changed and _running_hash(rt) == result.render_hash
        # cs-vpn joins them as external: they exist before its pull/up, on the unchanged path too (WP-178)
        made = ensure_sidecar_networks(ctx, want)
        if same and not made:
            if _row(rt).get("dirty"):
                _record(rt, want)
            return None
        if same:  # an unchanged stack: Compose would not move the running gluetun onto a new network
            ctx.log(f"recreating {vpn.SHARED_CONTAINER}: it is not on {', '.join(made)}")
        else:
            ctx.log(f"recreating {vpn.SHARED_CONTAINER} for {', '.join(want)}")
        _compose(ctx, "pull", rt.docker.compose_pull, ID)
        if joining and app_id not in was:  # its ports move to the shared gluetun
            _free_ports(ctx, change)
        change.upped = True
        if same:
            _compose(ctx, "recreate", lambda project, stack_dir, on_line: rt.docker.compose_recreate(
                project, stack_dir, [vpn.SHARED_SERVICE], on_line=on_line), ID)  # fmt: skip
        else:
            _compose(ctx, "up", rt.docker.compose_up, ID)
        _wait_tunnel(ctx)
        if not same and (change.dirty or not was):  # new settings or a first tunnel: never on a plain join
            _precheck_ipv6(ctx, bool(was))
        _record(rt, want)
    except BaseException as exc:
        rollback(ctx, change, unhealthy=isinstance(exc, HealthGateFailed),
                 pending_log=V6_PENDING_LOG if isinstance(exc, Ipv6DoesNotRoute) else PENDING_LOG)  # fmt: skip
        raise
    return change


def _precheck_ipv6(ctx: JobContext, had_tunnel: bool) -> None:
    """Refuse a new tunnel whose IPv6 does not route, before any member moves onto it (WP-184, R68).

    gluetun's HEALTHCHECK dials IPv4 only, so a dead IPv6 address passes it and the members that try IPv6
    first stall. This runs the ``vpn.ipv6`` doctor probe (``preflight._probe_tunnel``) in the new namespace,
    up to ``V6_TRIES`` times ``V6_GAP_S`` apart until both families pass. Only a tunnel with an IPv6 address is
    probed. IPv6 failing on every try, with IPv4 connecting on the last, raises :class:`Ipv6DoesNotRoute`; a
    probe that cannot run, or a tunnel where IPv4 does not connect either, only logs a warning (fail open:
    ``vpn.ipv6`` and the watch report it later).
    """
    from stackhull.net import preflight  # preflight imports the lifecycle

    rt = ctx.runtime
    if not preflight._has_v6({**group(rt), "enabled": True}):
        return
    cc, res = SimpleNamespace(db=rt.db, docker=rt.docker), None
    for n in range(V6_TRIES):
        if n:
            _sleep(V6_GAP_S)
        try:
            res = preflight._probe_tunnel(cc, vpn.SHARED_CONTAINER)
        except Exception as exc:  # the pre-check never fails a job for its own error
            ctx.log(f"warning: the IPv6 check of {vpn.SHARED_CONTAINER} could not run ({type(exc).__name__}); "
                    "continuing without it")  # fmt: skip
            return
        if res is None:
            ctx.log(f"warning: the IPv6 check of {vpn.SHARED_CONTAINER} could not run; continuing without it")
            return
        if res == (True, True):
            ctx.log(f"{vpn.SHARED_CONTAINER}: IPv6 and IPv4 both pass through the new tunnel")
            return
    if res != (True, False):
        ctx.log(f"warning: IPv4 does not connect through the new {vpn.SHARED_CONTAINER} either, so its IPv6 "
                "check says nothing; continuing (cs doctor checks it again)")  # fmt: skip
        return
    ctx.log(f"{vpn.SHARED_CONTAINER}: IPv4 connects through the new tunnel and IPv6 does not ({V6_TRIES} tries)")
    raise Ipv6DoesNotRoute(f"{vpn.SHARED_CONTAINER}: {V6_REFUSED} {V6_KEPT if had_tunnel else V6_NONE}")


def _free_ports(ctx: JobContext, change: Change) -> None:
    """Free the ports ``cs-vpn`` takes over: stop the joiner's main, then its old own gluetun (D22).

    Only main-container ports move to the tunnel (``SharedMember.binds``); a sidecar keeps its own, on its
    internal network (ADR-079), which publishes nothing. Main stops first, so it never runs a moment without
    its tunnel. The old gluetun is only stopped: the redeploy removes it once the app passed its gate, and a
    failed join starts it again, then main in it (:func:`rollback`, REV-614).
    """
    rt, app_id = ctx.runtime, str(change.app_id)
    main = container_name(app_id, "main")
    if (info := rt.docker.inspect_container(main)) and (info.get("State") or {}).get("Running"):
        ctx.log(f"{app_id} joins the shared VPN: stopping {main} to free its ports")
        change.modes[main] = str((info.get("HostConfig") or {}).get("NetworkMode") or "")
        rt.docker.stop_container(main)
        change.stopped.append(main)
    if (old := old_gluetun(rt, app_id)) is not None:
        name = gluetun_name(app_id)
        change.modes[STALE] = str(old.get("Id") or name)
        if (old.get("State") or {}).get("Running"):
            ctx.log(f"{app_id} joins the shared VPN: stopping its old {name} to free its ports (kept until the join passes)")
            rt.docker.stop_container(name)
            change.stopped.append(name)


def _wait_tunnel(ctx: JobContext) -> None:
    """Wait for ``cs-vpn-gluetun`` to be Docker-healthy, as an own sidecar's ``depends_on: service_healthy`` does.

    ``unhealthy`` fails at once, like Compose; so does a missing or exited container.
    """
    _wait_healthy(ctx, vpn.SHARED_CONTAINER, TUNNEL_TIMEOUT_S)


def _wait_healthy(ctx: JobContext, name: str, timeout: float) -> None:
    """Wait up to ``timeout`` for gluetun ``name`` to be Docker-healthy; raise ``HealthGateFailed`` otherwise.

    gluetun's HEALTHCHECK passes only once its firewall and tunnel are up: a Running gluetun is not yet a
    kill-switch. ``unhealthy``, a missing, exited or HEALTHCHECK-less container fail at once.
    """
    rt, restarts = ctx.runtime, {}
    deadline = _clock() + timeout
    while not (r := _one(rt, name, DockerProbe(container=name), restarts)).ok:
        if r.fatal or r.detail.endswith("unhealthy") or _clock() >= deadline:
            _fail(ctx, r)
        _sleep(POLL_S)
    ctx.log(f"{name}: {r.detail}")


def _restart(ctx: JobContext, app_id: str) -> None:
    """Gate the mounts (R59, ADR-072), then recreate the member onto the namespace it now shares."""
    require_app_mounts(ctx, app_id)
    restart_onto_namespace(ctx, app_id)


def cascade(ctx: JobContext, change: Change, skipped: list[str] | None = None) -> None:
    """Recreate every other member onto the recreated namespace, then gate it; one error names all failures.

    Members go one at a time, providers first (WP-90): crossseed's gate logs into qbittorrent, so
    qbittorrent is restarted and healthy before crossseed starts. A skipped member still orders the rest.
    ``skipped`` (WP-312b) collects the members a mount hold left untouched.
    """
    rt, failed = ctx.runtime, []
    for a in cascade_order(rt.registry, change.others, ctx.log):
        if not records.wants_running(rt.db, a):  # ADR-072: a stopped member stays stopped; start_app fixes it
            continue
        try:
            require_app_mounts(ctx, a)
        except LifecycleError as exc:  # R59: held; releasing the hold restarts it onto the tunnel later
            ctx.log(f"{a}: skipped, held: {exc}")
            if skipped is not None:
                skipped.append(a)
            continue
        except Exception as exc:  # any other error is collected like a restart failure
            failed.append(f"{a}: {exc}")
            continue
        try:
            restart_onto_namespace(ctx, a)
            health_gate(ctx, rt.registry.get(a))
        except Exception as exc:  # every member gets its restart; the job fails once, after all of them
            failed.append(f"{a}: {exc}")
    if failed:
        raise LifecycleError("after the shared VPN was recreated: " + "; ".join(failed))


def _seen(rt: Any, app_id: str) -> tuple[Any, ...] | None:
    try:
        m = running(rt, rt.registry.get(app_id))
    except Exception:  # an app without a manifest has no route or link to follow
        return None
    return (m.http_port, tuple(sorted(p.container for p in m.containers.main.ports)),
            tuple(sorted({p.port for p in m.provides if p.port})))  # fmt: skip


def ports_seen(rt: Any, ids: list[str]) -> dict[str, tuple[Any, ...] | None]:
    """Return each app's route, published and link ports as the edge and links read them now (``running``)."""
    return {a: _seen(rt, a) for a in dict.fromkeys(ids) if a != ID}


def follow_moves(ctx: JobContext, before: dict[str, tuple[Any, ...] | None]) -> list[str]:
    """Queue an edge apply and a links sync for every app whose ports moved since ``before`` (ADR-077).

    A join or a leave moves an app with ``vpn_shared`` to or from its fixed alternate ports: its route and the
    links it serves follow ``health.running``, so without this they would keep the old port until the nightly
    reconcile. Without job workers (the CLI) nothing is queued. Never raises.
    """
    rt = ctx.runtime
    moved = [a for a, was in before.items() if _seen(rt, a) != was]
    if not moved:
        return []
    from stackhull.lifecycle.edge import trigger_apply  # edge imports redeploy, which imports this module
    from stackhull.links import reconcile as links

    ctx.log(f"{', '.join(moved)}: ports moved with the shared VPN; queueing the edge and a links sync")
    try:
        trigger_apply(rt)
        runner = getattr(rt, "runner", None)
        if runner is not None and runner.accepting:
            for a in moved:
                links.request_sync(rt, {"app": a}, actor="system")
    except Exception as exc:  # the nightly reconcile still catches up
        ctx.log(f"warning: the edge or links could not be queued: {type(exc).__name__}: {exc}")
    return moved


def rollback(ctx: JobContext, change: Change, *, unhealthy: bool = False, pending_log: str = PENDING_LOG) -> None:
    """Best effort: put the previous ``cs-vpn`` stack and membership back and restart what it moved.

    ``unhealthy``: the new tunnel failed its health gate (or the IPv6 pre-check, WP-184); once the restored one
    is healthy with saved settings still pending, the line ``pending_log`` says so (WP-180). It changes nothing
    else.

    Without an ``up`` (a failed pull) Docker never changed: only the files and the record go back.
    The record keeps the stored settings pending when they were before the job: they never ran.
    Every wanted-running member of the restored render moves onto the restored tunnel, the job's own
    app too (WP-154): left alone it would stay on the replaced gluetun's dead namespace.
    """
    rt = ctx.runtime
    stack = rt.paths.stacks / ID
    try:
        if not any(change.snapshot.values()):
            if change.upped and (stack / "compose.yml").is_file():
                _compose(ctx, "down", rt.docker.compose_down, ID)
            shutil.rmtree(stack, ignore_errors=True)
        else:
            stack.mkdir(parents=True, exist_ok=True)
            for name, data in change.snapshot.items():
                target = stack / name
                if data is None:  # the failed attempt added it: the restored render has no filter for it
                    target.unlink(missing_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                # created at 0600 (files/ at 0640, as write_stack writes them), never widened first
                _write_if_changed(target, data, 0o640 if name.startswith("files/") else 0o600)
            files_dir = stack / "files"
            if files_dir.is_dir():
                # N1: leave files/ as _write_files does (0750, owned by the app gid), or gluetun cannot read the
                # restored filter after a failed deploy. Own try (WP-294 review nit 3): a raise here must not skip
                # the restore below -- a wrong mode is a smaller failure than a tunnel left down.
                try:
                    os.chmod(files_dir, 0o750)  # nosec B103 - same S2 exception as _write_files
                    _chown(files_dir, rt.settings.media.pgid)
                    for restored in files_dir.iterdir():
                        if restored.is_file():
                            _chown(restored, rt.settings.media.pgid)
                except OSError as exc:
                    ctx.log(f"warning: the restored VPN filter's permissions were not set: {exc}")
            if change.upped:
                _compose(ctx, "up", rt.docker.compose_up, ID)
        # the old settings run again: what was pending stays pending (a save during the job too), WP-101
        _record(rt, change.was, dirty=change.dirty or bool(_row(rt).get("dirty")))
    except Exception as exc:  # the original error is the one the job reports
        ctx.log(f"warning: the shared VPN could not be put back: {exc}")
    if change.upped and any(change.snapshot.values()):  # members restart onto a tunnel that is up
        try:
            _wait_tunnel(ctx)
        except Exception as exc:
            ctx.log(f"warning: the restored {vpn.SHARED_CONTAINER} is not healthy: {exc}")
        else:
            if unhealthy and pending(rt):
                ctx.log(pending_log)
    if change.stopped and (app_id := change.app_id):  # the joiner goes back onto its old network
        main = container_name(app_id, "main")
        try:
            for name in reversed(change.stopped):  # the old own gluetun first, then main in it (REV-614)
                if name == main:
                    mode = change.modes.get(name, "")
                    if not in_tunnel(mode) or (_in_old(change, mode) and not _old_healthy(ctx, app_id)):
                        _left_stopped(ctx, app_id)  # fail closed: no live tunnel to start in (WP-149, D22)
                        continue
                    require_app_mounts(ctx, app_id)  # R59: before main starts again
                try:
                    rt.docker.start_container(name)
                except Exception as exc:
                    if name == main:
                        raise
                    ctx.log(f"warning: {name} could not start again: {exc}")  # main then stays stopped
                    continue
                if name != main:
                    ctx.log(f"{app_id}: the join failed; back on its own {name} until a redeploy joins it")
            if main not in change.stopped and records.wants_running(rt.db, app_id):  # it kept a dead namespace
                require_app_mounts(ctx, app_id)
                _compose(ctx, "restart", lambda project, stack_dir, on_line: rt.docker.compose_restart(
                    project, stack_dir, [app_id], on_line=on_line), app_id)
        except Exception as exc:
            ctx.log(f"warning: {app_id} could not go back onto {', '.join(change.stopped)}: {exc}")
    for a in change.was if change.upped else ():  # a joiner is never in ``was``: it went back above
        if not records.wants_running(rt.db, a):  # ADR-072; a removed app is ``stopped`` before its reconcile
            continue
        try:
            if a == change.app_id and not _stack_on_shared(rt, a):  # its job already rendered it off the tunnel
                _stop_leaver(ctx, a)
                continue
            _restart(ctx, a)
        except Exception as exc:  # every member gets its restart
            ctx.log(f"warning: {a} could not restart onto the shared VPN: {exc}")


def _in_old(change: Change, mode: str) -> bool:
    """Say whether a ``NetworkMode`` joins the joiner's old own gluetun (D22): by its id, its name, or ``service:``."""
    target = mode.split(":", 1)[1] if ":" in mode else ""
    return mode.startswith("service:") or (bool(target) and target in (
        change.modes.get(STALE), gluetun_name(str(change.app_id))))


def _old_healthy(ctx: JobContext, app_id: str) -> bool:
    """Say whether the joiner's old own gluetun is back and healthy, so main may start in its namespace (REV-614).

    Running is not enough: a freshly started gluetun runs before its firewall is up, so main waits for its
    HEALTHCHECK, bounded by ``OLD_TUNNEL_TIMEOUT_S``. Anything else leaves main stopped (fail closed).
    """
    name = gluetun_name(app_id)
    if old_gluetun(ctx.runtime, app_id) is None:
        return False
    try:
        _wait_healthy(ctx, name, OLD_TUNNEL_TIMEOUT_S)
    except Exception as exc:
        ctx.log(f"warning: {name} did not become healthy again ({exc}); {app_id} is not started in it")
        return False
    return True


def _stack_on_shared(rt: Any, app_id: str) -> bool:
    """Say whether the app's written stack puts main in ``cs-vpn-gluetun``'s namespace (a recreate keeps it there).

    The job's own app was re-rendered before ``cs-vpn`` was: a member that is leaving now has a stack with its
    own gluetun or a plain network. An unreadable stack counts as off the tunnel, so the caller fails closed.
    """
    import yaml

    try:
        doc = yaml.safe_load((rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8")) or {}
        main = (doc.get("services") or {}).get(app_id) or {}
    except (OSError, yaml.YAMLError, AttributeError):
        return False
    return isinstance(main, dict) and main.get("network_mode") == f"container:{vpn.SHARED_CONTAINER}"


def _stop_leaver(ctx: JobContext, app_id: str) -> None:
    """Stop a leaver's main that the rollback put back on the tunnel's record: its new stack is off the tunnel.

    Recreating it from that stack would run it beside the restored tunnel, which still publishes its ports, or
    on a plain network; it stays stopped (fail closed, WP-149) until its next job. ``desired_state`` stays.
    """
    rt, main = ctx.runtime, container_name(app_id, "main")
    if ((rt.docker.inspect_container(main) or {}).get("State") or {}).get("Running"):
        rt.docker.stop_container(main)
    ctx.log(f"{app_id}: left stopped: its render left the shared VPN, which was rolled back; redeploy it again")


def _left_stopped(ctx: JobContext, app_id: str) -> None:
    """Say a failed join left the joiner's main stopped: its old container has no tunnel (WP-149).

    ``desired_state`` stays ``running``: the operator asked for the app on the VPN, and a start recreates it there.
    """
    ctx.log(f"{app_id}: left stopped: the VPN join failed and its old container has no tunnel")
    activity.record(ctx.runtime.db, actor="system", action=JOIN_FAILED, target=app_id)


def _redeploy_job(ctx: JobContext, p: dict[str, Any]) -> None:
    rt = ctx.runtime
    seen = ports_seen(rt, sorted(set(members(rt)) | set(deployed(rt))))
    listening = vpn_listeners.snapshot(rt, None)  # R66: the members restart in order; the first to bind a port wins
    try:
        _redeploy(ctx)
        if found := vpn_listeners.verify(rt, None, listening):
            raise LifecycleError(vpn_listeners.message(None, found))
    finally:  # a member restart can fail after the membership moved: the route follows it all the same
        follow_moves(ctx, seen)
    from stackhull.net import tunnel_watch

    tunnel_watch.watch(ctx, only=vpn.SHARED_CONTAINER)  # warn only: a v6 drop never fails the job (WP-145)


def _redeploy(ctx: JobContext) -> None:
    if change := reconcile(ctx, None):
        cascade(ctx, change)
        return
    rt = ctx.runtime
    stuck = [a for a in deployed(rt) if namespace_stale(rt, a) or namespace_gone(rt, a)]
    if not stuck:
        ctx.log("no changes")
        return
    ctx.log(f"no changes; still on a replaced {vpn.SHARED_CONTAINER}: {', '.join(stuck)}")
    cascade(ctx, Change(None, stuck, stuck))


def _locks(p: dict[str, Any], rt: Any) -> list[str]:
    return [LOCK, *(f"app:{a}" for a in sorted((set(members(rt)) | set(deployed(rt))) - {ID}))]


def _held_set(job: Callable[[JobContext, dict[str, Any]], Any]) -> Callable[[JobContext, dict[str, Any]], Any]:
    """Wrap a shared-VPN job so its ``_locks`` set is verified under the locks (WP-350).

    ``_locks`` reads the members before the wait; another job can add one meanwhile and the cascade would then hit
    ``locks.require`` mid-run. The set is re-read once held and, if it grew, re-taken (``LOCK_ATTEMPTS`` rounds); the
    job then fails (nothing started), visibly: the operator and the segment migration both wait on it.
    """

    def run(ctx: JobContext, p: dict[str, Any]) -> Any:
        ok, out = ctx.run_locked(lambda: _locks(p, ctx.runtime), lambda: job(ctx, p), label="shared VPN")
        if not ok:
            raise LifecycleError("the set of shared-VPN members kept changing; nothing was changed, run it again")
        return out

    return run


register_kind("vpn.redeploy", _held_set(_redeploy_job), locks=lambda p, rt: [])


# --- after a host or dockerd restart (WP-151) -------------------------------------------------
# A member (``container:cs-vpn-gluetun``, another project) has no compose ordering on the tunnel, so this
# job puts it right once the manager is up.

BOOT_KIND = "vpn.boot_check"
BOOT_DOWN = "vpn.boot_tunnel_down"  # activity action: the tunnel never became healthy, members were stopped
BOOT_DONE = "vpn.boot_check"  # activity action: the summary of one check


def _boot_members(rt: Any) -> list[str]:
    """Return the apps the boot check guards: the stored and the recorded members.

    An upgraded own app that still runs live in its own old gluetun (``health.on_old_gluetun``) is left out:
    it has a working tunnel, and stopping it when no shared tunnel exists would be an outage the upgrade
    never asked for (REV-614). Its redeploy joins it. Any other pending joiner is guarded (fail closed).
    """
    deployed_now = set(deployed(rt))
    return sorted(deployed_now | {a for a in members(rt) if a in deployed_now or not on_old_gluetun(rt, a)})


def _needs_fix(rt: Any, app_id: str) -> bool:
    up = ((rt.docker.inspect_container(container_name(app_id, "main")) or {}).get("State") or {}).get("Running")
    return not up or namespace_stale(rt, app_id) or namespace_gone(rt, app_id) or tunnel_ok(rt, app_id) is False


def _boot_check_job(ctx: JobContext, p: dict[str, Any]) -> dict[str, Any]:
    """Wait for ``cs-vpn-gluetun``, then restart the wanted members that are not on its namespace; fail closed."""
    rt, ids = ctx.runtime, _boot_members(ctx.runtime)
    if not ids:
        ctx.log("no app is on the shared VPN: nothing to do")
        return {"fixed": [], "stopped": []}
    try:
        _wait_tunnel(ctx)
    except Exception as exc:  # unhealthy, missing or timed out: no member may run without the tunnel
        stopped = []
        for a in ids:
            name = container_name(a, "main")
            if ((rt.docker.inspect_container(name) or {}).get("State") or {}).get("Running"):
                rt.docker.stop_container(name)
                stopped.append(a)
        ctx.log(f"{vpn.SHARED_CONTAINER} is not healthy ({exc}); stopped: {', '.join(stopped) or 'none'}")
        activity.record(rt.db, actor="system", action=BOOT_DOWN, detail={"stopped": stopped, "reason": str(exc)})
        return {"fixed": [], "stopped": stopped}
    todo = [a for a in ids if records.wants_running(rt.db, a) and _needs_fix(rt, a)]
    held: list[str] = []  # WP-312b: a mount-held member is not restarted, so it is not "fixed"
    fixed = list(todo)  # fail closed: if the cascade raises part-way, every member it may have touched is listed
    try:
        if todo:
            cascade(ctx, Change(None, todo, todo), skipped=held)
            fixed = [a for a in todo if a not in held]
    finally:
        activity.record(rt.db, actor="system", action=BOOT_DONE, detail={"fixed": fixed})
    if not todo:
        ctx.log("every shared member is on a healthy tunnel: nothing to do")
    return {"fixed": fixed, "stopped": []}


def start_boot_check(rt: Any) -> int | None:
    """Startup hook: queue ``vpn.boot_check`` when an app is on the shared VPN; never waits for it."""
    if not _boot_members(rt):
        return None
    try:
        return rt.runner.submit(BOOT_KIND, {}, actor="system")
    except JobConflict:
        return None


register_kind(BOOT_KIND, _held_set(_boot_check_job), locks=lambda p, rt: [],
              single_flight=True)


# --- an inline namespace watch (WP-314, NET-1) ------------------------------------------------
# A gluetun that crashed or was restarted by Docker leaves every member in its dead namespace. This check
# runs on the scheduler thread (no job row while healthy) and submits the single-flight boot check only
# when a member is stuck. It uses inspect calls only: no exec and no tunnel probe.

HEAL_NAME = "vpn.self_heal"  # the schedule name and the activity action; not a job kind
HEAL_GAVE_UP = "vpn.self_heal_gave_up"
HEAL_EVERY_S = 120
HEAL_GAP_S = 600  # at most one submission per ten minutes
HEAL_MAX = 3  # unresolved submissions before the watch gives up
_heal_lock = threading.Lock()
_heal: dict[str, Any] = {}


def _heal_reset() -> None:
    """Forget the whole backoff state (the tests; a member seen healthy only clears its own count)."""
    with _heal_lock:
        _heal.clear()
        _heal.update(last=None, counts={}, gave=set(), error=None, seen=frozenset(), tunnel=None)


_heal_reset()


def _gluetun_stopped_on_purpose(rt: Any) -> bool:
    """Say whether the operator recorded the shared tunnel as stopped (forward-compatible: no path sets it today)."""
    try:
        row = rt.db.connection().execute(
            "SELECT installed, desired_state FROM apps WHERE id = ?", (ID,)).fetchone()
    except Exception:  # no table or row: nothing was stopped on purpose
        return False
    return bool(row) and bool(row["installed"]) and row["desired_state"] == "stopped"


def _busy(rt: Any, ids: list[str]) -> set[str] | None:
    """Return the members a live job touches, or ``None`` when the whole tick must be skipped.

    A boot check, a redeploy or a backup (it may stop any app) skips the tick; any other job skips only its own app.
    """
    live = rt.db.connection().execute(
        "SELECT kind, app_id FROM jobs WHERE status IN ('queued','running')").fetchall()
    if any(r["kind"] in {BOOT_KIND, "vpn.redeploy", "backup.run"} for r in live):
        return None
    return {r["app_id"] for r in live if r["app_id"] in set(ids)}


def _mount_held(rt: Any) -> set[str]:
    """Return the members an R59 mount hold stopped on purpose (by app id and by container name)."""
    from stackhull.lifecycle.redeploy import load_holds

    holds = load_holds(rt)
    return set(holds) | {str(e.get("app")) for e in holds.values()}


def _stuck(rt: Any, ids: list[str]) -> tuple[list[str], tuple[str, str]] | None:
    """Return ``(wanted unheld members off the live tunnel, the tunnel's (Id, StartedAt))``.

    ``None`` while gluetun is down or unreadable.

    One inspect of the tunnel and one per member; an inspect error propagates and aborts the tick.
    """
    tunnel = rt.docker.inspect_container(vpn.SHARED_CONTAINER)
    if not tunnel or not (tunnel.get("State") or {}).get("Running"):
        return None  # Docker's restart policy owns a down tunnel; the boot check fails closed
    if str(((tunnel.get("State") or {}).get("Health") or {}).get("Status") or "") in ("unhealthy", "starting"):
        return None  # a boot check would stop every member on a tunnel that is only unwell; wait for it
    # one tunnel inspect per tick instead of health.namespace_stale/_gone (which re-inspect it per member); same logic
    held, since = _mount_held(rt), _started_key(tunnel)
    out = []
    for a in ids:
        name = container_name(a, "main")
        if a in held or name in held or not records.wants_running(rt.db, a):
            continue
        main = rt.docker.inspect_container(name) or {}
        mode = str((main.get("HostConfig") or {}).get("NetworkMode") or "")
        gone = mode.startswith("container:") and mode.split(":", 1)[1] not in (tunnel.get("Id"), vpn.SHARED_CONTAINER)
        started = _started_key(main)
        if not (main.get("State") or {}).get("Running") or gone or (
                started is not None and since is not None and started < since):
            out.append(a)
    return out, (str(tunnel.get("Id")), str((tunnel.get("State") or {}).get("StartedAt")))


def stuck_members(rt: Any) -> list[str] | None:
    """Return the members stuck off the live tunnel; ``None`` while gluetun is down or unreadable (read-only)."""
    seen = _stuck(rt, deployed(rt))
    return None if seen is None else seen[0]


def _heal_step(rt: Any) -> None:
    ids = deployed(rt)
    if not ids or _gluetun_stopped_on_purpose(rt):
        return
    busy = _busy(rt, ids)
    if busy is None:
        return
    free = [i for i in ids if i not in busy]
    if not free:
        return  # every member has a live job: no Docker call
    seen_now = _stuck(rt, free)
    if seen_now is None:
        return  # unknown: the backoff state stays as it was
    stuck, ident = seen_now
    now, cur = _clock(), frozenset(stuck)
    with _heal_lock:
        if _heal["tunnel"] not in (None, ident):  # gluetun restarted: a new failure, not the old one (C4)
            _heal["counts"].clear()
            _heal["gave"].clear()
        _heal["tunnel"] = ident
        for m in [m for m in _heal["counts"] if m not in cur and m not in busy]:  # seen healthy: a fresh budget
            del _heal["counts"][m]
        _heal["gave"] &= cur | busy
        prev, _heal["seen"] = _heal["seen"], cur
        both = cur & prev  # debounce per member: stuck on this tick and the last
        if not both or (_heal["last"] is not None and now - _heal["last"] < HEAL_GAP_S):
            return  # the gap only moves on a successful submit, so it holds across set changes
        counts = _heal["counts"]
        out = sorted(m for m in both if counts.get(m, 0) >= HEAL_MAX and m not in _heal["gave"])
        todo = sorted(m for m in both if counts.get(m, 0) < HEAL_MAX)
    from stackhull.notify import events  # events imports the job runner

    wrote: list[str] = []
    try:
        for m in out:  # a member counts as given up only once its row is written (C6)
            activity.record(rt.db, actor="system", action=HEAL_GAVE_UP, target=m,
                            detail={"stuck": [m], "submissions": HEAL_MAX})
            with _heal_lock:
                _heal["gave"].add(m)
            wrote.append(m)
    finally:
        if wrote:  # one notice per tick naming every member that gave up (C5)
            events.emit("vpn_self_heal_gave_up", tunnel=vpn.SHARED_CONTAINER, stuck=",".join(wrote))
    if not todo:
        return
    try:
        job_id = rt.runner.submit(BOOT_KIND, {}, actor="system")
    except JobConflict:
        return
    with _heal_lock:
        _heal["last"] = now
        for m in todo:
            _heal["counts"][m] = _heal["counts"].get(m, 0) + 1
    activity.record(rt.db, actor="system", action=HEAL_NAME, detail={"stuck": todo, "job_id": job_id})
    events.emit("vpn_self_heal", tunnel=vpn.SHARED_CONTAINER, stuck=",".join(todo), job_id=job_id)


FORWARD_LOCK_S = 5  # how long the tick waits for qBittorrent's lock; a busy app is simply tried again next tick
FORWARD_EXEC_S = 5.0  # the tick's own limit on qBittorrent's hooks (they run on the scheduler thread)
FORWARD_FILE_S = 10  # the limit on the ``cat`` of gluetun's port file (the exec default is 60 s)
FORWARD_FAILS = 3  # consecutive transient failures before the tick backs off
FORWARD_BACKOFF = 15  # ticks skipped after that (about 30 minutes at the two-minute interval)
FORWARD_RECHECK = 15  # an unchanged port is re-read from qBittorrent every this many ticks (about 30 minutes)
REFUSED = "login refused"  # in a hook's failure text: qBittorrent said no (401, "Fails.") to the stored credentials
BANNED = "login banned"  # in a hook's failure text: qBittorrent banned Stackhull's address (HTTP 403) after failed logins
REFUSED_PAUSE_TICKS = 30  # a refusal pauses the logins this long (about 1 h), then one probe login is sent
BAN_PAUSE_TICKS = 32  # a ban pauses them a little longer than qBittorrent's default 1 h ban; a credentials change is no help
# the tick's state, guarded by ``_heal_lock`` (the tick and a member's redeploy run on different threads):
# ``tick``: runs so far; ``port`` / ``started``: what the last good check saw; ``pause``: ``None`` or
# ``{"key": credentials digest, "until_tick": n, "why": "refused" | "banned"}``. Never a credential value.
_FWD0: dict[str, Any] = {"fails": 0, "skip": 0, "recheck": 0, "port": None, "started": None, "tick": 0, "pause": None}
_fwd: dict[str, Any] = dict(_FWD0)


def forwarding_on(rt: Any) -> bool:
    """Say whether the shared tunnel asks its provider for a forwarded port."""
    return group(rt).get("port_forwarding") is True


def forwarded_port(rt: Any) -> int | None:
    """Read gluetun's ``/tmp/gluetun/forwarded_port``; ``None`` when there is no file, no port or no answer."""
    try:
        res = rt.docker.exec(vpn.SHARED_CONTAINER, ["cat", vpn.PORT_FILE], timeout=FORWARD_FILE_S)
    except (DockerUnavailable, DockerError):
        return None
    first = (res.stdout or "").strip().split(",")[0].strip() if res.exit_code == 0 else ""
    return int(first) if first.isdigit() and 1 <= int(first) <= 65535 else None


def _why(res: Any) -> str | None:
    """Say why a failed hook result is a login that qBittorrent said no to: ``refused``, ``banned`` or ``None``."""
    if res.ok:
        return None
    text = str(res.message)
    return "banned" if BANNED in text else "refused" if REFUSED in text else None


def read_actual(rt: Any) -> tuple[int | None, str | None]:
    """Ask qBittorrent for the ``listen_port`` it really has (a read-only hook): ``(port, why)``.

    ``why`` is ``refused`` or ``banned`` when qBittorrent said no to the login: retrying only earns or extends a ban.
    """
    shim = SimpleNamespace(runtime=rt, log=lambda m: log.debug("%s", redact(str(m))))
    res = run_phase(shim, vpn.FORWARD_APP, "listen_port", mode="check", limit=FORWARD_EXEC_S)
    port = res.value if res.ok else None
    port = port if isinstance(port, int) and not isinstance(port, bool) else None
    return port, _why(res)


def actual_port(rt: Any) -> int | None:
    """Return qBittorrent's actual ``listen_port``; ``None`` when it cannot say."""
    return read_actual(rt)[0]


def _creds_key(rt: Any) -> str:
    """Return a digest of the WebUI credentials Stackhull holds, to notice a change; the values never leave this function."""
    h = hashlib.sha256()
    for name in vpn.PF_SECRETS.values():
        try:
            h.update(rt.secrets.get(name).reveal().encode())
        except Exception:  # a missing secret is part of the digest
            h.update(b"-")
        h.update(b"\0")
    return h.hexdigest()


def _qbit_key(rt: Any) -> Any:
    """Return qBittorrent's container id and start time, so a restart is noticed; ``None`` when it is not running."""
    try:
        info = rt.docker.inspect_container(container_name(vpn.FORWARD_APP, "main"))
    except (DockerUnavailable, DockerError):
        return None
    key = _started_key(info)
    return None if key is None else ((info or {}).get("Id"), key)


def current_pause() -> dict[str, Any] | None:
    """Return the stored pause object itself (even a due one), to compare and clear after a good login."""
    with _heal_lock:
        return _fwd["pause"]


def pause_state(rt: Any) -> dict[str, Any] | None:
    """Return the pause that holds logins right now, else ``None``.

    A pause ends by itself when due (the next login is the probe). A refused pause also ends when the stored
    credentials change; a ban pause does not (the ban is per address, and a login during it extends it).
    """
    key = _creds_key(rt)
    with _heal_lock:
        p = _fwd["pause"]
        if p is None or _fwd["tick"] >= p["until_tick"]:
            return None
        if p["why"] == "refused" and p["key"] != key:
            _fwd["pause"], _fwd["recheck"] = None, FORWARD_RECHECK  # lifted: look at qBittorrent on this tick
            return None
        return p


def note_login_failure(rt: Any, why: str) -> None:
    """Pause the logins (one timed pause); say so once per episode."""
    ticks = BAN_PAUSE_TICKS if why == "banned" else REFUSED_PAUSE_TICKS
    key = _creds_key(rt)
    with _heal_lock:
        old = _fwd["pause"]
        _fwd["pause"] = {"key": key, "until_tick": _fwd["tick"] + ticks, "why": why}
    if old is None or old["why"] != why:
        if why == "banned":
            log.warning("qBittorrent banned this address after failed logins: port forwarding retries in about 1 h")
        else:
            log.warning("qBittorrent refused the stored WebUI credentials: port forwarding retries hourly "
                        "(enter the current password under Credentials)")


def clear_pause(seen: dict[str, Any] | None) -> None:
    """End the pause after a good login, but only if it is still the one that was read (a newer one stays)."""
    with _heal_lock:
        if seen is not None and _fwd["pause"] is seen:
            _fwd["pause"] = None


def reconcile_forwarding(rt: Any, jctx: Any = None, *, mode: str = "redeploy") -> str | None:
    """Give qBittorrent the provider's forwarded port: run its ``configure`` hook with the port gluetun holds (WP-323b).

    Nothing is stored: the hook compares the port with qBittorrent's own ``listen_port`` and sets it only when they
    differ. Nothing to do (``None``) while forwarding is off, qBittorrent is not a member or gluetun has no port file.
    No job is submitted: the caller is the ``vpn.self_heal`` tick (which holds nothing, bounds the hook to
    ``FORWARD_EXEC_S`` and calls this only when the port is known to differ) or a member's redeploy (which already
    holds ``app:qbittorrent``). Never raises.
    """
    app = vpn.FORWARD_APP
    if not forwarding_on(rt) or app not in deployed(rt) or not records.wants_running(rt.db, app):
        return None
    port = forwarded_port(rt)
    if port is None:
        return None
    write = jctx.log if jctx is not None else (lambda m: log.debug("%s", m))
    shim = SimpleNamespace(runtime=rt, log=lambda m: write(redact(str(m))), forwarded_port=port)
    lock = f"app:{app}"
    limit = FORWARD_EXEC_S if jctx is None else None
    state = {"ok": False, "why": None}
    seen = current_pause()

    def run() -> str:
        res = run_phase(shim, app, "configure", mode=mode, limit=limit)
        if not res.ok:
            state["why"] = _why(res)
            return redact(f"{app}: forwarded port {port} not applied ({res.status}): {res.message}")
        state["ok"] = True
        return f"{app}: listen port is the forwarded port {port}"

    try:
        if lock in locks.held():
            out = run()
        else:
            with locks.acquire(lock, timeout=FORWARD_LOCK_S, owner="vpn.self_heal", paths=rt.paths):
                out = run()
    except locks.LockBusy:
        return None
    except Exception as exc:  # the tick and a redeploy never fail on this
        out = redact(f"{app}: forwarded port {port} not applied: {type(exc).__name__}: {exc}")
    ok, why = state["ok"], state["why"]
    started = _qbit_key(rt) if ok else None
    with _heal_lock:
        fresh = ok and _fwd["port"] != port
        n = 0 if ok or why else _fwd["fails"] + 1  # a refusal or ban is not transient: it has its own timed pause
        _fwd["fails"] = n
        backing_off = n > 0 and n % FORWARD_FAILS == 0  # again after each run of failures
        if backing_off:
            _fwd["skip"] = FORWARD_BACKOFF
        if ok:
            _fwd.update(port=port, started=started, recheck=0)
            if _fwd["pause"] is seen:
                _fwd["pause"] = None
    if why:
        note_login_failure(rt, why)
    if backing_off:
        out += f" (failed {n} times in a row: the tick pauses for {FORWARD_BACKOFF} runs)"
    if fresh:
        activity.record(rt.db, actor="system", action="vpn.port_forwarded", target=app, detail={"port": port})
    if jctx is not None:
        write(out)
    elif not ok or fresh:
        log.info("%s", out)  # a healthy tick says nothing (debug at most)
    return out


def _note_transient() -> None:
    """Count a failed read of qBittorrent; after ``FORWARD_FAILS`` in a row the tick pauses for ``FORWARD_BACKOFF``."""
    with _heal_lock:
        _fwd["fails"] += 1
        n = _fwd["fails"]
        backing_off = n % FORWARD_FAILS == 0
        if backing_off:
            _fwd["skip"] = FORWARD_BACKOFF
    if backing_off:
        log.info("qbittorrent: its listen port could not be read %s times in a row: the tick pauses for %s runs",
                 n, FORWARD_BACKOFF)


def _forward_step(rt: Any) -> None:
    """Keep qBittorrent's listen port on the forwarded one, inline in the self-heal tick (WP-323b).

    A healthy tick reads gluetun's port file and nothing else. qBittorrent is asked (one login) only when the port
    changed, its container restarted, or ``FORWARD_RECHECK`` ticks passed; ``configure`` runs only when its actual
    port differs. A refused login pauses the logins for ``REFUSED_PAUSE_TICKS`` (a credentials change lifts that),
    a ban for ``BAN_PAUSE_TICKS``; then one probe login follows. A stopped qBittorrent is left alone.
    """
    if not forwarding_on(rt) or vpn.FORWARD_APP not in (ids := deployed(rt)):
        return  # a DB read only: nothing else is touched while forwarding is off
    with _heal_lock:
        _fwd["tick"] += 1
    if not records.wants_running(rt.db, vpn.FORWARD_APP):
        return  # stopped on purpose: no hook, no activity row, no log
    busy = _busy(rt, ids)
    if busy is None or vpn.FORWARD_APP in busy:
        return
    with _heal_lock:
        if _fwd["skip"] > 0:
            _fwd["skip"] -= 1  # backing off after repeated failures
            return
    seen = _stuck(rt, [vpn.FORWARD_APP])  # None: gluetun is down or unhealthy, the hold the heal tick keeps
    if seen is None or seen[0]:
        return
    if pause_state(rt) is not None:
        return  # qBittorrent said no: no login until the pause ends
    port = forwarded_port(rt)
    if port is None:
        return
    started = _qbit_key(rt)
    if started is None:
        return  # not running (yet): nothing to ask
    with _heal_lock:
        if (port == _fwd["port"] and started == _fwd["started"] and _fwd["recheck"] < FORWARD_RECHECK
                and _fwd["pause"] is None):
            _fwd["recheck"] += 1
            return
    paused = current_pause()
    actual, why = read_actual(rt)
    if why:
        note_login_failure(rt, why)
    elif actual is None:
        _note_transient()
    elif actual == port:
        clear_pause(paused)
        with _heal_lock:
            _fwd.update(port=port, started=started, recheck=0, fails=0)
    else:
        reconcile_forwarding(rt)


def _watch(rt: Any) -> None:
    """Scheduler callable: the cheap namespace check; an error is logged once per distinct message, never raised."""
    try:
        _heal_step(rt)
        _forward_step(rt)
    except Exception as exc:  # nothing here may kill the scheduler
        msg = redact(f"{type(exc).__name__}: {exc}")
        with _heal_lock:
            new, _heal["error"] = _heal["error"] != msg, msg
        if new:
            log.warning("shared VPN self-heal check failed: %s", msg)
        return
    with _heal_lock:
        _heal["error"] = None


def register_schedule(scheduler: Any) -> None:
    """Check every two minutes, inline: a job is submitted only when a member is stuck."""
    scheduler.register(HEAL_NAME, Interval(HEAL_EVERY_S, jitter=10), _watch)
