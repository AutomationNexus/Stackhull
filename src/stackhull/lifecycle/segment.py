"""The ``net.segment`` migration job (D50 pt 4, WP-291): move every app onto its stack network, gated and resumable.

The one update that moves apps between networks by itself (an override of D49 for this migration only). It walks the
stacks in ``apps.stacks.STACK_IDS`` order and each stack's apps in start order; before each move it snapshots the
app's rendered stack, redeploys it with ``stack_net``'s provisional override (its ledger row stays ``pending``), adds
a temporary core bridge so apps not moved yet still reach it, and health-gates it. The bridge is live only (``docker
network connect``), never in the stack file: the file and the recorded deployment always describe the final layout,
and the finish just disconnects it (WP-306). A failing app is put back from its
snapshot and recorded ``rolled_back``; a move that cannot be undone is ``failed``. Every step is recorded in
``net_segment_state``/``net_segmentation`` before it acts, so an interrupted run resumes where it stopped.

Traefik moves first (it must route every stack net before any app leaves core). ``cs-observe``, the one network D50
lets Stackhull recreate, is rebuilt from its row before the per-app walk when it still is the IPv4-only 1.6.1 network.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Any

from stackhull import __version__
from stackhull.apps import linknet, stacknet, vpn
from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.jobs import JobCancelled, register_kind
from stackhull.core.redaction import redact
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import alloc, edge, health, order, records, redeploy, shared_vpn, stack_net
from stackhull.lifecycle.edge import TRAEFIK
from stackhull.net import ipam
from stackhull.net.preflight import supports_gw_priority
from stackhull.updates import selfupdate

KIND = "net.segment"
RETRY_NAME = "net.segment.retry"
RETRY_EVERY_S = 3600.0
SNAP_ROOT = "snapshots/_netseg"  # never ``snapshots/<app>/``: apply.prune_snapshots deletes digit-named dirs
SNAP_ATTEMPT = "snapshots/_netseg-attempt"  # one attempt's rollback copy; removed when the attempt ends
SNAPSHOTS = "snapshots"  # net_segment_state key: {"app_id": path}
OBSERVE_LEGACY = "observe_legacy"  # net_segment_state key: the removed cs-observe's create spec (WP-292's revert)
OBSERVE_REVERTED = "observe_reverted"  # net_segment_state key: the containers cs-observe had when it was rebuilt
REVERTED = "reverted"  # net_segment_state key: the ISO timestamp the revert finished (WP-292's refusal marker)
REVERTED_COUNTS = "reverted_counts"  # net_segment_state key: what the revert did, for the log and the operator
DONE_ACTION = "net.segment.done"
PARTIAL_ACTION = "net.segment.partial"
WINDOW_NOTE = ("this is an operator window: the migration holds the network lock and every app lock, so other app jobs queue "
               "until it ends")
NO_PHASE = stack_net.NO_PHASE  # WP-292's phases: nothing here runs in either
LOCK_ATTEMPTS = 3  # resolve -> acquire -> verify rounds before the job defers (WP-321c)
STOPPED = "stopped"  # returned by ``_move`` for an app recorded stopped: created on its stack net at its next start


class SegmentRefused(Exception):  # a job's refusal message
    """The migration refused to start; nothing was touched and the phase did not move."""


class SegmentRestoreFailed(Exception):
    """An app could not be put back from its snapshot: the app's row is ``failed``."""


class SegmentRevertError(Exception):  # the rollback's refusal message
    """The stack-network revert did not finish; the message names what is left behind."""


# -- ledger helpers -------------------------------------------------------------------------------------------


def _state(conn: Any, key: str) -> Any:
    row = conn.execute("SELECT value FROM net_segment_state WHERE key = ?", (key,)).fetchone()
    if row is None:
        return None
    try:
        return json.loads(row["value"])
    except ValueError:
        return None


def _state_set(db: Any, key: str, value: Any) -> None:
    from stackhull.core.db import now_iso  # a tiny import kept local to the writer

    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO net_segment_state(key, value, updated_at) VALUES (?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, json.dumps(value, sort_keys=True), now_iso()))  # fmt: skip


def _state_del(db: Any, *keys: str) -> None:
    with db.transaction() as conn:
        conn.executemany("DELETE FROM net_segment_state WHERE key = ?", [(k,) for k in keys])


def snapshots(db: Any) -> dict[str, str]:
    """Return ``{app_id: snapshot path}`` for the pre-migration snapshots the rollback (WP-292) restores."""
    return dict(_state(db.connection(), SNAPSHOTS) or {})


def _record_snapshot(db: Any, app_id: str, path: Path) -> None:
    with db.transaction() as conn:
        data = dict(_state(conn, SNAPSHOTS) or {})
        data[app_id] = str(path)
        conn.execute(
            "INSERT INTO net_segment_state(key, value, updated_at) VALUES (?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (SNAPSHOTS, json.dumps(data, sort_keys=True), _now()))  # fmt: skip


def _now() -> str:
    from stackhull.core.db import now_iso

    return now_iso()


def snapshot(rt: Any, app_id: str) -> Path | None:
    """Copy ``stacks/<app>`` into ``snapshots/_netseg/<app>`` once; return its path (an existing one is kept).

    Written once on purpose: a retry must never overwrite the pre-1.7.1 original the rollback returns to. Nothing
    secret goes into the ledger, only the path.
    """
    root = rt.paths.root / SNAP_ROOT
    dst = root / app_id
    if dst.is_dir():
        if app_id in snapshots(rt.db):
            return dst
        # on disk but not in the ledger: a copy a finished revert was still deleting when it stopped; stale
        shutil.rmtree(dst, ignore_errors=True)
    src = rt.paths.stacks / app_id
    if not src.is_dir():
        return None
    from stackhull.updates.apply import _copy_tree  # updates imports the lifecycle tree

    root.mkdir(parents=True, exist_ok=True)
    _copy_tree(src, dst)
    _record_snapshot(rt.db, app_id, dst)
    return dst


def _attempt_snapshot(rt: Any, app_id: str) -> Path | None:
    """Copy ``stacks/<app>`` to a fresh per-attempt dir (the rollback of THIS attempt); the write-once original stays."""
    src = rt.paths.stacks / app_id
    if not src.is_dir():
        return None
    from stackhull.updates.apply import _copy_tree

    dst = rt.paths.root / SNAP_ATTEMPT / app_id
    shutil.rmtree(dst, ignore_errors=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    _copy_tree(src, dst)
    return dst


def _drop_attempt(rt: Any, app_id: str) -> None:
    shutil.rmtree(rt.paths.root / SNAP_ATTEMPT / app_id, ignore_errors=True)


def _cleanup_leftovers(rt: Any) -> None:
    """Remove what a crashed run left: per-attempt copies and half-swapped ``.cs-netseg-*`` stack dirs."""
    shutil.rmtree(rt.paths.root / SNAP_ATTEMPT, ignore_errors=True)
    for d in rt.paths.stacks.glob(".cs-netseg-*") if rt.paths.stacks.is_dir() else ():
        shutil.rmtree(d, ignore_errors=True)


_ADDR = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b"  # IPv4, optional prefix
    r"|(?<![\w:])(?:(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}"  # full IPv6: at least three colons
    r"|(?:(?:[0-9a-fA-F]{1,4}:){1,7}|:):(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?)"  # compressed (::)
    r"(?:/\d{1,3})?(?![\w:])"
)


def _mask(text: Any) -> str:
    """Redact secrets and mask every address/subnet in a Docker error before it reaches a log, a row or the CLI.

    Times (``12:30:45``) are not addresses: IPv6 needs ``::`` or at least three colons, so a clock stays readable.
    """
    return _ADDR.sub("<addr>", redact(str(text)))


class _MaskedCtx:
    """Wrap a job context so every log line is masked, compose's streamed output included."""

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)

    def log(self, line: Any) -> None:
        self._ctx.log(_mask(line))


def restore(ctx: Any, app_id: str, snap: Path, *, up: bool = True, force_recreate: bool = False) -> None:
    """Replace ``stacks/<app>`` with ``snap`` and bring it up (no override: back on the core network).

    ``up=False`` (a stopped app) only creates its containers from the restored render; none is started.
    ``force_recreate`` (WP-292's revert) replaces every container even when Compose sees an unchanged render: a
    container still references the id of a network the revert rebuilt or removed, and Compose keeps it.
    """
    rt = ctx.runtime
    stack = rt.paths.stacks / app_id
    tmp = stack.with_name(f".cs-netseg-{app_id}-{ctx.job_id}")
    from stackhull.updates.apply import _copy_tree

    shutil.rmtree(tmp, ignore_errors=True)
    _copy_tree(snap, tmp)
    shutil.rmtree(stack, ignore_errors=True)
    os.rename(tmp, stack)
    if up and force_recreate:
        _force_reup(ctx, app_id)
    elif up:
        redeploy._compose(ctx, "up", rt.docker.compose_up, app_id)  # the migration's one compose path
    elif force_recreate:
        redeploy._compose(ctx, "create", lambda project, stack_dir, on_line: rt.docker.compose_create(
            project, stack_dir, on_line=on_line, force_recreate=True), app_id)  # fmt: skip
    else:
        redeploy._compose(ctx, "create", rt.docker.compose_create, app_id)


def _set(db: Any, app_id: str, stack: str, network: str, status: str, *, error: str | None = None,
         attempt: bool = False) -> None:  # fmt: skip
    stack_net.set_app_state(db, app_id, stack, network, status, error=error, attempt=attempt)


# -- preflight ------------------------------------------------------------------------------------------------


def _busy(rt: Any, job_id: int) -> str | None:
    installed = set(records.installed_apps(rt.db))
    rows = rt.db.connection().execute(
        "SELECT app_id FROM jobs WHERE status IN ('queued','running') AND id != ?", (job_id,)).fetchall()
    busy = sorted({str(r["app_id"]) for r in rows if r["app_id"] in installed})
    return f"a job is queued or running for an installed app ({', '.join(busy)})" if busy else None


def _enough_v4(rt: Any, missing: int) -> bool:
    taken = ipam.taken_for(rt)  # the same set ``ipam.allocate`` reads; nothing is written
    pools = list(taken.docker)
    for _ in range(missing):
        try:
            pools.append(ipam.pick_v4_subnet(replace(taken, docker=tuple(pools))))
        except RuntimeError:
            return False
    return True


def blocked(rt: Any) -> str | None:
    """Return why the migration needs an operator before it can ever run (engine, v6 prefix, address space), or ``None``."""
    try:
        if not supports_gw_priority(rt.docker):
            return "Docker Engine is older than 28: network gateway priority is needed to route the stack networks"
    except DockerUnavailable:
        return "Docker is not reachable"
    if rt.settings.network.v6_mode == "routed":
        return ("IPv6 mode 'routed' needs a delegated prefix for each stack network; no prefix is ever invented "
                "(set the prefix, or use 'nat66'/'ula', then run the migration)")
    missing = [s for s in stack_net.stack_ids() if stack_net.get(rt.db, s) is None]
    if missing and not _enough_v4(rt, len(missing)):
        return f"not enough free IPv4 /24 subnets for {len(missing)} new stack network(s)"
    return None


def refusal(rt: Any, job_id: int) -> str | None:
    """Return why the migration cannot run now, or ``None``; a refusal touches nothing."""
    if (why := blocked(rt)) is not None:
        return why
    if (busy := _busy(rt, job_id)) is not None:
        return busy
    if selfupdate.migration_running() or selfupdate.in_progress(rt.paths):
        return "a self-update or a v1 migration is in progress"
    return None


def active(rt: Any) -> bool:
    """Say whether a ``net.segment`` job is queued or running."""
    row = rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE kind = ? AND status IN ('queued','running') LIMIT 1", (KIND,)).fetchone()
    return row is not None


# -- the per-app step -----------------------------------------------------------------------------------------


def _core(rt: Any) -> str:
    return str(rt.settings.network.name)


def _extra(ctx: Any, m: Any) -> None:
    """Run the manifest's ``health.extra`` checks, the one gate step after ``redeploy_app`` (``probe_once`` never does)."""
    health.extra_gate(ctx, m)


def _undo_records(rt: Any, app_id: str, saved: Any, prev: Any) -> None:
    """Put the alloc rows and the active deployment back to what they were before this attempt (S6)."""
    alloc.restore_rows(rt.db, app_id, saved)
    cur = records.active_deployment(rt.db, app_id)
    if cur is not None and (prev is None or cur.id != prev.id):
        records.mark_rolled_back(rt.db, cur.id)
        if prev is not None:
            records.activate(rt.db, prev.id)


def _rollback(ctx: Any, app_id: str, stack: str | None, network: str, snap: Path | None, exc: BaseException, *,
              saved: Any = None, prev: Any = None, up: bool = True) -> str:  # fmt: skip
    """Put ``app_id`` back from its snapshot; return ``rolled_back`` or ``failed`` (the job continues either way)."""
    rt = ctx.runtime
    why = f"{type(exc).__name__}: {_mask(exc)}"
    ctx.log(f"{app_id} failed its move ({why}); rolling it back")
    status = "failed"
    try:
        if saved is not None:
            _undo_records(rt, app_id, saved, prev)
        if snap is not None:
            restore(ctx, app_id, snap, up=up)
            if up:
                redeploy.reapply_hooks(ctx, app_id)  # the snapshot's hooks, without the override: core-only again
            status = "rolled_back"
    except Exception as again:  # reported as failed; the job goes on with the next app
        status = "failed"
        why = f"{why}; restore failed: {type(again).__name__}: {_mask(again)}"
        ctx.log(f"{app_id} could not be put back: {type(again).__name__}: {_mask(again)}")
    if stack is not None:
        _set(rt.db, app_id, stack, network, status, error=why)
    return status


_home_aliases = stack_net.home_aliases  # moved to stack_net (WP-308): the post-up rebridge reads the same aliases


def _bridge_core(ctx: Any, m: Any, home: str) -> list[str]:
    """Join each Stackhull-attached container of moving app ``m`` to core live, with its home aliases; return the bridged ones.

    The temporary bridge (WP-291) that lets an app not moved yet still reach ``m``, applied with ``docker network
    connect`` and never rendered (WP-306), so the stack file and the deployment already describe the final layout and
    ``_drop_core`` only has to disconnect it. The selection and the join are ``stack_net.bridge_core``'s, the one
    helper ``stack_net.reapply`` also uses to put the bridge back after a recreate (WP-308). The redeploy's post-up
    reapply usually bridged the app already, before its health gate; this is the verified step. Called inside
    ``stack_net.moving``; works on a created (stopped) container too. Raises ``LifecycleError`` when a container is
    not on core afterwards: the move then rolls back.
    """
    done = stack_net.bridge_core(ctx.runtime, m, home)
    if done.off:
        raise redeploy.LifecycleError(f"{done.off[0]} could not be joined to the core network {_core(ctx.runtime)} "
                                      "(the temporary bridge the apps not moved yet reach it over)")  # fmt: skip
    return [*done.joined, *done.kept]


def _move(ctx: Any, app_id: str, *, force_recreate: bool = False) -> str:
    """Move one app to its stack network; only a cancel raises. Return its outcome status or ``STOPPED``."""
    rt = ctx.runtime
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        ctx.log(f"{app_id} is not in the catalog any more; left where it is")
        return "failed"
    stack = stacknet.stack_of(m)
    row = stack_net.get(rt.db, stack) if stack else None
    network = str(row["network"]) if row else None
    if (stack and (state := stack_net.app_state(rt.db, app_id)) is not None
            and state["status"] == "segmented" and not force_recreate):  # fmt: skip
        ctx.log(f"{app_id} is already on {network}; skipped")
        return "segmented"
    if stack and row is None:
        _set(rt.db, app_id, stack, "", "failed",
             error=f"no {stack} stack network row; left on the core network until one exists")  # fmt: skip
        ctx.log(f"{app_id} has no {stack} network row; left on the core network until one exists")
        return "failed"
    if app_id not in snapshots(rt.db):  # the write-once original (WP-292's revert)
        snapshot(rt, app_id)
    stopped = not records.wants_running(rt.db, app_id)
    attempt = _attempt_snapshot(rt, app_id)
    saved, prev = alloc.save_rows(rt.db, app_id), records.active_deployment(rt.db, app_id)
    if stack:
        _set(rt.db, app_id, stack, str(network), "pending", attempt=True)
    ctx.step(f"move {app_id}" + (" (stopped: created, not started)" if stopped else ""))
    try:
        if stopped:  # created on its stack net now: ``start_app`` only runs ``compose start`` later
            redeploy.create_stopped(ctx, app_id, network_override=network, force_recreate=force_recreate)
        else:  # its post-up reapply bridges core BEFORE the health gate (WP-308): a legacy peer stays reachable
            redeploy.redeploy_app(ctx, app_id, network_override=network, force_recreate=force_recreate)
        with stack_net.moving(app_id, network):  # the ledger row is still pending: same view as the redeploy
            if network is not None and (joined := _bridge_core(ctx, m, network)):
                ctx.log(f"{app_id}: {len(joined)} container(s) bridged to {_core(rt)} live until the migration finishes")
            if not stopped:
                stack_net.reapply(rt, m)
                _extra(ctx, m)
    except JobCancelled:
        raise
    except Exception as exc:  # step 5g: the job continues with the next app
        return _rollback(ctx, app_id, stack, network or "", attempt, exc, saved=saved, prev=prev, up=not stopped)
    finally:
        _drop_attempt(rt, app_id)
    if stack:
        _set(rt.db, app_id, stack, str(network), "segmented")
    ctx.log(f"{app_id} is on {network or 'the core network'}")
    return STOPPED if stopped else "segmented"


# -- cs-observe (D50 pt 2: the one documented recreate) -------------------------------------------------------


def _observe_members(rt: Any, network: str) -> list[str]:
    """Return the installed apps with a container attached to ``network`` (Traefik and exporters included)."""
    out = []
    for app_id in records.installed_apps(rt.db):
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        for key in m.all_containers:
            info = rt.docker.inspect_container(health.container_name(app_id, key))
            nets = ((info or {}).get("NetworkSettings") or {}).get("Networks") or {}
            if network in nets:
                out.append(app_id)
                break
    return out


def _legacy_spec(net: dict[str, Any]) -> dict[str, Any]:
    """Return the subset of an inspect ``shared_vpn._recreate_as_was`` needs (JSON-safe, written once)."""
    return {
        "Driver": net.get("Driver") or "bridge", "EnableIPv6": bool(net.get("EnableIPv6")),
        "Internal": bool(net.get("Internal")), "Labels": dict(net.get("Labels") or {}),
        "Options": dict(net.get("Options") or {}),
        "IPAM": {"Config": [{k: c[f] for k, f in (("subnet", "Subnet"), ("gateway", "Gateway"), ("ip_range", "IPRange"))
                             if c.get(f)} for c in ((net.get("IPAM") or {}).get("Config") or []) if c.get("Subnet")]},
    }  # fmt: skip


def _stack_services(rt: Any, app_id: str) -> list[str]:
    """Return the service names of ``stacks/<app>/compose.yml`` (the shared tunnel has no catalog manifest)."""
    import yaml  # only the no-manifest path reads the file

    try:
        doc = yaml.safe_load((rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        raise SegmentRevertError(f"the stack of {app_id} cannot be read") from None
    services = sorted(str(s) for s in (doc.get("services") or {}))
    if not services:
        raise SegmentRevertError(f"the stack of {app_id} names no service")
    return services


def _force_reup(ctx: Any, app_id: str) -> None:
    """Recreate every service of ``app_id`` onto the current network of the same name (never a bare start)."""
    rt = ctx.runtime
    try:
        m = rt.registry.get(app_id)
    except RegistryError:  # WP-292: the shared tunnel (``cs-vpn``) is rendered, not a catalog app
        services = _stack_services(rt, app_id)
    else:
        services = [m.id if k == "main" else f"{m.id}-{k}" for k in m.all_containers]
    redeploy._compose(ctx, "recreate", lambda project, stack_dir, on_line: rt.docker.compose_recreate(
        project, stack_dir, services, on_line=on_line), app_id)  # fmt: skip


def _recreate_observe(ctx: Any) -> None:
    """Recreate ``cs-observe`` from its row when it still is the IPv4-only 1.6.1 network; abort on a failed create."""
    rt = ctx.runtime
    row = stack_net.get(rt.db, "observe")
    if row is None:
        return
    name = str(row["network"])
    net = rt.docker.network_inspect(name)
    if net is not None and not stack_net.differs(net, row):
        return
    ctx.step(f"recreate {name}")
    members = _observe_members(rt, name)
    for app_id in members:  # snapshot before stopping: the rollback restores these
        snapshot(rt, app_id)
    if net is not None and _state(rt.db.connection(), OBSERVE_LEGACY) is None:
        _state_set(rt.db, OBSERVE_LEGACY, {"name": name, **_legacy_spec(net)})
    for app_id in members:
        ctx.log(f"stopping {app_id}: it is attached to {name}")
        if (warning := _stop(ctx, app_id)) is not None:
            ctx.log(warning)
        for key in rt.registry.get(app_id).all_containers:  # a stopped container may stay attached
            stack_net.disconnect(rt, name, health.container_name(app_id, key))
    if net is not None:
        try:
            rt.docker.network_remove(name)
        except Exception as exc:  # the old network still exists: put every stopped member back
            _bring_back(ctx, members)
            raise redeploy.LifecycleError(f"{name} could not be removed ({type(exc).__name__}: {_mask(exc)}); "
                                          "its apps were brought back and no app was moved") from None
    try:
        rt.docker.network_create(name, **stacknet.spec("observe", **stack_net._spec_args(rt, row)))
    except Exception as exc:  # put the members back and hand the job the reason
        if net is not None:
            shared_vpn._recreate_as_was(rt, name, net)  # the old network back, as it was
        _bring_back(ctx, members)
        raise redeploy.LifecycleError(f"{name} could not be recreated ({type(exc).__name__}: {_mask(exc)}); "
                                      "it was restored as it was and no app was moved") from None
    ctx.log(f"{name} recreated from its stored row")
    edge.trigger_reconcile(rt)  # WP-326: Traefik's ping source list names the observe subnets
    _state_del(rt.db, OBSERVE_REVERTED)  # a former revert's member list is stale once the network is rebuilt
    for app_id in members:
        _move(ctx, app_id, force_recreate=True)


def _stop(ctx: Any, app_id: str) -> str | None:
    try:
        redeploy._compose(ctx, "stop", ctx.runtime.docker.compose_stop, app_id)
    except Exception as exc:  # a member that will not stop blocks the recreate: reported
        return f"warning: {app_id} could not be stopped ({type(exc).__name__})"
    return None


def _bring_back(ctx: Any, members: list[str]) -> None:
    """After a failed observe recreate: force every stopped member back onto the restored network."""
    for app_id in members:
        try:
            _force_reup(ctx, app_id)
        except Exception as exc:  # report and keep going: all members get their chance
            ctx.log(f"warning: {app_id} could not be brought back ({type(exc).__name__}: {_mask(exc)})")


# -- WP-292: the rollback's revert (1.7.1 -> 1.6.1) -----------------------------------------------------------


def reverted_at(db: Any) -> str | None:
    """Return when the stack networks were reverted (the refusal marker), or ``None``."""
    value = _state(db.connection(), REVERTED)
    return value if isinstance(value, str) and value else None


def _legacy_differs(net: dict[str, Any], spec: dict[str, Any]) -> bool:
    """Return True when the live network is not the one ``observe_legacy`` recorded (driver, flags, pools, labels)."""
    if (net.get("Driver") or "bridge") != (spec.get("Driver") or "bridge"):
        return True
    if bool(net.get("EnableIPv6")) != bool(spec.get("EnableIPv6")):
        return True
    if bool(net.get("Internal")) != bool(spec.get("Internal")):
        return True
    if dict(net.get("Labels") or {}) != dict(spec.get("Labels") or {}):
        return True
    if dict(net.get("Options") or {}) != dict(spec.get("Options") or {}):
        return True
    have = sorted((str(c.get("Subnet") or ""), str(c.get("Gateway") or ""), str(c.get("IPRange") or ""))
                  for c in (net.get("IPAM") or {}).get("Config") or [])  # fmt: skip
    want = sorted((str(c.get("subnet") or ""), str(c.get("gateway") or ""), str(c.get("ip_range") or ""))
                  for c in (spec.get("IPAM") or {}).get("Config") or [])  # fmt: skip
    return have != want


def _attached(net: dict[str, Any] | None) -> list[str]:
    """Return the container names a live network inspect says are attached, sorted."""
    return sorted({str(c.get("Name")) for c in ((net or {}).get("Containers") or {}).values() if c.get("Name")})


def _observe_back(ctx: Any) -> list[str]:
    """Put ``cs-observe`` back to its 1.6.1 spec; return the containers it had when it was rebuilt.

    Resumable: a live network already equal to ``observe_legacy`` is left alone, and the member list a completed
    step recorded is read back so a retry recreates them. The members are recreated in ``_reup_snapshots``.
    """
    rt = ctx.runtime
    spec = _state(rt.db.connection(), OBSERVE_LEGACY)
    if not isinstance(spec, dict) or not spec.get("name"):
        return []  # the migration never rebuilt cs-observe: nothing to undo
    name = str(spec["name"])
    recorded = _state(rt.db.connection(), OBSERVE_REVERTED)
    net = rt.docker.network_inspect(name)
    if net is not None and not _legacy_differs(net, spec):
        return [str(c) for c in recorded] if isinstance(recorded, list) else []
    ctx.step(f"revert {name}")
    # persisted before the network goes: a crash between remove and create still knows whom to recreate
    members = [str(c) for c in recorded] if isinstance(recorded, list) else _attached(net)
    if not isinstance(recorded, list):
        _state_set(rt.db, OBSERVE_REVERTED, members)
    for cname in members:
        stack_net.disconnect(rt, name, cname)
        if cname in _attached(rt.docker.network_inspect(name)):
            left = "the network was left as it is" if net is not None else "a network of that name appeared meanwhile"
            raise SegmentRevertError(f"{cname} could not be detached from {name}; {left}")
    if net is not None:
        try:
            rt.docker.network_remove(name)
        except Exception as exc:  # the rollback hands the reason up; a retry resumes
            raise SegmentRevertError(f"{name} could not be removed ({type(exc).__name__}: {_mask(exc)}); "
                                     "its apps are detached and a second attempt resumes") from None
    try:
        rt.docker.network_create(
            name, driver=str(spec.get("Driver") or "bridge"), enable_ipv6=bool(spec.get("EnableIPv6")),
            internal=bool(spec.get("Internal")), labels=dict(spec.get("Labels") or {}),
            options=dict(spec.get("Options") or {}),
            ipam=[dict(c) for c in (spec.get("IPAM") or {}).get("Config") or []])  # fmt: skip
    except Exception as exc:  # the rollback hands the reason up; a retry resumes
        raise SegmentRevertError(f"{name} could not be recreated as 1.6.1 had it ({type(exc).__name__}: "
                                 f"{_mask(exc)}); run the rollback again") from None
    ctx.log(f"{name} recreated as it was before the migration ({len(members)} container(s) to recreate)")
    return members


def _restore_snapshot(ctx: Any, app_id: str, path: Path) -> None:
    """Put one pre-migration copy back and force-recreate it; raise ``SegmentRevertError`` naming it."""
    rt = ctx.runtime
    if not path.is_dir():
        raise SegmentRevertError(f"the pre-migration copy of {app_id} is gone ({path})")
    stopped = app_id != shared_vpn.ID and not records.wants_running(rt.db, app_id)
    ctx.step(f"restore {app_id}" + (" (stopped: created, not started)" if stopped else ""))
    try:
        restore(ctx, app_id, path, up=not stopped, force_recreate=True)
    except SegmentRevertError:
        raise
    except Exception as exc:  # name it; the phase stays reverting and a retry resumes
        raise SegmentRevertError(f"{app_id} could not be put back from its copy "
                                 f"({type(exc).__name__}: {_mask(exc)})") from None


def _rejoin_tunnel(ctx: Any, installed: list[str], done: set[str]) -> None:
    """After the tunnel's recreate: move every running shared member without a copy onto its new namespace.

    Docker pins ``container:cs-vpn-gluetun`` to the id at create time (ARCH 18); a member restored from its copy
    was recreated after the tunnel already, the others (never moved) still hold the replaced tunnel's namespace.
    """
    rt = ctx.runtime
    for app_id in installed:
        if app_id in done or app_id == shared_vpn.ID or not shared_vpn.is_member(rt, app_id):
            continue
        if not records.wants_running(rt.db, app_id):
            continue
        try:
            redeploy.fix_namespace(ctx, app_id)
        except RegistryError:
            continue
        except Exception as exc:  # name it; a retry resumes
            raise SegmentRevertError(f"{app_id} could not be moved onto the recreated shared tunnel "
                                     f"({type(exc).__name__}: {_mask(exc)})") from None


def _reup_snapshots(ctx: Any, installed: list[str], observe_members: list[str]) -> list[str]:
    """Put every snapshot back and force-recreate it: the tunnel first, the edge last.

    The tunnel goes first so every member recreated after it joins the new ``cs-vpn-gluetun`` namespace (a
    member recreated before it would keep the replaced one). The edge goes last so its routes live as long as
    possible: it stays on every net until every app is back on core.
    """
    rt = ctx.runtime
    snaps = snapshots(rt.db)
    ids = [a for a in snaps if a not in (shared_vpn.ID, TRAEFIK)]
    try:
        apps = order.start_order(rt.registry, ids, set(installed))
    except RegistryError:  # an app gone from the catalog: keep going in a stable order
        apps = sorted(ids)
    ordered = [*([shared_vpn.ID] if shared_vpn.ID in snaps else []), *apps,
               *([TRAEFIK] if TRAEFIK in snaps else [])]  # fmt: skip
    for app_id in ordered:
        if app_id != TRAEFIK:
            _restore_snapshot(ctx, app_id, Path(str(snaps[app_id])))
    # a member never moved (rolled_back/pending) has no copy; it was detached from the rebuilt cs-observe and
    # only a recreate from its current (legacy) stack makes it reference the new network's id
    done = set(ordered)
    _legacy_members(ctx, installed, observe_members, done)
    if shared_vpn.ID in snaps:
        _rejoin_tunnel(ctx, installed, done)
    if TRAEFIK in snaps:
        _restore_snapshot(ctx, TRAEFIK, Path(str(snaps[TRAEFIK])))
    return ordered


def _legacy_members(ctx: Any, installed: list[str], observe_members: list[str], done: set[str]) -> None:
    """Recreate every never-moved app attached to the rebuilt ``cs-observe`` from its current (legacy) stack."""
    rt = ctx.runtime
    for app_id in installed:
        state = stack_net.app_state(rt.db, app_id)
        if app_id in done or (state is not None and state["status"] == "segmented"):
            continue
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        mine = {health.container_name(app_id, k) for k in m.all_containers}
        if not mine & set(observe_members):
            continue
        ctx.step(f"restore {app_id} (it never left the legacy layout)")
        try:
            if records.wants_running(rt.db, app_id):
                _force_reup(ctx, app_id)
            else:
                redeploy.create_stopped(ctx, app_id, force_recreate=True)
        except SegmentRevertError:
            raise
        except Exception as exc:
            raise SegmentRevertError(f"{app_id} could not be recreated ({type(exc).__name__}: {_mask(exc)})") from None


def _remove_stack_networks(ctx: Any) -> int:
    """Remove every stored ``cs-<stack>`` network except the observe row's (now the legacy one again)."""
    rt = ctx.runtime
    removed = 0
    for row in stack_net.rows(rt.db.connection()):
        if row["stack"] == "observe":
            continue  # its row's name is the 1.6.1 link network again, not a stack network
        name = str(row["network"])
        net = rt.docker.network_inspect(name)
        if net is None:
            continue
        if attached := _attached(net):
            raise SegmentRevertError(f"{name} still has {', '.join(attached)} attached; it was not removed")
        ctx.step(f"remove {name}")
        try:
            rt.docker.network_remove(name)
        except Exception as exc:
            raise SegmentRevertError(f"{name} could not be removed ({type(exc).__name__}: {_mask(exc)})") from None
        removed += 1
    return removed


def _verify_reverted(ctx: Any) -> None:
    """Prove the host is the 1.6.1 layout before the marker is written; raise naming whatever is left."""
    rt = ctx.runtime
    core = _core(rt)
    forbidden = {str(r["network"]) for r in stack_net.rows(rt.db.connection()) if r["stack"] != "observe"}
    installed = records.installed_apps(rt.db)
    for app_id in installed:
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            raise SegmentRevertError(f"{app_id} is installed but not in the catalog; it cannot be checked") from None
        rec = records.get_app(rt.db, app_id)
        exposure = (rec.exposure if rec else None) or "internal"
        for key, spec in m.all_containers.items():
            name = health.container_name(app_id, key)
            info = rt.docker.inspect_container(name)
            if info is None:  # a removed container verifies nothing
                continue
            mode = str((info.get("HostConfig") or {}).get("NetworkMode") or "")
            if mode.startswith("container:"):  # a shared/own VPN member: no network of its own, its tunnel's
                if rt.docker.inspect_container(mode.split(":", 1)[1]) is None:
                    raise SegmentRevertError(f"{name} joins the namespace of a container that no longer exists")
                continue
            nets = set(((info.get("NetworkSettings") or {}).get("Networks")) or {})
            if bad := sorted(nets & forbidden):
                raise SegmentRevertError(f"{name} is still on {', '.join(bad)}")
            if key in m.vpn_sidecars and vpn.sidecar_network(app_id) in nets:
                continue  # a VPN app's isolated sidecar lives only on cs-<app>-vpn, in 1.6.1 too (ADR-079)
            if not spec.network_mode and linknet.on_cs(m, key, exposure) and core not in nets:
                raise SegmentRevertError(f"{name} is not back on the core network {core}")
    holders = set(_attached(rt.docker.network_inspect(core)))
    for app_id, what in ((TRAEFIK, "Traefik"), (shared_vpn.ID, "the shared tunnel")):
        name = health.container_name(app_id, "main")
        if rt.docker.inspect_container(name) is not None and name not in holders:
            raise SegmentRevertError(f"{what} ({name}) is not on the core network {core}")


def revert(rt: Any, ctx: Any) -> None:
    """Undo the stack-network migration so the rollback to 1.6.1 lands (WP-292, D50).

    Runs in the 1.7.1 daemon as part of the rollback job, before the finisher stops the unit. Idempotent and
    resumable: the phase goes ``reverting`` first (nothing else touches the networks then), every step checks the
    live state, and a failure leaves the phase ``reverting`` so a second rollback attempt resumes. The snapshots
    stay until the revert is verified; then they go with the ledger (see ``_reset_ledger``). Raises
    ``SegmentRevertError`` naming what is left.
    """
    ctx = _MaskedCtx(ctx)
    installed = records.installed_apps(rt.db)
    stack_net.set_phase(rt.db, "reverting")
    ctx.log("reverting the stack networks for the rollback to 1.6.1")
    _cleanup_leftovers(rt)  # a crashed attempt's half-swapped stack dirs and per-attempt copies
    members = _observe_back(ctx)
    restored = _reup_snapshots(ctx, installed, members)
    removed = _remove_stack_networks(ctx)
    _verify_reverted(ctx)
    counts = {"apps": len(restored), "networks_removed": removed, "observe_members": members}
    _reset_ledger(rt, counts, _now())  # also sets the phase ``reverted``, in the same transaction
    shutil.rmtree(rt.paths.root / SNAP_ROOT, ignore_errors=True)  # after the ledger: a crash before resumes
    ctx.log(f"stack networks reverted: {len(restored)} app(s) back on the core network, {removed} network(s) removed")


def _reset_ledger(rt: Any, counts: dict[str, Any], ts: str) -> None:
    """Make the ledger the pre-migration one again, in one transaction with the marker.

    Every ``net_segmentation`` row goes (a later ``cs net segment`` re-walks every app instead of skipping a
    ``segmented`` one that is on core now, and ``app_network`` resolves core); every ``stack_networks`` row but
    the observe one goes (their networks were removed; the observe row's name is the link network again and
    the next migration rebuilds it from that row); the snapshot and observe-member keys go, so a later
    migration takes fresh copies. ``observe_legacy`` stays: it still is the 1.6.1 spec.
    """
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM net_segmentation")
        conn.execute("DELETE FROM stack_networks WHERE stack != 'observe'")
        conn.executemany("DELETE FROM net_segment_state WHERE key = ?", [(SNAPSHOTS,), (OBSERVE_REVERTED,)])
        # The phase goes with the marker: a crash between two transactions left ``reverting`` + the marker, and a
        # resume then overwrote the counts with zeros (WP-292 re-review nit 3).
        for key, value in ((REVERTED_COUNTS, counts), (REVERTED, ts)):
            conn.execute(
                "INSERT INTO net_segment_state(key, value, updated_at) VALUES (?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (key, json.dumps(value, sort_keys=True), ts))  # fmt: skip
        conn.execute(
            "INSERT INTO net_segment_state(key, value, updated_at) VALUES (?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (stack_net.PHASE, "reverted", ts))  # fmt: skip


# -- the job --------------------------------------------------------------------------------------------------


def _builtin(app_id: str, rt: Any) -> bool:
    try:
        return stacknet.stack_of(rt.registry.get(app_id)) == stacknet.CORE
    except RegistryError:
        return False


def _walk(ctx: Any) -> dict[str, list[str]]:
    """Walk every stack and app in order; return the outcome ids per status."""
    rt = ctx.runtime
    installed = records.installed_apps(rt.db)
    out: dict[str, list[str]] = {"segmented": [], "rolled_back": [], "failed": [], "skipped": []}
    for stack in stack_net.stack_ids():
        ids = [a for a in installed if not _builtin(a, rt) and _stack_of(rt, a) == stack]
        if not ids:
            continue
        for app_id in order.start_order(rt.registry, sorted(ids), set(installed)):
            state = stack_net.app_state(rt.db, app_id)
            if state is not None and state["status"] == "segmented":
                out["skipped"].append(app_id)
                continue
            status = _move(ctx, app_id)
            out["segmented" if status in ("segmented", STOPPED) else status].append(app_id)
            ctx.check_cancel()
    return out


def _rebridge_moved(ctx: Any) -> int:
    """Put the live core bridge back on every app the job already took, before the walk; return the joins made.

    A run stopped between an app's ``up`` and its bridge, or a recreate while the phase was ``partial``, leaves a
    moved app off core, and the apps not moved yet could not reach it until the finish (WP-308). The phase is
    ``running`` here, so ``stack_net.rebridge`` applies; it touches only a container on its stack net and off core.
    """
    rt = ctx.runtime
    if not stack_net.legacy_left(rt):  # a retry of a finished host: nothing reads core, so bridge nothing
        return 0
    joined = 0
    for row in stack_net.app_states(rt.db):
        try:
            m = rt.registry.get(str(row["app_id"]))
        except RegistryError:
            continue
        joined += len(stack_net.rebridge(rt, m))
    if joined:
        ctx.log(f"{joined} container(s) of apps moved earlier bridged to {_core(rt)} again")
    return joined


def _stack_of(rt: Any, app_id: str) -> str | None:
    try:
        return stacknet.stack_of(rt.registry.get(app_id))
    except RegistryError:
        return None


def _drop_core(ctx: Any, app_id: str) -> list[str]:
    """Detach the temporary core joins of ``app_id`` (sidecars too); return the ones still joined.

    A container whose ``extra_hosts`` names a target on core (``a builtin app``, WP-295) joins core in compose, so
    that join is not a leftover: it is kept, and only the migration's temporary bridge on the others is dropped.
    """
    rt = ctx.runtime
    core = _core(rt)
    try:
        m = rt.registry.get(app_id)
        keys = list(m.all_containers)
    except RegistryError:
        return []
    declared = stack_net.extra_nets_by_container(rt, m)  # WP-295: per container; a declared core join is kept
    left = []
    for key in keys:
        if core in declared.get(key, ()):
            continue
        name = health.container_name(app_id, key)
        stack_net.disconnect(rt, core, name)
        info = rt.docker.inspect_container(name)
        if core in (((info or {}).get("NetworkSettings") or {}).get("Networks") or {}):
            left.append(name)
            ctx.log(f"warning: {name} is still joined to the core network")
    return left


def _finish(ctx: Any, outcome: dict[str, list[str]], tunnel_bad: list[str] | None = None) -> str:
    """Re-apply the peer joins, then (only when ``done``) drop the temporary core joins; set the phase, record it."""
    rt = ctx.runtime
    installed = [a for a in records.installed_apps(rt.db) if not _builtin(a, rt)]
    states = {s["app_id"]: s for s in stack_net.app_states(rt.db)}
    done = [a for a in installed if (states.get(a) or {}).get("status") == "segmented"]
    bad = sorted(tunnel_bad or [])
    # nothing to move is done, not partial: a host whose only installed app is the builtin edge has no stack app
    phase = "done" if not installed or (len(done) == len(installed) and not bad) else "partial"
    changed = stack_net.reapply_all(rt, held=True)  # peers reach each other over the stack nets BEFORE any core join goes
    ctx.log(f"peer joins re-applied ({len(changed)} change(s))")
    still: list[str] = []
    if phase == "done":
        for app_id in done:
            still += _drop_core(ctx, app_id)
        if still:
            phase = "partial"
    stack_net.set_phase(rt.db, phase)
    if phase == "done":  # a lock-free reapply (net_grants) may have bridged an app between the drop and the flip
        late = [name for app_id in done for name in _drop_core(ctx, app_id)]
        if late:
            still += late
            phase = "partial"
            stack_net.set_phase(rt.db, phase)
    detail = {"installed": len(installed), "segmented": len(done),
              "rolled_back": sorted(outcome["rolled_back"]), "failed": sorted(outcome["failed"]),
              "stopped": sorted(outcome["skipped"]), "tunnel_unhealthy": bad,
              "core_joins_left": sorted(still)}  # fmt: skip
    activity.record(rt.db, actor="system", action=DONE_ACTION if phase == "done" else PARTIAL_ACTION,
                    target="net.segment", detail=detail)  # fmt: skip
    ctx.log(f"migration {phase}: {len(done)}/{len(installed)} app(s) on their stack network")
    return phase


def _partial(ctx: Any, why: str) -> None:
    """Never leave the phase ``running``: a stopped job ends ``partial`` and the retry picks it up."""
    with contextlib.suppress(Exception):
        stack_net.set_phase(ctx.runtime.db, "partial")
    with contextlib.suppress(Exception):  # the activity row is evidence, not a reason to lose the original error
        activity.record(ctx.runtime.db, actor="system", action=PARTIAL_ACTION, target="net.segment",
                        detail={"reason": why})  # fmt: skip
    ctx.log(f"migration stopped early and is partial: {why}")


def _edge_step(ctx: Any) -> None:
    """Redeploy Traefik onto every stack net; on a failure put its snapshot back and bring it up again."""
    rt = ctx.runtime
    snapshot(rt, TRAEFIK)
    attempt = _attempt_snapshot(rt, TRAEFIK)
    saved, prev = alloc.save_rows(rt.db, TRAEFIK), records.active_deployment(rt.db, TRAEFIK)
    ctx.step("redeploy the edge")
    try:
        redeploy.redeploy_app(ctx, TRAEFIK)
    except JobCancelled:
        raise
    except Exception as exc:
        ctx.log(f"the edge failed its redeploy ({type(exc).__name__}: {_mask(exc)}); putting it back")
        try:
            _undo_records(rt, TRAEFIK, saved, prev)
            if attempt is not None:
                restore(ctx, TRAEFIK, attempt)
        except Exception as again:  # reported; the job ends partial either way
            ctx.log(f"the edge could not be put back: {type(again).__name__}: {_mask(again)}")
        raise
    finally:
        _drop_attempt(rt, TRAEFIK)


def _job(ctx: Any, params: dict[str, Any]) -> None:
    """Take the locks, verify them against the installed set, then run (WP-321c).

    The kind registers ``locks=[]`` and resolves its own: the runner would resolve the list, then wait for
    ``network``, and an install holding ``network`` can finish meanwhile, leaving an app the job reads but whose
    ``app:`` lock it never took (``locks.require`` then raised ``LockNotHeld`` mid-migration). Here the installed set
    is read under the locks and the job runs with exactly that set; a set that grew is re-resolved, at most
    ``LOCK_ATTEMPTS`` times, and the job then defers (phase untouched, the hourly retry picks it up).
    """
    ctx = _MaskedCtx(ctx)  # compose streams through ctx.log: mask it here so no path can bypass _mask
    rt = ctx.runtime
    for attempt in range(1, LOCK_ATTEMPTS + 1):
        names = _lock_names(rt)
        with ctx.locked(*names):  # nothing is held here, so ``network`` first never trips the order check
            installed = records.installed_apps(rt.db)
            if new := sorted(a for a in installed if f"app:{a}" not in names):
                ctx.log(f"{', '.join(new)} installed while the migration waited for its locks (attempt "
                        f"{attempt}/{LOCK_ATTEMPTS}); taking them again")  # fmt: skip
                continue
            # every installer holds ``network`` except the cert-path Traefik install, which the always-held
            # ``app:traefik`` covers (see ``_lock_names``), so ``installed`` cannot change from here
            _locked_job(ctx, params, installed)
            return
    # ``retry_tick`` submits without ``retry`` and ``_due`` skips a ``done`` host: those need the operator
    if params.get("retry") or stack_net.phase(rt.db) == "done":
        again = "run it again with `cs net segment --retry`"
    else:
        again = "the next scheduled retry runs it"
    ctx.log(f"deferred: the installed set kept changing for {LOCK_ATTEMPTS} attempts; nothing was started and the "
            f"phase is untouched ({again})")


def _locked_job(ctx: Any, params: dict[str, Any], installed: list[str]) -> None:
    """Run the job body under ``_lock_names`` with ``installed`` verified against them."""
    rt = ctx.runtime
    phase = stack_net.phase(rt.db)
    if phase in NO_PHASE:
        ctx.log(f"the migration does not run while the host is {phase}")
        return
    if phase == "done" and not params.get("retry"):
        ctx.log("every installed app is already on its stack network; nothing to do")
        return
    if not installed:
        ctx.log("no app is installed; nothing to migrate")
        stack_net.set_phase(rt.db, "done")
        return
    ctx.step("preflight")
    if (why := refusal(rt, ctx.job_id)) is not None:
        ctx.log(f"refusing to start: {why}")
        raise SegmentRefused(why)
    ctx.log(WINDOW_NOTE)
    _cleanup_leftovers(rt)
    stack_net.set_phase(rt.db, "running")
    try:
        _run(ctx, installed)
    except BaseException as exc:
        _partial(ctx, f"{type(exc).__name__}: {_mask(exc)}")
        raise


def _run(ctx: Any, installed: list[str]) -> None:
    rt = ctx.runtime
    # WP-292: the tunnel's pre-migration copy, before anything can re-render it. A member's move re-renders
    # cs-vpn onto the stack nets (shared_vpn.reconcile under ``stack_net.moving``); a copy taken after the walk
    # would put the tunnel back on them in the revert. Write-once, like every other copy.
    snapshot(rt, shared_vpn.ID)
    ctx.step("allocate stack networks")
    made = stack_net.allocate_all(rt)
    ctx.log(f"stack networks: {made['created']} allocated")
    ctx.step("create stack networks")
    nets = stack_net.ensure_all(rt, ctx.log)
    ctx.log(f"stack networks: {len(nets)} ready")
    _rebridge_moved(ctx)  # a resume: an app moved before the stop may have lost its bridge (WP-308)
    if TRAEFIK in installed:  # route every stack net before any app leaves the core one
        _edge_step(ctx)
    _recreate_observe(ctx)
    outcome = _walk(ctx)
    ctx.step("re-render the shared tunnel")
    change = shared_vpn.reconcile(ctx, None)
    ctx.log("shared tunnel re-rendered" if change else "shared tunnel unchanged")
    tunnel_bad: list[str] = []
    for app_id in shared_vpn.deployed(rt):
        try:
            health.health_gate(ctx, rt.registry.get(app_id))
        except Exception as exc:  # reported; the phase is partial until it is healthy
            tunnel_bad.append(app_id)
            ctx.log(f"warning: {app_id} failed its post-tunnel health gate ({_mask(exc)})")
    ctx.step("finish")
    _finish(ctx, outcome, tunnel_bad)


# -- triggers -------------------------------------------------------------------------------------------------


def pre_swap_venv() -> bool:
    """Return True when this process runs from the old venv of a self-update (never start the migration there)."""
    try:
        want = selfupdate.installed_version(selfupdate.install_root())
    except OSError:
        return False
    return want is not None and want != __version__


def submit(rt: Any, params: dict[str, Any], *, actor: str = "system") -> int:
    """Queue the job: the one submit path of the startup hook, the schedule, the API and the CLI.

    Raises ``SegmentRefused`` from the pre-swap venv and ``JobConflict`` when one is queued or running.
    """
    if pre_swap_venv():
        raise SegmentRefused("this process still runs the pre-update code; the migration starts after the restart")
    return rt.runner.submit(KIND, params, actor=actor)


def _submit(rt: Any, source: str) -> None:
    from stackhull.core.jobs import JobConflict

    runner = getattr(rt, "runner", None)
    if runner is None or not getattr(runner, "accepting", True):
        return
    with contextlib.suppress(JobConflict, SegmentRefused):
        submit(rt, {"source": source})


def _due(rt: Any) -> bool:
    """Pending, running or partial, apps installed, no job queued or running, and nothing refuses it right now.

    A refusal leaves the phase untouched (a permanent one is for the doctor to report; a transient one, such as the
    first boot after a self-update whose plan is not yet terminal, is retried by the next schedule tick).
    """
    if stack_net.phase(rt.db) not in ("pending", "running", "partial") or not records.installed_apps(rt.db):
        return False
    return not active(rt) and refusal(rt, -1) is None


def start_triggers(rt: Any) -> None:
    """Startup hook: resume a migration that was pending, running or partial."""
    if _due(rt):
        _submit(rt, "startup")


def retry_tick(rt: Any) -> None:
    """Retry a pending, running or partial migration whenever it is due; never while WP-292's revert runs."""
    if _due(rt):
        _submit(rt, "schedule")


def register_schedule(scheduler: Any) -> None:
    """About hourly with 5 minutes of jitter; a pending, running or partial migration is retried when it is due."""
    from stackhull.core.scheduler import Interval

    scheduler.register(RETRY_NAME, Interval(RETRY_EVERY_S, jitter=300), lambda rt: retry_tick(rt))


def fresh_install(rt: Any) -> None:
    """Create a fresh host's stack networks and mark segmentation ``done`` before the first install (D50).

    Without this an app installed on a fresh host would find no stack row and stay on the core network forever.
    A failure is logged; the install itself must never fail because of it (the doctor reports it).
    """
    try:
        if stack_net.phase(rt.db) != "pending" or records.installed_apps(rt.db):
            return
        stack_net.allocate_all(rt)
        stack_net.ensure_all(rt)
        stack_net.set_phase(rt.db, "done")
    except Exception as exc:  # a fresh host with Docker down still gets its admin
        import logging

        logging.getLogger(__name__).warning("fresh install: stack networks were not created (%s: %s)",
                                            type(exc).__name__, exc)  # fmt: skip


def _locks(params: dict[str, Any], rt: Any) -> list[str]:
    """``network``, then every installed app in canonical (sorted) order, plus the shared tunnel's locks."""
    installed = set(records.installed_apps(rt.db))
    involved = {x.split(":", 1)[1] for x in shared_vpn.lock_names(rt, sorted(installed)) if x.startswith("app:")}
    involved.add(shared_vpn.ID)  # the final re-render of the tunnel always needs its lock, member or not
    return ["network", *(f"app:{a}" for a in sorted(installed | involved))]


def _lock_names(rt: Any) -> list[str]:
    """Return ``_locks`` plus ``app:traefik``.

    The edge is redeployed whenever it is installed, and an edge install can land while the job waits (WP-321c),
    exactly like the shared tunnel's lock that ``_locks`` always adds. Load-bearing: the cert jobs (``cert.issue``,
    ``cert.safety_net``) can install Traefik holding ``edge`` + ``app:traefik`` but not ``network``, so this lock is
    the only thing that covers that install; ``test_the_in_job_acquisition_...`` checks it.
    """
    names = {*_locks({}, rt), f"app:{TRAEFIK}"}
    return ["network", *sorted(names - {"network"})]


# ``_job`` takes its locks itself (``_lock_names``, verified); the runner waits for none, as for ``app.install``
register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
