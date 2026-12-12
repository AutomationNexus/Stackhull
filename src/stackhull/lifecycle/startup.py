"""Manager-owned startup: the scheduled reconcile for apps Docker no longer restores.

Notes
-----
A service that binds a ``required_external`` root renders ``restart: "no"`` (``render/compose.py``),
so neither dockerd's boot restore nor its own crash restart brings it back: dockerd restores
``unless-stopped`` containers before ``docker.service`` finishes and creates a missing bind source,
which is the write that fills ``/``. The manager owns that startup instead. One sweep:

1. runs :func:`reconcile_mounts`, which verifies every installed app's declared mounts,
   stops and records a hold for each container bound to a root that is gone, and starts back only
   the containers the manager itself held once that root returns;
2. starts the apps whose recorded intent is ``running``, whose mounts verify now, and that the
   manager is not holding — providers first (``order.start_order``), each through the ordinary
   ``start_app`` gate and health gate, one app at a time, so one app's absent mount cannot keep an
   app that does not bind it from starting.

Two pieces of durable state, each fail-closed:

* the hold set, ``<state>/mount-holds.json`` — a missing or damaged file holds nothing and
  therefore starts nothing;
* the intent, ``apps.desired_state`` (migration ``0670``) — anything other than exactly ``running``
  is read as ``stopped``, so a damaged row never causes a start.

This module adds no second observation path and no second hold store: the mount table, the
declarations and the hold bookkeeping stay with the existing mount modules.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import RegistryError
from stackhull.core import naming
from stackhull.core.jobs import JobConflict, JobContext, register_kind
from stackhull.docker.controller import DockerError
from stackhull.lifecycle import health, records
from stackhull.lifecycle.health import PROJECT_LABEL, HealthGateFailed
from stackhull.lifecycle.order import start_order
from stackhull.lifecycle.redeploy import (
    LifecycleError,
    load_holds,
    mount_consumers,
    reconcile_mounts,
    start_app,
)
from stackhull.render.compose import required_mount_keys

log = logging.getLogger(__name__)

KIND = "mounts.reconcile"
INTERVAL_S = 180.0  # "every few minutes": the allowed boot window, plus crash recovery between boots
JITTER_S = 30.0


def required_roots(rt: Any) -> frozenset[str]:
    """Return the declarations whose policy is ``required_external`` (the roots and the app binds)."""
    return required_mount_keys(rt.settings.paths)


def owns_startup(m: AppManifest, required: frozenset[str], options: Mapping[str, Any] | None) -> bool:
    """Return whether ``m`` binds one of ``required`` — the same map that decides ``restart: "no"``."""
    return any(root in mount_consumers(m, options, required) for root in required)


def _not_running(rt: Any, app_id: str, skip: frozenset[str] = frozenset()) -> list[str] | None:
    """Return the app's containers that exist but are not running; ``None`` when it has none at all.

    ``None`` means ``compose start`` has nothing to act on (the stack was removed outside the
    manager), so the sweep reports it once per run instead of failing the same way forever. A
    container in ``skip`` (an ``essential: false`` sidecar) is never pending: a crash-looping
    exporter would otherwise queue a start of its app on every sweep.
    """
    containers = rt.docker.list_containers({PROJECT_LABEL: naming.project(app_id)})
    if not containers:
        return None
    return sorted(c.name for c in containers if c.status != "running" and c.name not in skip)


def _update_pending(rt: Any, app_id: str) -> bool:
    """Return whether an interrupted update's journal row still owns the app.

    The ``pending`` deployment row is the crash journal; ``updates.apply.recover_interrupted``
    settles it at daemon start. While it is there the update transaction owns the app's stack, and
    an autonomous start could run the half-applied stack the rollback is about to replace.
    """
    return rt.db.connection().execute(
        "SELECT 1 FROM deployments WHERE app_id = ? AND status = 'pending' LIMIT 1", (app_id,)
    ).fetchone() is not None


def reconcile(ctx: JobContext) -> list[str]:
    """One sweep; return every refusal, and never raise for one app.

    One app's failure is a refused gate, a failed health gate or a daemon API error on its own
    containers: it becomes that app's ``<app>: <reason>`` refusal, logged as it happens, and the
    job still succeeds. An unreachable daemon, a cancel or a programming error still fails the job.

    With nothing declared ``required_external`` no service renders ``restart: "no"``, so Docker's
    own restore owns startup: the sweep then does nothing at all (the mount table is never read and
    no container is started) and an install without declarations behaves exactly as it did before declarations existed.
    """
    rt = ctx.runtime
    required = required_roots(rt)
    if not required:
        return []
    holds_before = load_holds(rt)
    refusals = reconcile_mounts(ctx)
    for refusal in refusals:
        ctx.log(refusal)
    refused = {refusal.partition(":")[0] for refusal in refusals}  # each one reads "<app>: <mount problem>"
    installed = records.installed_apps(rt.db)
    wanted = [app_id for app_id in records.running_apps(rt.db) if app_id in set(installed)]
    held = load_holds(rt)
    started = 0
    for app_id in start_order(rt.registry, wanted, installed):
        try:
            m = rt.registry.get(app_id)
        except RegistryError:  # a removed custom app: nothing to start
            continue
        app = records.get_app(rt.db, app_id)
        if app is None or not owns_startup(m, required, app.options):
            continue  # its startup is not the manager's business
        if app_id in refused or any(entry.get("app") == app_id for entry in held.values()):
            continue  # reconcile_mounts just refused or held it: a declared mount is gone
        if _update_pending(rt, app_id):
            ctx.log(f"{app_id}: an interrupted update owns it; not started until that is resolved")
            continue
        with ctx.locked(f"app:{app_id}"):  # one app at a time; a redeploy/update in flight wins
            pending = _not_running(rt, app_id, health.nonessential(m))
            if pending is None:
                ctx.log(f"{app_id}: no container to start; redeploy it")
                continue
            if not pending:
                continue  # already up
            ctx.step(f"start {app_id}")
            ctx.mark_acted()  # a start was attempted, success or not; traceable for the normal retention
            try:
                ctx.log(f"starting {app_id}: its declared mounts verify and its intent is running")
                start_app(ctx, app_id)  # re-verifies the mounts in this same operation
            except (LifecycleError, HealthGateFailed, DockerError) as exc:  # one app's failure, not the sweep's
                text = str(exc)
                refusal = text if text.startswith(f"{app_id}: ") else f"{app_id}: {text}"
                ctx.log(refusal)
                refusals.append(refusal)  # fail alone: the next app in the order still runs
            else:
                started += 1
    if load_holds(rt) != holds_before:
        ctx.mark_acted()  # a container was held or released by this sweep
    ctx.log(f"{started} started, {len(refusals)} refused")
    return refusals


def submit(rt: Any, *, actor: str = "scheduler") -> int | None:
    """Queue one sweep; return its job id, or ``None`` while one is already queued or running."""
    try:
        return rt.runner.submit(KIND, {}, actor=actor)
    except JobConflict:
        return None


def start_reconcile(rt: Any) -> None:
    """Startup hook: one sweep as soon as the manager is up, after the update journal is settled.

    ``dockerd`` may still be restoring containers when the manager starts (the unit is
    ``After=docker.service``, and a restore races daemon readiness), so a first sweep here is only
    the early attempt; the interval below is what recovers an app the first attempt was too early for.
    """
    submit(rt, actor="system")


def register_schedule(scheduler: Any) -> None:
    """Reconcile every three minutes (plus jitter): boot recovery and crash recovery between boots."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(seconds=INTERVAL_S, jitter=JITTER_S), submit)


# No global lock: one app at a time under ``app:<id>`` is the only ordering the sweep needs, and a
# single flight keeps the startup hook and the interval from queueing two sweeps at once.
register_kind(KIND, lambda ctx, _params: reconcile(ctx), locks=lambda params, rt: [], single_flight=True,
              quiet=True)
