"""The app lifespan: runtime, token, job workers, startup hooks, scheduler, bridge listener."""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import anyio.to_thread
from fastapi import FastAPI

from stackhull.api.deps import bind_runtime
from stackhull.apps import fixtures
from stackhull.api.listeners import BridgeSupervisor
from stackhull.certs import adguard_dot
from stackhull.certs import jobs as cert_jobs
from stackhull.certs import swap as cert_swap
from stackhull.core import stats_history
from stackhull.core.localtoken import ensure_local_token
from stackhull.core.redaction import install_log_redaction
from stackhull.core.runtime import Runtime, open_runtime
from stackhull.core.scheduler import Daily, Scheduler
from stackhull.dns import reconcile as dns_reconcile
from stackhull.lifecycle import (
    alloc, credentials_verify, docker_watch, drift, edge, helper_sweep, login_guard, login_policy, net_grants,
    pcd_check, route_takeover, segment, setup_install, shared_vpn, stack_net, switch, switch_state,
)
from stackhull.lifecycle import startup as startup_reconcile
from stackhull.backups import run as backups_run
from stackhull.links import reconcile as links_reconcile
from stackhull.links import restart_watch as links_restart_watch
from stackhull.net import forward as net_forward
from stackhull.net import tunnel_watch
from stackhull.notify import dispatch as notify_dispatch
from stackhull.notify import sweep as notify_sweep
from stackhull.updates import apply as update_apply
from stackhull.updates import check as update_check
from stackhull.updates import digest as update_digest
from stackhull.updates import self_auto, selfupdate

log = logging.getLogger(__name__)

# Each subsystem appends here: STARTUP_HOOKS run in order after the workers start (one of them is
# recover_interrupted); SCHEDULES are register_schedule(scheduler) callables, called once at startup
# to add their schedules.
STARTUP_HOOKS: list[Callable[[Runtime], None]] = [
    helper_sweep.sweep_helpers,  # first: a crashed first-start helper is removed and its app started again
    alloc.backfill_startup, edge.start_triggers, fixtures.record_loaded,
    cert_swap.start_safety_net,
    cert_jobs.start_staged_issues,  # after the safety net: an issued certificate no swap stored is swapped, not reordered
    update_apply.recover_interrupted, segment.start_triggers,  # an interrupted network segmentation resumes
    notify_dispatch.start, login_guard.start_triggers, login_policy.start_triggers,  # enrolls, then judges
    credentials_verify.start_triggers, selfupdate.start_collector,
    links_reconcile.start_triggers,  # a start, restart or redeploy re-checks the app's auto links
    setup_install.start_listener, net_forward.start_triggers, adguard_dot.start_triggers, dns_reconcile.start_triggers,
    switch_state.sweep_interrupted,  # a switch whose job died is marked, never resumed
    route_takeover.recover,  # an install that died after taking a route over: the route comes back
    edge.recover_interrupted_moves,  # an exposure change or port close cut off by the last stop is put back
    edge.recover_pending_apply,  # an edge apply recorded before the last stop that never finished is queued again
    shared_vpn.start_boot_check,  # background job: members come back only onto a healthy tunnel
    stack_net.start_triggers,  # a migrated host: repair the live joins in a job
    net_grants.start_triggers,  # a timed grant that expired while the daemon was down loses its join
    startup_reconcile.start_reconcile,  # last: the update journal is settled before any app starts
]
SCHEDULES: list[Callable[[Scheduler], None]] = [
    edge.register_schedule, cert_jobs.register_schedule, cert_swap.register_schedule,
    update_check.register_schedule, update_apply.register_schedule, update_digest.register_schedule,
    backups_run.register_schedule, links_reconcile.register_schedule,
    notify_sweep.register_schedule, login_guard.register_schedule, login_policy.register_schedule,
    pcd_check.register_schedule,
    drift.register_schedule, startup_reconcile.register_schedule, tunnel_watch.register_schedule,
    net_forward.register_schedule, adguard_dot.register_schedule, credentials_verify.register_schedule,
    dns_reconcile.register_schedule, switch.register_schedule,  # switch.expiry marks, never deletes
    self_auto.register_schedule,  # updates.self_auto_apply: notify once, auto patch/minor when on
    stack_net.register_schedule,  # net.stack_reconcile: ensure + reapply every 15 minutes
    net_grants.register_schedule,  # net.grant_expire: an expired grant loses its join within a minute
    segment.register_schedule,  # net.segment.retry: a pending/running/partial migration is retried about hourly
    stats_history.register_schedule,  # system.stats_sample: the 60 s history behind /api/system/stats/history
    shared_vpn.register_schedule,  # vpn.self_heal: inline namespace watch, submits vpn.boot_check only when stuck
    links_restart_watch.register_schedule,  # links.restart_watch: inline crash-restart watch, queues links.sync
    docker_watch.register_schedule,  # docker.watch: the 60 s daemon check behind the docker_unreachable notification
]


def _prune(rt: Any) -> int:
    return rt.runner.submit("jobs.prune", {}, actor="scheduler")


def _start(app: FastAPI) -> Scheduler:
    os.umask(0o077)
    install_log_redaction()
    owned = app.state.runtime is None
    rt = open_runtime() if owned else app.state.runtime
    app.state.owns_runtime = owned
    bind_runtime(app, rt)
    ensure_local_token(rt.paths)
    rt.runner.start()
    for hook in STARTUP_HOOKS:
        try:
            hook(rt)
        except Exception:
            log.exception("startup hook %s failed", getattr(hook, "__name__", hook))
    scheduler = Scheduler(rt)
    scheduler.register("jobs.prune", Daily("04:15", jitter=600), _prune)
    for register in SCHEDULES:
        register(scheduler)
    scheduler.start()
    app.state.scheduler = scheduler
    return scheduler


def _stop(app: FastAPI, scheduler: Scheduler | None) -> None:
    rt = app.state.runtime
    if scheduler is not None:
        scheduler.stop()
    notify_dispatch.stop()  # the retry thread ends with the daemon
    app.state.shell_sessions.close_all("error")  # every shell ends, with its close row
    if (sampler := getattr(app.state, "stats_sampler", None)) is not None:
        sampler.stop()
    if rt is None:
        return
    rt.runner.stop(timeout=20)
    if app.state.owns_runtime:
        rt.db.close()
        app.state.runtime = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start everything in the documented order and stop it in reverse."""
    scheduler = None
    try:
        scheduler = await anyio.to_thread.run_sync(_start, app)
        bridge = None
        opts = getattr(app.state, "listen", None)
        if opts is not None:
            bridge = BridgeSupervisor(app, app.state.runtime, opts)
            bridge.start()
        try:
            yield
        finally:
            if bridge is not None:
                await bridge.stop()
    finally:
        await anyio.to_thread.run_sync(_stop, app, scheduler)
