"""Prometheus scrapes the daemon: ``scrape/cs-daemon.yml`` plus its credential file.

Notes
-----
The daemon is not an app, so no ``link_metrics`` hook can write its scrape file. This module writes the same two files
that hook writes (credential first, as ``link_metrics`` does), straight into Prometheus's ``stack`` files root through
a Prometheus hook context. The secret ``metrics_scrape_token`` lives in the ordinary ``SecretStore``; its only copy
outside ``secrets/`` is ``scrape/cs-daemon.cred`` (0640). The scrape file names that file and never holds the value.
The bearer is valid only for ``GET /api/metrics`` (``api/deps.py``).

Whatever stops the sync (an unreadable secret, no bridge endpoint, a token a header cannot hold) removes both files, so
a stale credential is never left. Prometheus has no reload endpoint: it restarts only when a file changed.
"""

from __future__ import annotations

import logging
from contextlib import ExitStack
from typing import Any

import stackhull.links.observe as obs
from stackhull.core import locks, naming
from stackhull.core.runtime import bridge_endpoint
from stackhull.core.secrets import SecretNotFound
from stackhull.lifecycle import records

log = logging.getLogger(__name__)

NAME = "metrics_scrape_token"
JOB = naming.SCRAPE_JOB  # the scrape job and its ``cs_app`` label; a test pins that no app id equals it
PATH = "/api/metrics"
APP = "prometheus"
LOCK_WAIT_S = 5.0  # how long the sync waits for ``app:prometheus``; busy or out of order skips (the next sync repairs)


def _drop(ctx: Any) -> bool:
    """Remove the scrape file (it names the credential) and the credential; restart Prometheus when either existed."""
    gone = ctx.files.remove("stack", obs.scrape_file(JOB))
    gone = ctx.files.remove("stack", obs.cred_file(JOB)) or gone
    if gone:
        obs.restart_if_running(ctx)
    return gone


def sync_daemon_scrape(rt: Any, ctx: Any) -> bool:
    """Write the daemon's scrape file and credential through Prometheus's hook context; return whether a file changed."""
    endpoint = bridge_endpoint(rt)
    if endpoint is None:
        return _drop(ctx)
    try:
        try:
            value = rt.secrets.get(NAME).reveal()
        except SecretNotFound:
            value = rt.secrets.generate(NAME, kind="token").reveal()
        obs.credential(value)
        text = obs.scrape(JOB, f"{endpoint[0]}:{endpoint[1]}", PATH, auth=("Authorization", "Bearer"))
    except (OSError, ValueError, KeyError) as exc:  # the message never carries the value
        log.warning("daemon scrape not written: %s", type(exc).__name__)
        return _drop(ctx)
    changed = ctx.files.write("stack", obs.cred_file(JOB), value, secret=True)  # before the file that names it
    changed = ctx.files.write("stack", obs.scrape_file(JOB), text) or changed
    if changed:
        obs.restart_if_running(ctx)
    return changed


def run(jctx: Any) -> bool:
    """Sync the daemon's scrape files under ``app:prometheus`` (kept when held, else taken, bounded); busy skips."""
    rt = jctx.runtime
    app = f"app:{APP}"
    if app in locks.held():
        return _run_locked(jctx)
    stack = ExitStack()
    try:
        stack.enter_context(locks.acquire(app, timeout=LOCK_WAIT_S, owner="links.daemon_scrape", paths=rt.paths))
    except (locks.LockBusy, locks.LockOrderError) as exc:
        log.info("daemon scrape not synced now (%s); the next links sync repairs it", exc)
        if callable(line := getattr(jctx, "log", None)):
            line(f"daemon scrape skipped: {app} is busy or out of order; the next links sync repairs it")
        return False
    with stack:
        return _run_locked(jctx)


def _run_locked(jctx: Any) -> bool:
    """Sync the daemon's scrape files when Prometheus is installed; remove them (and generate nothing) when it is not."""
    from stackhull.lifecycle.hookctx import build_context  # hookctx imports the link tree

    rt = jctx.runtime
    if APP not in records.installed_apps(rt.db):
        scrape = rt.paths.stacks / APP / "files"
        gone = False
        for rel in (obs.scrape_file(JOB), obs.cred_file(JOB)):
            target = scrape / rel
            if target.is_file() and not target.is_symlink():
                target.unlink()
                gone = True
        return gone
    ctx = build_context(jctx, APP, mode="reconcile")
    ctx.arm(60.0)  # the clock docker.restart reads; an unarmed context has no deadline
    try:
        return sync_daemon_scrape(rt, ctx)
    finally:
        ctx.revoke()
