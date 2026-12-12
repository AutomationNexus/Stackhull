"""Apps that keep an index of the other installed apps: re-run their ``configure`` hook (WP-272).

Homepage's tiles are one per installed app, so its ``configure`` hook must run again when the set changes, not
only when Homepage itself is deployed. A hook receives no other app's lifecycle event (it has no database), so
this is core code like the managed ntfy channel (WP-260a): for every installed app whose manifest sets
``watches_apps`` (a registry allowlist), ``configure`` is run after anything that changes what the tiles show: an
install, a removal, a switch or its rollback, a route-takeover undo, an exposure move and a domain change. It never
fails the calling job. A watcher reads the installed set through ``ctx.installed`` and writes its own files;
Homepage reloads its configuration per request, so no restart is needed.

Locking: a watcher's files are written under its own ``app:<id>`` lock, so a refresh cannot interleave with its
deploy or a link hook. The locks are not re-entrant and an ``app:*`` lock may only be requested in name order, so a
caller either holds the watcher's lock already (the job's lock set lists ``lock_names``, and this module then takes
nothing), or calls this after its locks are released. A refresh that can be neither (it would raise
``LockOrderError``) is skipped with a line in the job log, never run unlocked and never failing the job.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Iterator
from typing import Any

from stackhull.core import locks
from stackhull.core.jobs import JobCancelled
from stackhull.lifecycle import records
from stackhull.lifecycle.hookctx import run_phase

log = logging.getLogger(__name__)


def watchers(rt: Any) -> list[str]:
    """Ids of the installed apps that keep an index of the others, sorted."""
    installed = set(records.installed_apps(rt.db))
    return sorted(m.id for m in rt.registry.all() if m.watches_apps and m.id in installed)


def lock_names(rt: Any) -> list[str]:
    """Return the ``app:<id>`` locks of the installed watchers: a job that refreshes them while it runs lists these."""
    return [f"app:{a}" for a in watchers(rt)]


@contextlib.contextmanager
def _locked(ctx: Any, app_id: str) -> Iterator[None]:
    """Hold the watcher's lock for the refresh, unless this thread's job holds it already (it cannot re-take it)."""
    name = f"app:{app_id}"
    if name in locks.held():
        yield
        return
    with ctx.locked(name):  # a ``LockOrderError`` (the caller holds a later ``app:*``) surfaces to the caller's handler
        yield


def on_apps_changed(ctx: Any) -> list[str]:
    """Re-run every watcher's ``configure`` hook under its lock; return one line for the job log per watcher.

    Nothing here raises: a failing hook, a lock that cannot be taken in order and a cancel while waiting for the
    lock each become a line, because the install, removal or move that called this has already succeeded.
    """
    out = []
    for app_id in watchers(ctx.runtime):
        try:
            with _locked(ctx, app_id):
                res = run_phase(ctx, app_id, "configure", mode="install")
        except JobCancelled:  # the job is ending; the next change, install or configure of the watcher catches up
            out.append(f"{app_id}: tiles not refreshed (cancelled)")
            break
        except Exception as exc:  # the install or removal that called this must not fail
            log.warning("watcher %s: %s: %s", app_id, type(exc).__name__, exc)
            out.append(f"{app_id}: tiles not refreshed ({type(exc).__name__})")
            continue
        out.append(f"{app_id}: tiles {res.status}")
    return out


def after_change(ctx: Any, before: set[str] | None = None) -> None:
    """Refresh the watchers and log the result; with ``before`` only when the installed set is not what it was.

    ``before`` is the installed set a job saw at its start: a job that failed or was cancelled half way may still
    have added or removed apps, and a refresh then is cheap and idempotent. Never raises.
    """
    try:
        if before is not None and set(records.installed_apps(ctx.runtime.db)) == before:
            return
        for line in on_apps_changed(ctx):
            ctx.log(line)
    except Exception as exc:  # the caller's own outcome stands
        log.warning("watchers: %s: %s", type(exc).__name__, exc)
