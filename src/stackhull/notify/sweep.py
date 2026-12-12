"""The hourly health sweep behind ``health_failed``.

It reuses the health probe for every installed app, emits after 2 consecutive failures and once
per failure episode, and only reports: it never restarts anything. An app whose main container
is stopped is skipped and its episode ends: with ``restart: unless-stopped`` a crash restarts the
container, so ``exited`` means the operator stopped it.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from stackhull.core import runtime_state
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.locks import LockBusy, acquire
from stackhull.core.scheduler import Interval
from stackhull.lifecycle import health, records
from stackhull.notify import emit

log = logging.getLogger(__name__)

KIND = "health.sweep"
EVERY_S = 3600
JITTER_S = 300
# A saved count older than two sweeps apart is from an earlier episode (the host was off): a restart drops it.
STRIKE_MAX_AGE_S = 2 * (EVERY_S + JITTER_S)
FAILS_TO_ALERT = 2
STOPPED = ("exited", "created")  # not "dead": that is a failure
_fails: dict[str, int] = {}
_struck: dict[str, int] = {}  # epoch seconds of each app's last counted failure
_alerted: set[str] = set()
_loaded = False  # the persisted state is read once per process, on the first sweep
UPTIME_FILE = "/proc/uptime"
# Docker health "starting" this soon after a host boot is not counted as a failure. It outlasts the first catch-up
# sweep after a boot (CATCH_UP_DELAY plus up to 300 s of jitter) with room to spare.
BOOT_GRACE_S = 1500
_saved: tuple[dict[str, dict[str, int]], list[str]] = ({}, [])
STRIKES_KEY = "sweep.strikes"  # {app: {"n": count, "at": epoch seconds of the last counted failure}}
ALERTED_KEY = "sweep.alerted"


def _now() -> int:
    """Wall-clock epoch seconds: the saved counts must age across a restart, which the monotonic clock does not."""
    return int(time.time())


def _snapshot() -> tuple[dict[str, dict[str, int]], list[str]]:
    strikes = {a: {"n": n, "at": _struck.get(a, 0)} for a, n in sorted(_fails.items())}
    return strikes, sorted(_alerted)


def _fresh(entry: Any, now: int) -> tuple[int, int] | None:
    """``(count, at)`` of one saved entry still recent enough to count; ``None`` when unreadable or too old."""
    if not isinstance(entry, dict):
        return None  # a bare count carries no age, so it cannot be trusted across a restart
    n, at = entry.get("n"), entry.get("at")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (n, at)) or n <= 0:
        return None
    if abs(now - at) > STRIKE_MAX_AGE_S:  # long ago, or the clock stepped back since
        return None
    return n, at


def _load(rt: Any) -> None:
    """Read the recent failure counts and the alerted set a previous process saved (once per process)."""
    global _loaded, _saved
    if _loaded:
        return
    try:
        strikes = runtime_state.get(rt.db, STRIKES_KEY)
        alerted = runtime_state.get(rt.db, ALERTED_KEY)
    except Exception:
        log.exception("health sweep: reading the saved state failed")
        return  # try again on the next sweep; this one starts empty
    _loaded = True
    now = _now()
    if isinstance(strikes, dict):
        for app_id, entry in strikes.items():
            if isinstance(app_id, str) and app_id not in _fails and (kept := _fresh(entry, now)) is not None:
                _fails[app_id], _struck[app_id] = kept
    if isinstance(alerted, list):
        _alerted.update(a for a in alerted if isinstance(a, str))
    _saved = _snapshot()  # a dropped entry stays on disk until the next change; every load drops it again


def _save(rt: Any) -> None:
    """Write the state back when it differs from what was last read or written."""
    global _saved
    if not _loaded:
        return  # never overwrite state that could not be read
    now = _snapshot()
    if now == _saved:
        return
    try:
        with rt.db.transaction():
            runtime_state.put(rt.db, STRIKES_KEY, now[0])
            runtime_state.put(rt.db, ALERTED_KEY, now[1])
    except Exception:
        log.exception("health sweep: saving the state failed")
        return
    _saved = now


def _host_uptime() -> float | None:
    """Seconds since the host booted; ``None`` where ``/proc/uptime`` is missing or unreadable."""
    try:
        return float(Path(UPTIME_FILE).read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError, UnicodeDecodeError):
        return None


def _just_booted() -> bool:
    """Return True only when the host is known to have booted less than ``BOOT_GRACE_S`` ago."""
    up = _host_uptime()
    return up is not None and 0 <= up < BOOT_GRACE_S


def _probe(rt: Any, app_id: str) -> health.ProbeResult | None:
    """Probe one app; ``None`` when it should be skipped (busy, unknown, or the probe itself broke)."""
    try:
        manifest = rt.registry.get(app_id)
        main = health.container_name(app_id, "main")  # the app's own container decides whether it is stopped
        info = rt.docker.inspect_container(main)
        state = (info or {}).get("State") or {}
        if state.get("Status") in STOPPED:
            return health.ProbeResult(True, "stopped by the operator", main)
        if (state.get("Health") or {}).get("Status") == "starting" and _just_booted():
            return None  # the host just booted: the next sweep judges it, its saved count is kept
        with acquire(f"app:{app_id}", timeout=0, owner=KIND, paths=rt.paths):  # an update or install is running
            return health.probe_once(manifest, rt)
    except LockBusy:
        return None
    except Exception:
        log.exception("health sweep: probing %s failed", app_id)
        return None


def sweep(rt: Any, ctx: JobContext | None = None) -> list[str]:
    """Probe every installed app once; return the apps that raised ``health_failed`` now."""
    _load(rt)
    installed = records.installed_apps(rt.db)
    for gone in (set(_fails) | _alerted) - set(installed):
        _fails.pop(gone, None)
        _struck.pop(gone, None)
        _alerted.discard(gone)
    raised: list[str] = []
    try:
        for app_id in installed:
            if ctx is not None:
                ctx.step(f"probe {app_id}")
            result = _probe(rt, app_id)
            if result is None:
                continue
            if result.ok:
                _fails.pop(app_id, None)
                _struck.pop(app_id, None)
                _alerted.discard(app_id)
                continue
            if _fails.get(app_id, 0) < FAILS_TO_ALERT:  # capped: a long outage writes nothing
                _fails[app_id] = _fails.get(app_id, 0) + 1
                _struck[app_id] = _now()
            if _fails[app_id] >= FAILS_TO_ALERT and app_id not in _alerted:
                _alerted.add(app_id)
                raised.append(app_id)
                try:
                    emit("health_failed", app=app_id, container=result.container)
                except Exception:
                    log.exception("health_failed sink failed")
                _save(rt)  # keep the repeat-alert window to the emit itself
    finally:
        _save(rt)
    return raised


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    raised = sweep(ctx.runtime, ctx)
    ctx.log(f"health sweep done, {len(raised)} new failure(s)")


def register_schedule(scheduler: Any) -> None:
    """Schedule the sweep hourly, and soon after a start that finds it overdue; the actor is ``scheduler``."""
    scheduler.register(KIND, Interval(EVERY_S, jitter=JITTER_S, catch_up=True),
                       lambda rt: rt.runner.submit(KIND, {}, actor="scheduler"))  # fmt: skip


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
