"""The unattended Docker-daemon watch behind ``docker_unreachable``.

One lightweight list on a scheduler tick feeds a single episode state: a daemon that cannot be reached opens an
episode with one deduplicated notification (the event is keyed on the episode, so a later loss notifies again), and
the attention source reads the same state for its warning-to-critical item. The panel's own build feeds it too, so
a visible dashboard reacts at once; without a panel the tick still raises the alarm.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from stackhull.core.scheduler import Interval
from stackhull.docker.controller import MANAGED_LABEL, DockerUnavailable

log = logging.getLogger(__name__)

KIND = "docker.watch"
EVERY_S = 60
CRITICAL_AT = 3  # scheduled checks an episode must outlast before the loss turns critical
CRITICAL_AFTER_S = CRITICAL_AT * EVERY_S  # by time, so a busy panel (one build per 15 s) does not escalate it sooner
_LOCK = threading.Lock()  # the scheduler thread and request threads share one episode
# the current episode; a reachable check ends it. ``since`` is the monotonic time the episode opened.
_STATE: dict[str, Any] = {"fails": 0, "episode": 0, "alerted": False, "since": None}
_clock = time.monotonic  # replaced in tests


def down() -> bool:
    """Say whether the daemon is in a known-unreachable episode."""
    with _LOCK:
        return _STATE["fails"] > 0


def severity() -> str:
    """Return the attention severity of the current episode: critical once it has lasted ``CRITICAL_AFTER_S``.

    The episode's age decides, not how many checks failed: the panel's own builds also record failures, and they
    come far more often than the scheduled check.
    """
    with _LOCK:
        since = _STATE["since"]
        lasted = since is not None and _STATE["fails"] > 0 and _clock() - since >= CRITICAL_AFTER_S
        return "critical" if lasted else "warning"


def note_ok() -> None:
    """Record a check that reached the daemon; any episode ends here."""
    with _LOCK:
        _STATE["fails"], _STATE["alerted"], _STATE["since"] = 0, False, None


def note_down() -> None:
    """Record a check that could not reach the daemon; open the episode and notify once when it starts."""
    from stackhull.notify import events  # notify imports lifecycle elsewhere

    with _LOCK:
        _STATE["fails"] += 1
        if _STATE["since"] is None:
            _STATE["since"] = _clock()
        if _STATE["alerted"]:
            return  # the same episode is already notified
        _STATE["episode"] += 1
        _STATE["alerted"] = True
        log.warning("the Docker daemon is not reachable; monitoring is degraded")
        events.emit("docker_unreachable", state="unreachable", episode=_STATE["episode"])  # only enqueues


def reset() -> None:
    """Forget the episode and its counter (tests)."""
    with _LOCK:
        _STATE.update(fails=0, episode=0, alerted=False, since=None)


def tick(rt: Any) -> None:
    """Check the daemon once on the scheduler thread, inline (no job row: the one event is the record)."""
    try:
        rt.docker.list_containers({MANAGED_LABEL: "true"}, all=True)
    except DockerUnavailable:
        note_down()
    except Exception:  # a check that broke another way says nothing about reachability; keep the state
        log.exception("docker watch: the daemon check failed")
    else:
        note_ok()


def register_schedule(scheduler: Any) -> None:
    """Run the check every minute from the scheduler thread."""
    scheduler.register(KIND, Interval(EVERY_S), tick)
