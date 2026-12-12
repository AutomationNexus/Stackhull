"""WP-321c: net.segment takes its locks inside the job and verifies them against the installed set it then reads.

The race: ``JobRunner`` resolved the lock list, waited for ``network``, and an install that held ``network`` finished
meanwhile; the job then migrated an app (or redeployed Traefik) whose ``app:`` lock it did not hold, and WP-321's
``locks.require`` raised ``LockNotHeld``. ``RaceCtx`` plays that install: it lands an app just before the job's next
lock acquisition, which is where the wait happens.
"""

from __future__ import annotations

import pytest
from _lifecycle_helpers import hold
from test_net_segment_job import Ctx, bad, build, install, status  # noqa: F401 - ``bad`` is a fixture

from stackhull.core import jobs, locks
from stackhull.lifecycle import segment, stack_net

ALL = ("sonarr", "radarr", "plex", "loki", "demo", "traefik")


class RaceCtx(Ctx):
    """A job context that installs the next app of ``arrivals`` before each lock acquisition (the wait window)."""

    def __init__(self, runtime, arrivals=()):
        super().__init__(runtime)
        self.arrivals = list(arrivals)

    def locked(self, *names):
        if self.arrivals and names:  # the runner's own empty wait is not a wait
            install(self.runtime, self.arrivals.pop(0))  # an install that held ``network`` finished meanwhile
        return super().locked(*names)


def run_like_runner(ctx, params=None):
    """What ``JobRunner._run_bound`` does for the registered kind: resolve ``spec.locks``, take them, call ``fn``."""
    params = {} if params is None else params
    spec = jobs._KINDS[segment.KIND]
    with ctx.locked(*spec.locks(params, ctx.runtime)):
        spec.fn(ctx, params)


@pytest.fixture
def rt(life, tmp_path, monkeypatch, bad):  # noqa: F811
    rt = build(life, tmp_path, monkeypatch, only=ALL)
    install(rt, "sonarr", "plex")
    return rt


def test_traefik_installed_during_the_wait_is_redeployed_under_its_lock(rt):
    ctx = RaceCtx(rt, ["traefik"])
    run_like_runner(ctx)  # before the fix: LockNotHeld ('app:traefik') from the edge step
    assert stack_net.phase(rt.db) == "done"
    assert status(rt, "sonarr") == "segmented"
    assert "redeploy the edge" in ctx.steps


def test_a_non_edge_app_installed_during_the_wait_is_migrated_too(rt):
    ctx = RaceCtx(rt, ["radarr"])
    run_like_runner(ctx)  # before the fix: LockNotHeld ('app:radarr') from the walk
    assert stack_net.phase(rt.db) == "done"
    assert status(rt, "radarr") == "segmented" and status(rt, "sonarr") == "segmented"
    assert any("radarr" in line and "installed while" in line for line in ctx.lines)


def test_three_changed_attempts_defer_without_starting_or_failing(rt):
    ctx = RaceCtx(rt, ["radarr", "demo", "loki"])  # each attempt finds one more app than the locks it took
    stack_net.set_phase(rt.db, "partial")
    run_like_runner(ctx)  # returns: a deferral is not a failure and raises nothing
    assert stack_net.phase(rt.db) == "partial"  # never ``running``; untouched
    assert stack_net.app_states(rt.db) == []  # nothing was moved or recorded
    assert stack_net.get(rt.db, "arr") is None  # not even the stack networks were allocated
    assert len([line for line in ctx.lines if "deferred" in line]) == 1
    assert "preflight" not in ctx.steps


def test_the_in_job_acquisition_is_in_order_and_starts_with_network(rt, monkeypatch):
    seen: list[tuple[str, ...]] = []
    monkeypatch.setattr(segment, "_run", lambda ctx, installed: seen.append(locks.held()))
    run_like_runner(Ctx(rt))
    (held,) = seen
    assert held[0] == "network"
    assert {f"app:{a}" for a in ("sonarr", "plex", "traefik", "vpn")} <= set(held)
    assert list(held[1:]) == sorted(held[1:])


def test_the_registered_lock_list_is_empty_and_the_pre_resolve_list_is_unchanged(rt):
    assert jobs._KINDS[segment.KIND].locks({}, rt) == []
    assert segment._locks({}, rt)[0] == "network"  # selfupdate's rollback still uses this list
    with hold(rt, "network"):  # nothing is left held by the job
        pass


@pytest.mark.parametrize(("phase", "params", "again"), [("partial", {}, False), ("done", {"retry": True}, True),
                                                         ("partial", {"retry": True}, True)])
def test_the_deferral_names_the_retry_only_where_the_schedule_would_not_run_it(rt, phase, params, again):
    ctx = RaceCtx(rt, ["radarr", "demo", "loki"])
    stack_net.set_phase(rt.db, phase)
    run_like_runner(ctx, params)
    (line,) = [x for x in ctx.lines if "deferred" in x]
    assert ("cs net segment --retry" in line) is again
    assert ("next scheduled retry" in line) is (not again)
