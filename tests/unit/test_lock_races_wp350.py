"""WP-350: resolve -> acquire -> verify for every job whose lock set is derived from live state."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn import member
from test_shared_vpn import srt as _srt

from stackhull.core import jobs, locks
from stackhull.lifecycle import shared_vpn
from stackhull.lifecycle.redeploy import LifecycleError

srt = _srt


class RacingCtx(StubCtx):
    """A stub whose first ``races`` lock waits see another job change the state before the locks are taken."""

    def __init__(self, rt, race, races=1):
        super().__init__(rt)
        self.race, self.races, self.waits = race, races, 0

    def locked(self, *names):
        self.waits += 1
        if self.races > 0:
            self.races -= 1
            self.race()
        return super().locked(*names)


def test_vpn_job_retakes_the_set_when_a_member_joins_during_the_wait(srt):
    member(srt, "a")
    seen = []
    ctx = RacingCtx(srt, lambda: member(srt, "b"))
    job = shared_vpn._held_set(lambda c, p: seen.append(locks.held()) or "ran")
    assert job(ctx, {}) == "ran"
    assert ctx.waits == 2 and len(seen) == 1
    assert {"app:vpn", "app:a", "app:b"} <= set(seen[0])


def test_vpn_job_fails_visibly_when_the_set_keeps_growing(srt):
    member(srt, "a")
    n = iter(range(100))
    ctx = RacingCtx(srt, lambda: member(srt, f"x{next(n)}"), races=9)
    ran = []
    job = shared_vpn._held_set(lambda c, p: ran.append(1))
    with pytest.raises(LifecycleError, match="kept changing"):  # the job ends failed and visible, never silently ok
        job(ctx, {})
    assert ctx.waits == jobs.LOCK_ATTEMPTS and not ran and not locks.held()
    assert "kept changing for" in ctx.text


# -- item 3: install ------------------------------------------------------------------------------------------


@pytest.fixture
def install_job(life, monkeypatch):
    """``_install_job`` with its body and post-steps replaced; ``seen`` collects the locks held at install time."""
    from stackhull.lifecycle import install as install_module
    from stackhull.lifecycle import watchers
    from stackhull.links import reconcile

    seen, plans = [], []
    monkeypatch.setattr(install_module, "install_app", lambda ctx, app, **kw: seen.append(locks.held()))
    monkeypatch.setattr(install_module, "install_plan", lambda reg, app, installed: plans.pop(0) if len(plans) > 1 else plans[0])
    monkeypatch.setattr("stackhull.lifecycle.edge.trigger_apply", lambda rt: None)
    monkeypatch.setattr(reconcile, "on_app_installed", lambda ctx, a: None)
    monkeypatch.setattr(watchers, "after_change", lambda ctx, *a: None)
    return SimpleNamespace(rt=life.build(web={"port": 1}), seen=seen, plans=plans, run=install_module._install_job)


def test_install_locks_a_dependency_added_during_the_wait(install_job):
    install_job.plans[:] = [["web"], ["base", "web"]]  # the second read sees a new requirement
    ctx = RacingCtx(install_job.rt, lambda: None)
    install_job.run(ctx, {"app": "web", "with_requires": True})
    assert ctx.waits == 2 and len(install_job.seen) == 1
    assert {"network", "app:base", "app:web"} <= set(install_job.seen[0])


def test_install_with_a_churning_plan_fails_clean_without_installing(install_job, monkeypatch):
    from stackhull.lifecycle import install as install_module
    from stackhull.lifecycle.redeploy import LifecycleError

    calls = iter(range(100))  # every read of the plan finds one more requirement
    monkeypatch.setattr(install_module, "install_plan", lambda reg, app, installed: ["web", f"d{next(calls)}"])
    ctx = RacingCtx(install_job.rt, lambda: None, races=0)
    with pytest.raises(LifecycleError, match="kept changing"):
        install_job.run(ctx, {"app": "web", "with_requires": True})
    assert ctx.waits == jobs.LOCK_ATTEMPTS and not install_job.seen and not locks.held()


# -- item 6: edge ---------------------------------------------------------------------------------------------


def _edge_fn(kind):
    return jobs._KINDS[kind].fn


def test_edge_kinds_take_their_locks_in_the_job_and_none_from_the_runner():
    for kind in ("edge.apply", "edge.reconcile", "edge.set_app", "app.close_ports"):
        assert jobs._KINDS[kind].locks({"app": "a"}, None) == []


def test_edge_apply_with_links_retakes_the_locks_when_a_watcher_appears_during_the_wait(srt, monkeypatch):
    from stackhull.lifecycle import edge, watchers

    names = []
    monkeypatch.setattr(watchers, "lock_names", lambda rt: ["app:autobrr", *names])
    monkeypatch.setattr(edge, "_apply_job", lambda ctx, p: locks.held())
    wrapped = edge._verified(edge._apply_job, edge._edge_locks)
    ctx = RacingCtx(srt, lambda: names.append("app:zwatch"))
    out = wrapped(ctx, {"links": True})
    assert ctx.waits == 2 and {"network", "edge", "app:traefik", "app:autobrr", "app:zwatch"} <= set(out)


def test_edge_set_app_fails_clean_when_the_set_never_settles(srt, monkeypatch):
    from stackhull.lifecycle import edge, watchers
    from stackhull.lifecycle.redeploy import LifecycleError

    names, n = [], iter(range(100))
    monkeypatch.setattr(watchers, "lock_names", lambda rt: list(names))
    ran = []
    wrapped = edge._verified(lambda ctx, p: ran.append(1), edge._set_locks)
    ctx = RacingCtx(srt, lambda: names.append(f"app:w{next(n)}"), races=9)
    with pytest.raises(LifecycleError, match="kept changing"):
        wrapped(ctx, {"app": "a"})
    assert ctx.waits == jobs.LOCK_ATTEMPTS and not ran and not locks.held()


# -- audit B: every converted kind resolves with ITS helper -----------------------------------------------------

_KIND_PARAMS = {"app": "a", "links": True, "action": "update"}


def _expected_locks(kind, rt):
    from stackhull.certs import swap
    from stackhull.lifecycle import edge
    from stackhull.updates import selfupdate

    return {
        "edge.apply": lambda: edge._edge_locks(_KIND_PARAMS, rt),
        "edge.reconcile": lambda: edge._edge_locks(_KIND_PARAMS, rt),
        "edge.set_app": lambda: edge._set_locks(_KIND_PARAMS, rt),
        "app.close_ports": lambda: edge._set_locks(_KIND_PARAMS, rt),
        "vpn.redeploy": lambda: shared_vpn._locks(_KIND_PARAMS, rt),
        "vpn.boot_check": lambda: shared_vpn._locks(_KIND_PARAMS, rt),
        "system.self_update": lambda: selfupdate._locks(_KIND_PARAMS, rt),
        "cert.safety_net": lambda: swap.locks(rt),
    }[kind]()


class _ResolveOnlyCtx:
    """A ctx whose ``run_locked`` records what the job asked to resolve and never runs the body."""

    def __init__(self, rt):
        self.runtime, self.resolved = rt, []

    def run_locked(self, resolve, body, *, label, verify=None):
        self.resolved.append(resolve())
        return True, None

    def log(self, line):
        pass


@pytest.mark.parametrize("kind", ["edge.apply", "edge.reconcile", "edge.set_app", "app.close_ports", "vpn.redeploy",
                                  "vpn.boot_check", "system.self_update", "cert.safety_net"])  # fmt: skip
def test_each_converted_kind_resolves_its_locks_with_its_own_helper(srt, kind):
    from stackhull.lifecycle import edge, watchers  # noqa: F401 - registers the edge kinds
    from stackhull.updates import selfupdate  # noqa: F401 - registers system.self_update

    member(srt, "a")
    ctx = _ResolveOnlyCtx(srt)
    jobs._KINDS[kind].fn(ctx, dict(_KIND_PARAMS))
    assert len(ctx.resolved) == 1
    assert ctx.resolved[0] == _expected_locks(kind, srt)
