"""The ``watches_apps`` trigger after anything that changes Homepage's tiles, and the lock it writes under."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import make_runtime
from _links_helpers import install

from stackhull.apps.registry import Registry
from stackhull.core import locks
from stackhull.core.jobs import JobCancelled
from stackhull.lifecycle import edge, records, remove, watchers
from stackhull.lifecycle.hooks import HookResult


def fake_registry(*apps):
    """A registry whose apps say whether they watch the installed set."""
    return SimpleNamespace(all=lambda: [SimpleNamespace(id=a, watches_apps=w) for a, w in apps])


def installed(rt, *apps):
    """Mark ``apps`` installed with a row of their own."""
    for app in apps:
        records.upsert_app(rt.db, app, options={}, exposure="lan", auth_mode="sso")
        records.mark_installed(rt.db, app, 1)


class LockCtx:
    """A ``JobContext`` stand-in whose ``locked`` is the real lock layer (ordering and non-re-entrancy included)."""

    def __init__(self, rt):
        self.runtime, self.lines, self.asked = rt, [], []

    def log(self, line):
        self.lines.append(line)

    @contextmanager
    def locked(self, *names):
        self.asked.append(names)
        with locks.acquire(*names, timeout=1, owner="test", paths=self.runtime.paths):
            yield


@pytest.fixture
def seen(monkeypatch):
    """Replace the hook with a recorder of the locks the thread holds when it runs."""
    calls = []

    def run_phase(jctx, app_id, phase, **kw):
        calls.append((app_id, phase, locks.held()))
        return HookResult(True, "ok", writes=3)

    monkeypatch.setattr(watchers, "run_phase", run_phase)
    return calls


def test_only_an_installed_watcher_is_run(rt):
    rt.registry = fake_registry(("homepage", True), ("alloy", False))
    assert watchers.watchers(rt) == []
    installed(rt, "homepage", "alloy")
    assert watchers.watchers(rt) == ["homepage"]
    assert watchers.lock_names(rt) == ["app:homepage"]


def test_a_removal_takes_the_watcher_out_of_the_set(rt):
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")
    assert watchers.watchers(rt) == ["homepage"]
    records.mark_removed(rt.db, "homepage")
    assert watchers.watchers(rt) == [] and watchers.lock_names(rt) == []


def test_the_configure_hook_runs_for_every_watcher_under_its_own_lock(rt, seen):
    rt.registry = fake_registry(("homepage", True), ("tiles", True))
    installed(rt, "homepage", "tiles")
    ctx = LockCtx(rt)
    assert watchers.on_apps_changed(ctx) == ["homepage: tiles ok", "tiles: tiles ok"]
    assert seen == [("homepage", "configure", ("app:homepage",)), ("tiles", "configure", ("app:tiles",))]
    assert ctx.asked == [("app:homepage",), ("app:tiles",)] and locks.held() == ()


def test_a_lock_the_caller_already_holds_is_not_taken_again(rt, seen):
    """A removal lists the watcher among its locks (it is a consumer, or ``_remove_locks`` adds it): no re-take."""
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")
    ctx = LockCtx(rt)
    with locks.acquire("app:homepage", "app:sonarr", timeout=1, owner="job", paths=rt.paths):
        assert watchers.on_apps_changed(ctx) == ["homepage: tiles ok"]  # no LockOrderError, no self-deadlock
        assert locks.held() == ("app:homepage", "app:sonarr")
    assert seen == [("homepage", "configure", ("app:homepage", "app:sonarr"))] and ctx.asked == []


def test_a_caller_holding_a_later_app_lock_gets_a_log_line_and_the_hook_does_not_run_unlocked(rt, seen):
    """``app:homepage`` sorts before ``app:sonarr``: it cannot be requested while the later one is held."""
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")
    with locks.acquire("app:sonarr", timeout=1, owner="job", paths=rt.paths):
        assert watchers.on_apps_changed(LockCtx(rt)) == ["homepage: tiles not refreshed (LockOrderError)"]
    assert seen == []  # never written without the watcher's lock


def test_a_cancel_while_waiting_for_the_lock_never_fails_the_job(rt, seen):
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")
    ctx = LockCtx(rt)

    @contextmanager
    def cancelled(*names):
        raise JobCancelled()
        yield  # pragma: no cover

    ctx.locked = cancelled
    assert watchers.on_apps_changed(ctx) == ["homepage: tiles not refreshed (cancelled)"]
    assert seen == []


def test_a_failing_watcher_never_fails_the_calling_job(rt, monkeypatch):
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")

    def run_phase(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(watchers, "run_phase", run_phase)
    ctx = LockCtx(rt)
    assert watchers.on_apps_changed(ctx) == ["homepage: tiles not refreshed (RuntimeError)"]
    assert locks.held() == ()  # the lock is released on the failure too


def test_after_change_logs_the_lines_and_skips_an_unchanged_set(rt, monkeypatch):
    rt.registry = fake_registry(("homepage", True))
    installed(rt, "homepage")
    calls = []
    monkeypatch.setattr(watchers, "on_apps_changed", lambda ctx: calls.append(1) or ["homepage: tiles ok"])
    ctx = LockCtx(rt)
    watchers.after_change(ctx, {"homepage"})  # the set is what the job started with
    assert calls == [] and ctx.lines == []
    watchers.after_change(ctx, set())  # an app came
    assert calls == [1] and ctx.lines == ["homepage: tiles ok"]
    watchers.after_change(ctx)  # no ``before``: always
    assert calls == [1, 1]


def test_after_change_never_raises(rt, monkeypatch):
    def boom(ctx):
        raise RuntimeError("db gone")

    monkeypatch.setattr(watchers, "on_apps_changed", boom)
    watchers.after_change(LockCtx(rt))


# -- the lock sets of the jobs that call it ------------------------------------------------------------------


@pytest.fixture
def real(state_dir, tmp_path):
    (tmp_path / "apps").mkdir()
    rt = make_runtime(state_dir, tmp_path / "apps")
    rt.registry = Registry.load()
    install(rt, "homepage")
    install(rt, "radarr")
    yield rt
    rt.db.close()


def test_a_removal_holds_the_watcher_whether_or_not_it_consumes_the_removed_app(real):
    """``radarr`` sorts after ``homepage`` and is not linked to it: only the lock set can let the refresh run."""
    got = remove._remove_locks({"app": "radarr"}, real)
    assert got[0] == "network" and {"app:homepage", "app:radarr"} <= set(got) and len(got) == len(set(got))
    own = remove._remove_locks({"app": "homepage"}, real)  # the watcher itself is removed: still listed once
    assert own.count("app:homepage") == 1


def test_the_exposure_move_and_a_domain_change_hold_the_watcher_too(real):
    assert "app:homepage" in edge._set_locks({"app": "radarr"}, real)
    assert "app:homepage" in edge._edge_locks({"links": True}, real)  # a domain change rewrites every href
    assert edge._edge_locks({}, real) == ["network", "edge", "app:traefik"]  # a plain apply takes nothing more


def test_a_job_holding_exactly_those_locks_refreshes_without_a_lock_error(real, seen):
    """The real order: ``_remove_locks`` taken sorted, then the refresh runs with the watcher already held."""
    ctx = LockCtx(real)
    names = remove._remove_locks({"app": "radarr"}, real)
    with locks.acquire(*names, timeout=1, owner="job", paths=real.paths):
        assert watchers.on_apps_changed(ctx) == ["homepage: tiles ok"]
    assert ctx.asked == []
