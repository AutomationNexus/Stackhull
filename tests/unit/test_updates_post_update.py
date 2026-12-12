"""The generic ``post_update`` hook phase runs after a successful update only, never rolls anything back."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _update_helpers import NEW

from stackhull.core import activity
from stackhull.lifecycle import hooks
from stackhull.lifecycle.hooks import HookResult
from stackhull.updates import apply

SERIES = r"{series: '^\d+\.\d+\.\d+$'}"
V = {"update": SERIES}


def spy(monkeypatch, result=None):
    """Record every ``post_update`` call of the update; other phases run as they are."""
    calls, real = [], apply.run_phase

    def fake(jctx, app_id, phase, *args, **kw):
        if phase != "post_update":
            return real(jctx, app_id, phase, *args, **kw)
        calls.append((app_id, args, kw))
        return result or HookResult(True, "ok")

    monkeypatch.setattr(apply, "run_phase", fake)
    return calls


def test_the_phase_is_declared_with_one_previous_argument():
    assert hooks.PHASES["post_update"] == (("previous",), 300)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_tag_update_runs_post_update_once_with_the_old_tags(upd, monkeypatch):
    calls = spy(monkeypatch)
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run().status == "succeeded"
    assert [(a, args) for a, args, _kw in calls] == [("web", ({"main": "1.2.3"},))]


def test_a_digest_only_update_passes_an_empty_previous(upd, monkeypatch):
    calls = spy(monkeypatch)
    assert upd.run().status == "succeeded"
    assert [args for _a, args, _kw in calls] == [({},)]


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_rolled_back_update_never_runs_post_update(upd, monkeypatch):
    calls = spy(monkeypatch)
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.script_gate("unhealthy", True)
    assert upd.run().status == "failed"
    assert calls == []


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_failing_post_update_is_recorded_and_leaves_the_update_applied(upd, monkeypatch):
    spy(monkeypatch, HookResult(False, "failed", "role migration needs a manual fix"))
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    rows = [r for r in activity.list_recent(upd.rt.db, 200) if r.action == "update.post_update_failed"]
    assert len(rows) == 1 and "manual fix" in str(rows[0].detail)
    assert [r for r in activity.list_recent(upd.rt.db, 200) if r.action == "update.rolled_back"] == []


# -- the real hook runner (spec tests 19-22): a hooks.py on disk, no run_phase double ------------------------------------

SECRET = "tok-9f3a-synthetic-secret"

HOOK = '''
import time

MODE = __MODE__
TIMEOUTS = {"post_update": 0.2 if MODE == "slow" else 10.0}  # only "slow" may hit the deadline


def post_update(ctx, previous):
    if MODE == "slow":
        time.sleep(1.0)  # before any ctx call: a ctx call after the deadline is HookRevoked, not a timeout
        return
    ctx.activity.log("web.post_update", {"previous": previous})
    if MODE == "raise":
        ctx.remember("__SECRET__")
        raise RuntimeError("synthetic hook failure __SECRET__")
'''


@pytest.fixture
def trace(monkeypatch):
    """The job-log lines and the lock names held, as the real ``JobContext`` produces them."""
    from contextlib import contextmanager

    from stackhull.core import jobs

    t = SimpleNamespace(lines=[], held=[], at_hook=[])
    real_log, real_locked = jobs.JobContext.log, jobs.JobContext.locked
    monkeypatch.setattr(jobs.JobContext, "log", lambda self, m: (t.lines.append(m), real_log(self, m))[1])

    @contextmanager
    def locked(self, *names):
        with real_locked(self, *names):
            t.held.append(names)
            try:
                yield
            finally:
                t.held.pop()

    monkeypatch.setattr(jobs.JobContext, "locked", locked)
    return t


def with_hook(upd, mode, trace=None):
    from _links_helpers import reload

    (upd.apps / "web" / "hooks.py").write_text(HOOK.replace("__MODE__", repr(mode)).replace("__SECRET__", SECRET), encoding="utf-8")
    reload(upd.rt, upd.apps)


def actions(upd):
    return [r.action for r in activity.list_recent(upd.rt.db, 500)]


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_an_app_without_post_update_is_unaffected(upd, trace):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run().status == "succeeded"
    assert not [a for a in actions(upd) if "post_update" in a or a == "hook.failed"]
    assert not [line for line in trace.lines if "post_update" in line]


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_post_update_that_raises_is_recorded_redacted_and_the_update_stays_applied(upd, trace):
    with_hook(upd, "raise")
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    assert actions(upd).count("update.post_update_failed") == 1 and "update.applied" in actions(upd)
    (row,) = [r for r in activity.list_recent(upd.rt.db, 500) if r.action == "update.post_update_failed"]
    assert row.detail["status"] == "failed" and "synthetic hook failure" in row.detail["message"]
    warn = [line for line in trace.lines if "post_update hook failed" in line and "synthetic hook failure" in line]
    assert warn and SECRET not in " ".join(trace.lines) and SECRET not in str(row.detail)  # a registered secret is masked
    assert "<redacted>" in warn[0]
    assert "update.rolled_back" not in actions(upd) and "compose_recreate" not in upd.methods()
    assert upd.deployments()[-1]["status"] == "active"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_post_update_that_times_out_is_recorded_and_the_update_stays_applied(upd, trace, monkeypatch):
    monkeypatch.setattr(hooks, "GRACE", 0.1)
    with_hook(upd, "slow")
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    (row,) = [r for r in activity.list_recent(upd.rt.db, 500) if r.action == "update.post_update_failed"]
    assert row.detail["status"] == "timeout"
    assert [line for line in trace.lines if "post_update hook timeout" in line]


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_post_update_runs_once_after_the_applied_row_with_the_app_lock_held(upd, trace, monkeypatch):
    with_hook(upd, "ok")
    seen = []
    real = apply.run_phase

    def watch(jctx, app_id, phase, *args, **kw):
        if phase == "post_update":
            seen.append((list(trace.held), "update.applied" in actions(upd), args))
        return real(jctx, app_id, phase, *args, **kw)

    monkeypatch.setattr(apply, "run_phase", watch)
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run().status == "succeeded"
    assert len(seen) == 1
    held, applied, args = seen[0]
    assert any("app:web" in names for names in held) and applied and args == ({"main": "1.2.3"},)
    assert upd.run().status == "succeeded" and len(seen) == 1  # a no-op "up to date" run does not call it again


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_rollback_never_reaches_a_post_update_hook(upd, trace):
    with_hook(upd, "ok")
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.script_gate("unhealthy", True)
    assert upd.run().status == "failed"
    assert "web.post_update" not in " ".join(actions(upd)) and "hook.web.post_update" not in actions(upd)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_an_exception_outside_the_runner_cannot_fail_a_committed_update(upd, monkeypatch):
    real = apply.run_phase

    def boom(jctx, app_id, phase, *a, **kw):
        if phase != "post_update":
            return real(jctx, app_id, phase, *a, **kw)
        raise OSError("synthetic db failure")

    monkeypatch.setattr(apply, "run_phase", boom)
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    assert "update.applied" in actions(upd)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_the_update_rollback_job_never_calls_post_update(upd, monkeypatch):
    calls = spy(monkeypatch)
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run().status == "succeeded" and len(calls) == 1
    rb = upd.rt.runner.run_inline(apply.ROLLBACK, {"app": "web", "actor": "operator"}, app_id="web", actor="operator")
    assert rb.status == "succeeded", rb.error
    assert len(calls) == 1  # the rollback restored the old release and ran nothing after it
    assert "update.restored" in actions(upd)
