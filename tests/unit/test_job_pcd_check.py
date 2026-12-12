"""The ``app.pcd_check`` job, its hold of updates (``held_digest``) and its triggers."""

from __future__ import annotations

import contextlib

import pytest
from _lifecycle_helpers import StubCtx
from _links_helpers import install
from _update_helpers import NEW, NEWER

from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import pcd_check, records
from stackhull.lifecycle.hooks import HookResult
from stackhull.lifecycle.install import LifecycleError, _install_one
from stackhull.updates import apply

OPTS = {"repo_url": "https://git.example.com/org/mirror"}


@pytest.fixture
def rt(state_dir, tmp_path):
    """A runtime with the bundled ``profilarr`` installed and a job runner (nothing is started)."""
    from pathlib import Path

    from _lifecycle_helpers import make_runtime

    root = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
    r = make_runtime(state_dir, root)
    install(r, "profilarr")
    r.runner = JobRunner(r)
    yield r
    r.db.close()


def set_options(rt, **extra):
    rec = records.get_app(rt.db, "profilarr")
    records.upsert_app(rt.db, "profilarr", options={**rec.options, **extra}, exposure=rec.exposure, auth_mode=rec.auth_mode)


def add_update(rt, available=NEW, held=None):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO updates(app_id, container, image, tag, current_digest, available_digest, held_digest) "
                     "VALUES ('profilarr', 'main', 'example.com/p', '2', 'sha256:old', ?, ?)", (available, held))  # fmt: skip


def held(rt):
    return rt.db.connection().execute("SELECT held_digest FROM updates WHERE app_id = 'profilarr'").fetchone()[0]


def scripted(monkeypatch, *results):
    """``run_phase`` answers the scripted results in order (the last one repeats)."""
    calls = []

    def fake(ctx, app, name, **kw):
        calls.append((app, name, kw))
        return results[min(len(calls) - 1, len(results) - 1)]

    monkeypatch.setattr(pcd_check, "run_phase", fake)
    return calls


PASS = HookResult(True, "ok", value={"profiles": {"sonarr": {"Full HD": 11}}})
FAIL = HookResult(False, "failed", message="point 2: tweaks/ holds 1 .sql files, expected 2")


def run(rt):
    return rt.runner.run_inline(pcd_check.KIND, {"app": "profilarr"}, app_id="profilarr", actor="system")


def test_a_pass_records_the_ids_and_nothing_else(rt, monkeypatch):
    calls = scripted(monkeypatch, PASS)
    job = run(rt)
    assert job.status == "succeeded" and calls == [("profilarr", "health", {"mode": "check"})]
    state = records.get_app(rt.db, "profilarr").options["pcd_state"]
    assert state["profiles"] == {"sonarr": {"Full HD": 11}} and state["last_error"] is None and state["held"] == {}


def test_a_failure_fails_the_job_writes_an_activity_row_and_holds_the_available_digest(rt, monkeypatch):
    add_update(rt)
    scripted(monkeypatch, FAIL)
    job = run(rt)
    assert job.status == "failed" and "database check failed" in (job.error or "")
    row = rt.db.connection().execute("SELECT * FROM activity WHERE action = 'pcd.check_failed'").fetchone()
    assert row["actor"] == "system" and row["target"] == "profilarr" and "tweaks/" in row["detail_json"]
    assert held(rt) == NEW
    assert records.get_app(rt.db, "profilarr").options["pcd_state"]["last_error"].startswith("point 2")


def test_a_later_pass_releases_only_what_the_check_held(rt, monkeypatch):
    add_update(rt)
    scripted(monkeypatch, FAIL, PASS)
    run(rt)
    assert held(rt) == NEW
    assert run(rt).status == "succeeded" and held(rt) is None


def test_an_operators_own_hold_survives_a_pass(rt, monkeypatch):
    add_update(rt, available=NEWER, held=NEWER)  # the operator held it first
    scripted(monkeypatch, FAIL, PASS)
    run(rt)
    run(rt)
    assert held(rt) == NEWER


def test_a_newer_digest_found_while_failing_is_held_by_the_next_check(rt, monkeypatch):
    add_update(rt)
    scripted(monkeypatch, FAIL)
    run(rt)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET available_digest = ? WHERE app_id = 'profilarr'", (NEWER,))
    run(rt)
    assert held(rt) == NEWER


def test_an_options_write_during_the_check_survives_it(rt, monkeypatch):
    def fake(ctx, app, name, **kw):
        set_options(rt, pcd={"repo_url": "https://git.example.com/org/other"})  # e.g. an options route, mid-hook
        return PASS

    monkeypatch.setattr(pcd_check, "run_phase", fake)
    assert run(rt).status == "succeeded"
    opts = records.get_app(rt.db, "profilarr").options
    assert opts["pcd"]["repo_url"].endswith("/other") and opts["pcd_state"]["profiles"] == {"sonarr": {"Full HD": 11}}


def test_the_state_is_read_under_the_app_lock(rt, monkeypatch):
    """A check queued behind a running one must see the first one's ``held``, or that hold is never released."""
    seen = []
    orig = records.get_app

    def spy(db, app_id):
        seen.append(("read", app_id))
        return orig(db, app_id)

    class Ctx:
        runtime = rt

        @contextlib.contextmanager
        def locked(self, name):
            seen.append(("lock", name))
            yield

        def log(self, msg):
            pass

    scripted(monkeypatch, PASS)
    monkeypatch.setattr(pcd_check.records, "get_app", spy)
    pcd_check._job(Ctx(), {"app": "profilarr"})
    assert seen[0] == ("lock", "app:profilarr")


def test_an_app_that_is_not_installed_is_not_checked(rt, monkeypatch):
    calls = scripted(monkeypatch, FAIL)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0 WHERE id = 'profilarr'")
    assert run(rt).status == "succeeded" and calls == []


def test_request_needs_the_mirror_option_an_installed_app_and_dedupes(rt):
    assert pcd_check.request(rt, "profilarr", actor="system") is None  # no options.pcd
    set_options(rt, pcd=OPTS)
    assert pcd_check.request(rt, "sonarr", actor="system") is None  # only profilarr has a mirror
    first = pcd_check.request(rt, "profilarr", actor="system")
    assert first is not None and pcd_check.request(rt, "profilarr", actor="scheduler") is None
    row = rt.db.connection().execute("SELECT kind, app_id, actor FROM jobs WHERE id = ?", (first,)).fetchone()
    assert (row["kind"], row["app_id"], row["actor"]) == (pcd_check.KIND, "profilarr", "system")


def test_the_daily_schedule_is_registered_and_requests_a_check(rt):
    seen = {}

    class Sched:
        def register(self, name, when, fn):
            seen[name] = (when, fn)

    pcd_check.register_schedule(Sched())
    set_options(rt, pcd=OPTS)
    when, fn = seen["app.pcd_check"]
    assert type(when).__name__ == "Daily" and fn(rt) is not None


def test_a_link_sync_that_involves_profilarr_queues_a_check(rt, monkeypatch):
    from stackhull.links import reconcile

    set_options(rt, pcd=OPTS)
    report = type("R", (), {"results": [type("L", (), {"consumer": "profilarr", "mode": "auto", "status": "ok"})()],
                            "writes_total": 0})()  # fmt: skip
    monkeypatch.setattr(reconcile, "sync", lambda *a, **k: report)
    reconcile._job(StubCtx(rt), {})
    kinds = [r["kind"] for r in rt.db.connection().execute("SELECT kind FROM jobs")]
    assert pcd_check.KIND in kinds


def test_install_refuses_pcd_state_in_the_choices_and_keeps_the_recorded_one(rt):
    ctx = StubCtx(rt)
    set_options(rt, pcd=OPTS, pcd_state={"profiles": {"sonarr": {"Full HD": 11}}})
    with pytest.raises(LifecycleError, match="pcd_state"):
        _install_one(ctx, "profilarr", {"options": {"pcd_state": {"profiles": {}}}})
    assert records.get_app(rt.db, "profilarr").options["pcd_state"]["profiles"] == {"sonarr": {"Full HD": 11}}
    with contextlib.suppress(Exception):  # the record is written before the host paths are touched
        _install_one(ctx, "profilarr", {"options": {"pcd": OPTS}})
    assert records.get_app(rt.db, "profilarr").options["pcd_state"]["profiles"] == {"sonarr": {"Full HD": 11}}


def test_a_failing_health_hook_rolls_the_update_back_and_the_rollback_does_not_run_it_again(upd, monkeypatch):
    seen = []

    def fake(ctx, app, name, **kw):
        seen.append((name, kw.get("mode")))
        return HookResult(False, "failed", message="point 3: no profile 'Full HD'")

    monkeypatch.setattr(apply, "run_phase", fake)
    upd.script_gate(True)
    job = upd.run()
    assert job.status == "failed" and "rolled back" in (job.error or "")
    assert seen.count(("health", "check")) == 1  # the first recreate only; the rollback is not judged


def test_a_pass_keeps_the_scores_snapshot_and_a_reset_writes_one_activity_row(rt, monkeypatch):
    first = HookResult(True, "ok", value={"profiles": {}, "scores": {"sonarr": {"Full HD": {"Arr Only": 50}}}})
    again = HookResult(True, "ok", value={"profiles": {}, "scores": {"sonarr": {"Full HD": {"Arr Only": 0}}},
                                          "lost": {"sonarr": {"Full HD": {"Arr Only": 50}}}})  # fmt: skip
    scripted(monkeypatch, first, again)
    run(rt)
    state = records.get_app(rt.db, "profilarr").options["pcd_state"]
    assert state["scores"] == first.value["scores"] and "lost_scores" not in state
    run(rt)
    state = records.get_app(rt.db, "profilarr").options["pcd_state"]
    assert state["scores"] == again.value["scores"]
    assert state["lost_scores"]["formats"] == again.value["lost"]
    rows = rt.db.connection().execute("SELECT detail_json FROM activity WHERE action = 'pcd.scores_reset'").fetchall()
    assert len(rows) == 1
