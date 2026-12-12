"""The setup install plan in ``lifecycle/setup_install.py``."""

from __future__ import annotations

import json

import pytest

from stackhull.apps.registry import Registry
from stackhull.core.db import Database, load_migrations
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import records, setup_install as si
from stackhull.lifecycle.order import install_plan

APPS = {"base": {}, "web": {"requires": ["base"]}, "solo": {}}
BASE, WEB, SOLO = "base", "web", "solo"
STACK = si.stack_source("manage")  # the fixture apps are all in the manage stack


@pytest.fixture
def rt(cli):
    """A runtime on the fixture catalog with the startup hook already run (as the lifespan does)."""
    runtime = cli.build(apps=APPS)
    si.start_listener(runtime)
    return runtime


@pytest.fixture
def bundled(rt):
    """The same runtime on the bundled catalog (sonarr provides ``arr:tv``, which prowlarr consumes)."""
    rt.registry = Registry.load()
    return rt


def install(rt, *app_ids):
    """Record apps as installed (no deployment)."""
    for app_id in app_ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)


def end(rt, job_id, status="succeeded", error=None):
    """Drive a queued job to its end through the runner's one status writer (it emits the event)."""
    assert rt.runner._set_status(job_id, "running")
    assert rt.runner._set_status(job_id, status, error=error)


def jobs(rt):
    return rt.db.connection().execute("SELECT id, app_id, status FROM jobs ORDER BY id").fetchall()


def params(rt, job_id):
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return json.loads(row["params_json"])


def statuses(rt):
    return [(r.app, r.status) for r in si.rows(rt.db)]


def test_the_plan_is_each_apps_install_plan_first_occurrence_wins(rt):
    installed = []
    expected = []
    for app in (WEB, SOLO):
        expected += [x for x in install_plan(rt.registry, app, installed) if x not in expected]
    assert si.resolved_order(rt, [WEB, SOLO]) == expected == [BASE, WEB, SOLO]
    # a require selected after the app that needs it appears once, at its own position
    assert si.resolved_order(rt, [WEB, BASE]) == [BASE, WEB]
    si.start(rt, [WEB, SOLO])
    assert [r.app for r in si.rows(rt.db)] == [BASE, WEB, SOLO]


def test_start_queues_the_first_app_as_a_normal_install_job(rt):
    job_id = si.start(rt, [WEB])
    assert statuses(rt) == [(BASE, si.RUNNING), (WEB, si.PENDING)]
    job = rt.runner.get(job_id)
    assert (job.kind, job.app_id, job.actor) == (si.KIND, BASE, "operator")
    assert params(rt, job_id) == {"app": BASE, "with_requires": True, "acknowledge": []}
    assert si.plan(rt)["job_id"] == job_id and si.is_live(rt.db) is True


def test_success_advances_to_the_next_app_with_no_client_call(rt):
    first = si.start(rt, [WEB])
    end(rt, first)
    rows = si.rows(rt.db)
    assert [(r.app, r.status) for r in rows] == [(BASE, si.SUCCEEDED), (WEB, si.RUNNING)]
    second = rows[1].job_id
    assert second != first and rt.runner.get(second).app_id == WEB
    end(rt, second)
    assert statuses(rt) == [(BASE, si.SUCCEEDED), (WEB, si.SUCCEEDED)]
    assert [r[0] for r in jobs(rt)] == [first, second]  # nobody else submitted anything
    assert si.plan(rt)["job_id"] is None and si.is_live(rt.db) is False


def test_a_failure_stops_the_plan(rt):
    first = si.start(rt, [WEB, SOLO])
    end(rt, first, "failed", error="pull failed")
    rows = si.rows(rt.db)
    assert [(r.app, r.status, r.error) for r in rows] == [
        (BASE, si.FAILED, "pull failed"), (WEB, si.PENDING, None), (SOLO, si.PENDING, None)]
    assert len(jobs(rt)) == 1  # nothing advances past a failure
    assert si.plan(rt)["job_id"] == first


@pytest.mark.parametrize("status", ["cancelled", "interrupted"])
def test_a_cancelled_or_interrupted_job_also_marks_the_row_failed(rt, status):
    first = si.start(rt, [WEB])
    end(rt, first, status)
    row = si.rows(rt.db)[0]
    assert (row.status, row.error) == (si.FAILED, si.RESTARTED if status == "interrupted" else "the job was cancelled")
    assert len(jobs(rt)) == 1


def test_retry_resubmits_the_same_app(rt):
    first = si.start(rt, [WEB, SOLO])
    end(rt, first, "failed")
    again = si.retry(rt)
    assert again != first and rt.runner.get(again).app_id == BASE
    assert statuses(rt) == [(BASE, si.RUNNING), (WEB, si.PENDING), (SOLO, si.PENDING)]
    end(rt, again)
    assert statuses(rt)[1] == (WEB, si.RUNNING)


def test_skip_records_an_activity_row_and_continues(rt):
    first = si.start(rt, [WEB, SOLO])
    end(rt, first, "failed")
    nxt = si.skip(rt)
    assert statuses(rt) == [(BASE, si.SKIPPED), (WEB, si.RUNNING), (SOLO, si.PENDING)]
    assert rt.runner.get(nxt).app_id == WEB
    row = rt.db.connection().execute(
        "SELECT actor, action, target FROM activity WHERE action = 'setup.install.skip'").fetchone()
    assert tuple(row) == ("operator", "setup.install.skip", BASE)


def test_skip_on_the_last_failed_app_completes_the_plan(rt):
    first = si.start(rt, [SOLO])
    end(rt, first, "failed")
    assert si.skip(rt) is None
    assert statuses(rt) == [(SOLO, si.SKIPPED)] and si.is_live(rt.db) is False


def test_a_second_start_while_live_is_a_conflict_and_a_finished_plan_is_replaced(rt):
    first = si.start(rt, [WEB])
    with pytest.raises(si.PlanConflict):
        si.start(rt, [SOLO])
    end(rt, first)
    end(rt, si.rows(rt.db)[1].job_id)
    si.start(rt, [SOLO])
    assert statuses(rt) == [(SOLO, si.RUNNING)]  # the old rows are gone
    assert len(jobs(rt)) == 3


def test_retry_and_skip_need_a_failed_row(rt):
    si.start(rt, [WEB])
    for action in (si.retry, si.skip):
        with pytest.raises(si.PlanConflict):
            action(rt)


def test_an_empty_selection_stores_no_plan_and_offers_nothing_to_retry(rt):
    assert si.start(rt, []) is None
    assert si.rows(rt.db) == [] and jobs(rt) == []
    with pytest.raises(si.PlanConflict):
        si.retry(rt)


def test_an_unknown_app_is_refused_before_the_plan_is_touched(rt):
    with pytest.raises(si.UnknownApp):
        si.start(rt, [WEB, "nope"])
    assert si.rows(rt.db) == [] and jobs(rt) == []


def test_a_duplicate_status_event_submits_the_next_app_once(rt):
    first = si.start(rt, [WEB])
    assert rt.runner._set_status(first, "running")
    event = JobEvent(first, "status", {"status": "succeeded"})
    si.on_event(rt, event)
    si.on_event(rt, event)  # the same end reported twice
    assert len(jobs(rt)) == 2
    assert statuses(rt) == [(BASE, si.SUCCEEDED), (WEB, si.RUNNING)]


def test_another_jobs_status_event_is_ignored(rt):
    si.start(rt, [WEB])
    si.on_event(rt, JobEvent(9999, "status", {"status": "succeeded"}))
    assert statuses(rt) == [(BASE, si.RUNNING), (WEB, si.PENDING)]
    si.on_event(rt, JobEvent(si.rows(rt.db)[0].job_id, "log", {"line": "x"}))
    assert statuses(rt) == [(BASE, si.RUNNING), (WEB, si.PENDING)]


def test_a_listener_failure_is_logged_and_never_raised(rt, monkeypatch):
    first = si.start(rt, [WEB])

    def boom(*a, **k):
        raise RuntimeError("the database is gone")

    monkeypatch.setattr(si, "_next_locked", boom)
    assert rt.runner._set_status(first, "running")
    assert rt.runner._set_status(first, "succeeded") is True  # the job still ends cleanly


def crash(rt, job_id, status):
    """Mark the job's row directly: the manager died before the listener could run."""
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, job_id))


def test_restart_marks_the_running_row_failed_and_resubmits_nothing(rt):
    first = si.start(rt, [WEB])
    assert rt.runner._set_status(first, "running")
    crash(rt, first, "interrupted")  # the runner's own recovery on the next start
    si.start_listener(rt)  # the startup hook run again
    row = si.rows(rt.db)[0]
    assert (row.status, row.error, row.job_id) == (si.FAILED, si.RESTARTED, first)
    assert [r[0] for r in jobs(rt)] == [first]


def test_restart_after_a_succeeded_job_advances_like_a_normal_success(rt):
    first = si.start(rt, [WEB])
    assert rt.runner._set_status(first, "running")
    crash(rt, first, "succeeded")  # the status committed but the listener never ran
    si.start_listener(rt)
    rows = si.rows(rt.db)
    assert [(r.app, r.status) for r in rows] == [(BASE, si.SUCCEEDED), (WEB, si.RUNNING)]
    assert rt.runner.get(rows[1].job_id).app_id == WEB and len(jobs(rt)) == 2


def test_restart_continues_a_transition_cut_in_half(rt):
    first = si.start(rt, [WEB])
    crash(rt, first, "succeeded")  # the row was marked succeeded but the next app never started
    with rt.db.transaction() as conn:
        conn.execute("UPDATE setup_install_plan SET status = 'succeeded' WHERE position = 0")
    si.start_listener(rt)
    rows = si.rows(rt.db)
    assert [(r.app, r.status) for r in rows] == [(BASE, si.SUCCEEDED), (WEB, si.RUNNING)]


def test_restart_does_nothing_to_a_plan_that_is_complete(rt):
    first = si.start(rt, [SOLO])
    end(rt, first)
    si.start_listener(rt)
    assert statuses(rt) == [(SOLO, si.SUCCEEDED)] and len(jobs(rt)) == 1


def test_the_plan_never_grows_without_bound(rt):
    for _ in range(3):
        job = si.start(rt, [WEB, SOLO])
        end(rt, job)
        end(rt, si.rows(rt.db)[1].job_id)
        end(rt, si.rows(rt.db)[2].job_id)
    assert len(si.rows(rt.db)) == 3 and len(jobs(rt)) == 9


def test_0490_applies_on_a_database_already_at_0350(state_dir):
    db = Database(state_dir.db)
    try:
        earlier = [(mid, sql) for mid, sql in load_migrations() if mid <= 350]
        db.migrate(earlier)
        table = "SELECT 1 FROM sqlite_master WHERE type='table' AND name = 'setup_install_plan'"
        assert db.connection().execute(table).fetchone() is None
        # 0530, 0540, 0620 and 0670 sort after 0350
        assert db.migrate() == [490, 530, 540, 620, 670, 1590, 1870, 1890, 1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
        assert db.connection().execute(table).fetchone() is not None
    finally:
        db.close()


# -- the plan's source, and the stack order ----------------------------------------------


def test_the_wizard_plan_is_stored_with_source_setup_and_a_stack_plan_with_its_own(rt):
    assert si.plan(rt)["source"] is None and si.current_source(rt.db) is None  # no plan yet
    first = si.start(rt, [WEB])
    assert {r.source for r in si.rows(rt.db)} == {"setup"} and si.plan(rt)["source"] == "setup"
    end(rt, first)
    end(rt, si.rows(rt.db)[1].job_id)
    si.start(rt, [SOLO], source=STACK)  # replaces the finished plan, whole
    assert [(r.app, r.source) for r in si.rows(rt.db)] == [(SOLO, STACK)]
    assert si.plan(rt)["source"] == STACK == "stack:manage" and si.current_source(rt.db) == STACK


def test_is_live_by_source_and_by_the_stack_prefix(rt):
    assert not any(si.is_live(rt.db, s) for s in (None, "setup", "stack:", STACK))  # no plan
    first = si.start(rt, [SOLO], source=STACK)
    assert si.is_live(rt.db) and si.is_live(rt.db, STACK) and si.is_live(rt.db, "stack:")
    assert not si.is_live(rt.db, "setup") and not si.is_live(rt.db, "stack:arr")
    end(rt, first)
    assert not any(si.is_live(rt.db, s) for s in (None, "setup", "stack:", STACK))  # a finished plan is not live
    si.start(rt, [SOLO], source="setup")
    assert si.is_live(rt.db, "setup") and si.is_live(rt.db) and not si.is_live(rt.db, "stack:")


def test_a_start_of_one_source_while_the_other_is_live_conflicts(rt):
    first = si.start(rt, [WEB])
    with pytest.raises(si.PlanConflict):
        si.start(rt, [SOLO], source=STACK)
    assert [(r.app, r.source) for r in si.rows(rt.db)] == [(BASE, "setup"), (WEB, "setup")] and len(jobs(rt)) == 1
    end(rt, first)
    end(rt, si.rows(rt.db)[1].job_id)
    si.start(rt, [SOLO], source=STACK)
    for source in ("setup", STACK, si.stack_source("arr")):  # a live stack plan blocks every source, its own too
        with pytest.raises(si.PlanConflict):
            si.start(rt, [WEB], source=source)
    assert [(r.app, r.source) for r in si.rows(rt.db)] == [(SOLO, STACK)]


def test_retry_and_skip_of_another_source_conflict_and_leave_the_plan_alone(rt):
    si.start(rt, [WEB, SOLO], source=STACK)  # the stack order: solo, base, web
    end(rt, si.rows(rt.db)[0].job_id, "failed", error="pull failed")
    before = [(r.app, r.status, r.error) for r in si.rows(rt.db)]
    assert before == [(SOLO, si.FAILED, "pull failed"), (BASE, si.PENDING, None), (WEB, si.PENDING, None)]
    for action in (si.retry, si.skip):
        with pytest.raises(si.PlanConflict, match="belongs to the manage stack install"):
            action(rt, source="setup")
        with pytest.raises(si.PlanConflict, match="belongs to the manage stack install"):
            action(rt, source=si.stack_source("arr"))
    assert [(r.app, r.status, r.error) for r in si.rows(rt.db)] == before and len(jobs(rt)) == 1
    activity_rows = rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action LIKE '%.install.skip'")
    assert activity_rows.fetchone()[0] == 0  # a refused skip records nothing
    again = si.retry(rt, source="stack:")  # the bare prefix means any stack's plan
    assert rt.runner.get(again).app_id == SOLO and si.rows(rt.db)[0].status == si.RUNNING
    end(rt, again, "failed")
    assert si.skip(rt, source=STACK) is not None  # its own source, spelled out
    assert statuses(rt) == [(SOLO, si.SKIPPED), (BASE, si.RUNNING), (WEB, si.PENDING)]


def test_a_wizard_plan_refuses_the_stack_retry_and_skip(rt):
    si.start(rt, [WEB])
    end(rt, si.rows(rt.db)[0].job_id, "failed")
    for action in (si.retry, si.skip):
        with pytest.raises(si.PlanConflict, match="belongs to the setup wizard"):
            action(rt, source="stack:")
    assert statuses(rt) == [(BASE, si.FAILED), (WEB, si.PENDING)]
    assert si.retry(rt, source="setup") is not None  # the wizard's own route moves it
    assert statuses(rt)[0] == (BASE, si.RUNNING)


def test_without_a_source_retry_and_skip_move_any_plan(rt):
    si.start(rt, [WEB], source=STACK)
    end(rt, si.rows(rt.db)[0].job_id, "failed")
    assert si.retry(rt) is not None
    end(rt, si.rows(rt.db)[0].job_id, "failed")
    assert si.skip(rt) is not None
    assert statuses(rt) == [(BASE, si.SKIPPED), (WEB, si.RUNNING)]


def test_a_stack_skip_is_recorded_as_stack_install_skip_with_its_source(rt):
    si.start(rt, [WEB, SOLO], source=STACK)  # solo first
    end(rt, si.rows(rt.db)[0].job_id, "failed")
    si.skip(rt, source="stack:")
    rows = rt.db.connection().execute("SELECT actor, action, target, detail_json FROM activity").fetchall()
    skips = [r for r in rows if r["action"].endswith(".install.skip")]
    assert [(r["actor"], r["action"], r["target"]) for r in skips] == [("operator", "stack.install.skip", SOLO)]
    assert json.loads(skips[0]["detail_json"]) == {"position": 0, "source": STACK}


def test_the_wizards_skip_keeps_its_action_and_detail(rt):
    si.start(rt, [WEB])
    end(rt, si.rows(rt.db)[0].job_id, "failed")
    si.skip(rt, source="setup")
    row = rt.db.connection().execute("SELECT action, target, detail_json FROM activity "
                                     "WHERE action LIKE '%.install.skip'").fetchone()
    assert (row["action"], row["target"], json.loads(row["detail_json"])) == ("setup.install.skip", BASE, {"position": 0})


def test_a_stack_plan_advances_and_ends_like_the_wizards(rt):
    first = si.start(rt, [WEB], source=STACK)
    end(rt, first)
    rows = si.rows(rt.db)
    assert [(r.app, r.status, r.source) for r in rows] == [(BASE, si.SUCCEEDED, STACK), (WEB, si.RUNNING, STACK)]
    end(rt, rows[1].job_id)
    assert si.is_live(rt.db) is False and si.plan(rt)["job_id"] is None
    assert si.plan(rt)["source"] == STACK  # the finished plan stays until the next start replaces it


def test_the_stack_order_puts_a_provider_before_its_consumer(bundled):
    # prowlarr consumes what sonarr provides: the stack order has sonarr first, whatever order was ticked
    assert si.stack_order(bundled, ["prowlarr", "sonarr"]) == ["sonarr", "prowlarr"]
    assert si.stack_order(bundled, ["prowlarr", "sonarr", "radarr"]) == ["radarr", "sonarr", "prowlarr"]
    # the wizard's order keeps the order it was given
    assert si.resolved_order(bundled, ["prowlarr", "sonarr"]) == ["prowlarr", "sonarr"]


def test_start_orders_a_stack_plan_by_link_and_leaves_the_wizards_order_alone(bundled):
    first = si.start(bundled, ["prowlarr", "sonarr"], source=si.stack_source("arr"))
    assert [(r.app, r.source) for r in si.rows(bundled.db)] == [("sonarr", "stack:arr"), ("prowlarr", "stack:arr")]
    end(bundled, first)
    end(bundled, si.rows(bundled.db)[1].job_id)
    si.start(bundled, ["prowlarr", "sonarr"])  # the default source is the wizard's
    assert [(r.app, r.source) for r in si.rows(bundled.db)] == [("prowlarr", "setup"), ("sonarr", "setup")]


def test_the_stack_order_lands_a_missing_requires_before_the_app(rt):
    assert si.stack_order(rt, [WEB, SOLO]) == [SOLO, BASE, WEB]  # providers first by id, then web's base before web
    assert si.stack_order(rt, [WEB]) == [BASE, WEB]
    assert si.stack_order(rt, [WEB, BASE, WEB]) == [BASE, WEB]  # a repeat and a ticked require appear once
    assert si.resolved_order(rt, [WEB, SOLO]) == [BASE, WEB, SOLO]  # the wizard's order is the one it always was


def test_the_stack_order_drops_installed_apps_and_never_redeploys(rt):
    install(rt, BASE)
    assert si.stack_order(rt, [WEB, SOLO, BASE]) == [SOLO, WEB]  # base is installed: not planned
    install(rt, SOLO, WEB)
    assert si.stack_order(rt, [WEB, SOLO, BASE]) == []
    assert si.start(rt, [WEB, SOLO], source=STACK) is None and si.rows(rt.db) == []  # nothing to install, no plan


def test_the_stack_order_refuses_an_unknown_app(rt):
    with pytest.raises(si.UnknownApp):
        si.stack_order(rt, [WEB, "nope"])
    with pytest.raises(si.UnknownApp):
        si.start(rt, [WEB, "nope"], source=STACK)
    assert si.rows(rt.db) == [] and jobs(rt) == []


def test_2080_adds_the_source_column_and_an_old_plan_stays_the_wizards(state_dir):
    db = Database(state_dir.db)
    try:
        db.migrate([(mid, sql) for mid, sql in load_migrations() if mid <= 2070])

        def columns():
            return [r["name"] for r in db.connection().execute("PRAGMA table_info(setup_install_plan)")]

        def sources():
            return [r["source"] for r in db.connection().execute("SELECT source FROM setup_install_plan ORDER BY position")]

        assert "source" not in columns()
        with db.transaction() as conn:  # a plan stored by the release before this one
            conn.execute("INSERT INTO setup_install_plan(position, app, status, updated_at) "
                         "VALUES (0, 'solo', 'pending', '2026-01-01T00:00:00Z')")
        assert db.migrate() == [2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
        assert "source" in columns() and sources() == ["setup"]
        assert [r.source for r in si.rows(db)] == ["setup"] and si.is_live(db, "setup")
        with db.transaction() as conn:  # NOT NULL with a default: a plain insert is the wizard's
            conn.execute("INSERT INTO setup_install_plan(position, app, status, updated_at) "
                         "VALUES (1, 'web', 'pending', '2026-01-01T00:00:00Z')")
        assert sources() == ["setup", "setup"]
    finally:
        db.close()


# -- the plan carries the operator's acknowledgement to every job it submits -------------

RISKY = {"base": {"own_login": False}, "web": {"requires": ["base"], "own_login": False}, "solo": {"own_login": False}}
EVERY = [BASE, WEB, SOLO]


@pytest.fixture
def risky(cli):
    """A runtime whose apps all sit on a LAN port with no login of their own (a ``no_login`` risk)."""
    runtime = cli.build(apps=RISKY)
    si.start_listener(runtime)
    return runtime


def test_a_plan_with_a_risk_nobody_acknowledged_is_refused_whole(risky):
    from stackhull.lifecycle.exposure_default import LanRiskUnacknowledged

    with pytest.raises(LanRiskUnacknowledged) as exc:
        si.start(risky, [WEB, SOLO])
    assert exc.value.apps == EVERY and si.rows(risky.db) == [] and jobs(risky) == []
    with pytest.raises(LanRiskUnacknowledged) as exc:  # a require the caller did not tick is asked about too
        si.start(risky, [WEB], acknowledge=[WEB])
    assert exc.value.apps == [BASE] and si.rows(risky.db) == [] and jobs(risky) == []


def test_every_job_of_a_plan_carries_the_acknowledged_apps(risky):
    first = si.start(risky, [WEB, SOLO], acknowledge=EVERY)
    assert [(r.app, r.acknowledged) for r in si.rows(risky.db)] == [(BASE, True), (WEB, True), (SOLO, True)]
    assert params(risky, first) == {"app": BASE, "with_requires": True, "acknowledge": EVERY}
    end(risky, first)
    second = si.rows(risky.db)[1].job_id  # the next app is submitted by the listener, with no client call
    assert params(risky, second) == {"app": WEB, "with_requires": True, "acknowledge": EVERY}


def test_a_retry_and_a_skips_next_job_carry_the_acknowledgement(risky):
    first = si.start(risky, [WEB, SOLO], acknowledge=EVERY)
    end(risky, first, "failed")
    again = si.retry(risky)
    assert again != first and params(risky, again) == {"app": BASE, "with_requires": True, "acknowledge": EVERY}
    end(risky, again, "failed")
    nxt = si.skip(risky)  # BASE is skipped: the next job is WEB's, and it still carries the whole list
    assert risky.runner.get(nxt).app_id == WEB
    assert params(risky, nxt) == {"app": WEB, "with_requires": True, "acknowledge": EVERY}


def test_only_the_acknowledged_rows_are_flagged(cli):
    runtime = cli.build(apps={"base": {}, "solo": {"own_login": False}})
    si.start_listener(runtime)
    first = si.start(runtime, [BASE, SOLO], acknowledge=[SOLO, "nowhere"])  # an id that is not in the plan is dropped
    assert [(r.app, r.acknowledged) for r in si.rows(runtime.db)] == [(BASE, False), (SOLO, True)]
    assert params(runtime, first)["acknowledge"] == [SOLO]


def test_2090_adds_the_acknowledged_column_and_an_old_plan_has_none_acknowledged(state_dir):
    """A plan stored before the upgrade asks again on a retry: the job refuses a risky app it has no ack for."""
    db = Database(state_dir.db)
    try:
        db.migrate([(mid, sql) for mid, sql in load_migrations() if mid <= 2080])

        def columns():
            return [r["name"] for r in db.connection().execute("PRAGMA table_info(setup_install_plan)")]

        assert "acknowledged" not in columns()
        with db.transaction() as conn:
            conn.execute("INSERT INTO setup_install_plan(position, app, status, updated_at) "
                         "VALUES (0, 'solo', 'failed', '2026-01-01T00:00:00Z')")
        assert db.migrate() == [2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
        assert "acknowledged" in columns()
        assert [(r.app, r.acknowledged) for r in si.rows(db)] == [("solo", False)]
    finally:
        db.close()
