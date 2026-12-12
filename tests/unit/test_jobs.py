"""The job runner: lifecycle, logs, redaction, cancel, locks, single-flight, prune."""

from __future__ import annotations

import json
import stat
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from _jobs_helpers import app_locks, no_locks

from stackhull.core import activity, jobs
from stackhull.core.jobs import JobCancelled, JobConflict, prune_job_logs
from stackhull.core.locks import acquire
from stackhull.core.redaction import register_secret_value
from stackhull.core.secrets import Secret
from stackhull.storage.ownership import OwnershipCancelled


def wait_for(cond, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_inline_success_has_one_start_and_one_end_activity(kinds, runner, rt):
    kinds.register_kind("t.ok", lambda ctx, p: ctx.log("hello"), locks=no_locks)
    rec = runner.run_inline("t.ok", {"a": 1}, app_id="web", actor="operator")
    assert rec.status == "succeeded" and rec.started_at and rec.finished_at
    rows = [r for r in activity.list_recent(rt.db) if r.action.startswith("job.t.ok")]
    assert sorted(r.action for r in rows) == ["job.t.ok.end", "job.t.ok.start"]
    assert all(r.target == "web" and r.actor == "operator" for r in rows)
    assert [r for r in rows if r.action.endswith("end")][0].detail == {
        "job_id": rec.id, "status": "succeeded"}  # fmt: skip


def test_log_lines_are_timestamped_and_mode_0600(kinds, runner, rt):
    kinds.register_kind("t.log", lambda ctx, p: ctx.log("one\ntwo"), locks=no_locks)
    rec = runner.run_inline("t.log", {}, actor="system")
    lines, off = runner.read_log(rec.id)
    assert [ln.split(" ", 1)[1] for ln in lines] == ["one", "two"]
    assert lines[0][4] == "-" and lines[0].split(" ")[0].endswith("Z")
    assert runner.read_log(rec.id, offset=off) == ([], off)
    assert rec.log_path == f"jobs/{rec.id}.log"


@pytest.mark.linux
def test_log_file_is_0600_on_linux(kinds, runner):
    kinds.register_kind("t.mode", lambda ctx, p: ctx.log("x"), locks=no_locks)
    rec = runner.run_inline("t.mode", {}, actor="system")
    assert stat.S_IMODE(runner.log_path(rec.id).stat().st_mode) == 0o600


def test_secret_never_reaches_log_or_events(kinds, runner):
    register_secret_value("hunter2-value")
    events = []
    runner.add_listener(events.append)
    kinds.register_kind(
        "t.sec", lambda ctx, p: ctx.log("compose said hunter2-value here"), locks=no_locks
    )
    rec = runner.run_inline("t.sec", {}, actor="system")
    assert "hunter2-value" not in runner.log_path(rec.id).read_text()
    assert not any("hunter2-value" in json.dumps(e.data) for e in events)
    assert any(e.type == "log" and "****" in e.data["line"] for e in events)


def test_params_with_a_secret_are_refused(kinds, runner, rt):
    kinds.register_kind("t.p", lambda ctx, p: None, locks=no_locks)
    with pytest.raises(TypeError):
        runner.submit("t.p", {"s": Secret("x", "v")}, actor="operator")
    assert rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0


def test_failure_has_redacted_error_and_no_traceback_in_log(kinds, runner):
    register_secret_value("topsecret-value")

    def boom(ctx, p):
        raise RuntimeError("bad topsecret-value")

    kinds.register_kind("t.fail", boom, locks=no_locks)
    rec = runner.run_inline("t.fail", {}, actor="system")
    assert rec.status == "failed"
    assert rec.error == "RuntimeError: bad ****"
    assert "Traceback" not in runner.log_path(rec.id).read_text()


@pytest.mark.parametrize("exc", [JobCancelled("x"), OwnershipCancelled("y")])
def test_cancel_exceptions_end_cancelled(kinds, runner, exc):
    def fn(ctx, p):
        raise exc

    kinds.register_kind("t.c", fn, locks=no_locks)
    assert runner.run_inline("t.c", {}, actor="system").status == "cancelled"


def test_cancel_queued_job(kinds, runner):
    kinds.register_kind("t.q", lambda ctx, p: None, locks=no_locks)
    job_id = runner.submit("t.q", {}, actor="operator")  # workers not started
    assert runner.cancel(job_id) is True
    assert runner.get(job_id).status == "cancelled"
    assert runner.cancel(job_id) is False


def test_cancel_running_job_stops_at_next_step(kinds, runner):
    inside, go = threading.Event(), threading.Event()

    def fn(ctx, p):
        ctx.step("one")
        inside.set()
        go.wait(10)
        ctx.step("two")
        ctx.log("not reached")

    kinds.register_kind("t.run", fn, locks=no_locks)
    runner.start()
    job_id = runner.submit("t.run", {}, actor="operator")
    assert inside.wait(10)
    assert runner.cancel(job_id) is True
    go.set()
    assert wait_for(lambda: runner.get(job_id).status == "cancelled")
    assert "not reached" not in runner.log_path(job_id).read_text()


def test_cancel_token_is_set_with_the_flag(kinds, runner):
    seen = []

    def fn(ctx, p):
        ctx.cancel_token.cancel()
        seen.append(ctx.cancel_token.cancelled)
        ctx.step("after")

    kinds.register_kind("t.tok", fn, locks=no_locks)
    assert runner.run_inline("t.tok", {}, actor="system").status == "cancelled"
    assert seen == [True]


def test_waiting_on_a_held_lock_logs_once_and_is_cancellable(kinds, runner, rt):
    kinds.register_kind("t.l", lambda ctx, p: ctx.log("ran"), locks=app_locks)
    runner.start()
    with acquire("app:web", timeout=1, paths=rt.paths):
        holder = {}

        def hold():  # the waiter must be in another thread: locks are per thread
            holder["id"] = runner.submit("t.l", {"app": "web"}, app_id="web", actor="operator")

        hold()
        job_id = holder["id"]
        assert wait_for(lambda: "waiting for lock app:web" in runner.log_path(job_id).read_text()
                        if runner.log_path(job_id).exists() else False)  # fmt: skip
        time.sleep(1.3)  # at least one more poll
        assert runner.log_path(job_id).read_text().count("waiting for lock") == 1
        assert runner.cancel(job_id) is True
        assert wait_for(lambda: runner.get(job_id).status == "cancelled", timeout=5)


def test_a_lock_wait_is_closed_in_the_log_once_the_lock_is_held(kinds, runner, rt):
    kinds.register_kind("t.l", lambda ctx, p: ctx.log("ran"), locks=app_locks)
    runner.start()
    with acquire("app:web", timeout=1, paths=rt.paths):
        job_id = runner.submit("t.l", {"app": "web"}, app_id="web", actor="operator")
        assert wait_for(lambda: runner.log_path(job_id).exists()
                        and "waiting for lock app:web" in runner.log_path(job_id).read_text())  # fmt: skip
        assert runner.runs_here(job_id)
    assert wait_for(lambda: runner.get(job_id).status == "succeeded", timeout=5)
    lines = [ln.split(" ", 1)[1] for ln in runner.read_log(job_id)[0]]
    assert lines.index("waiting for lock app:web") < lines.index("got lock app:web") < lines.index("ran")
    assert wait_for(lambda: not runner.runs_here(job_id))


def test_lock_wait_s_adds_closed_waits_and_an_open_one_up_to_now():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

    def at(minutes):
        return (now + timedelta(minutes=minutes)).isoformat(timespec="seconds").replace("+00:00", "Z")

    lines = [f"{at(-60)} -- start", f"{at(-50)} waiting for lock app:a", f"{at(-30)} got lock app:a",
             f"{at(-20)} waiting for lock app:b", f"{at(-15)} gave up waiting for lock app:b in a shielded step",
             f"{at(-10)} waiting for lock app:c", "garbage line"]  # fmt: skip
    assert jobs.lock_wait_s(lines, now) == (20 + 5 + 10) * 60
    assert jobs.lock_wait_s([f"{at(-5)} ran"], now) == 0
    assert jobs.lock_wait_s(["not-a-time waiting for lock app:a"], now) == 0


def test_different_apps_run_in_parallel_same_app_serially(kinds, runner):
    active, peak, lock = {}, {}, threading.Lock()
    barrier = threading.Barrier(2, timeout=10)

    def parallel(ctx, p):
        barrier.wait()  # both must be inside at once

    def serial(ctx, p):
        with lock:
            active[p["app"]] = active.get(p["app"], 0) + 1
            peak[p["app"]] = max(peak.get(p["app"], 0), active[p["app"]])
        time.sleep(0.2)
        with lock:
            active[p["app"]] -= 1

    kinds.register_kind("t.par", parallel, locks=app_locks)
    kinds.register_kind("t.ser", serial, locks=app_locks)
    runner.start()
    a = runner.submit("t.par", {"app": "a"}, actor="system")
    b = runner.submit("t.par", {"app": "b"}, actor="system")
    assert wait_for(lambda: {runner.get(a).status, runner.get(b).status} == {"succeeded"})
    ids = [runner.submit("t.ser", {"app": "c"}, actor="system") for _ in range(2)]
    assert wait_for(lambda: all(runner.get(i).status == "succeeded" for i in ids))
    assert peak["c"] == 1


def test_single_flight_refuses_a_second_job(kinds, runner):
    kinds.register_kind("t.one", lambda ctx, p: None, locks=no_locks, single_flight=True)
    first = runner.submit("t.one", {}, actor="operator")
    with pytest.raises(JobConflict):
        runner.submit("t.one", {}, actor="operator")
    with pytest.raises(JobConflict):
        runner.run_inline("t.one", {}, actor="operator")
    runner.cancel(first)
    runner.submit("t.one", {}, actor="operator")  # finished jobs do not count


def test_illegal_transitions_are_refused(kinds, runner):
    kinds.register_kind("t.x", lambda ctx, p: None, locks=no_locks)
    job_id = runner.submit("t.x", {}, actor="operator")
    assert runner._set_status(job_id, "interrupted") is True
    for new in ("succeeded", "failed", "running", "cancelled"):
        assert runner._set_status(job_id, new) is False
    assert runner.get(job_id).status == "interrupted"


def test_unknown_kind_bad_actor_and_kind_names(kinds, runner):
    with pytest.raises(ValueError, match="unknown job kind"):
        runner.submit("nope", {}, actor="operator")
    kinds.register_kind("t.a", lambda ctx, p: None, locks=no_locks)
    with pytest.raises(ValueError, match="actor"):
        runner.submit("t.a", {}, actor="root")
    with pytest.raises(ValueError, match="already registered"):
        kinds.register_kind("t.a", lambda ctx, p: None, locks=no_locks)
    with pytest.raises(ValueError, match="invalid job kind"):
        kinds.register_kind("Bad Name", lambda ctx, p: None, locks=no_locks)


def test_events_progress_and_status(kinds, runner):
    events = []

    def fn(ctx, p):
        ctx.progress(10, "ten")
        ctx.progress(20)  # throttled: within a second

    kinds.register_kind("t.ev", fn, locks=no_locks)
    rec = runner.run_inline("t.ev", {}, actor="system", on_event=events.append)
    assert [e.data for e in events if e.type == "progress"] == [{"pct": 10, "note": "ten"}]
    statuses = [e.data["status"] for e in events if e.type == "status"]
    assert statuses == ["succeeded"]  # inline rows are inserted already running
    final = [e for e in events if e.type == "status"][-1]
    assert final.data["emitted"] == [] and runner.get(rec.id).progress == 10


def test_log_event_offsets_match_read_log(kinds, runner):
    events = []
    runner.add_listener(events.append)
    kinds.register_kind("t.off", lambda ctx, p: (ctx.log("a"), ctx.log("bb")), locks=no_locks)
    rec = runner.run_inline("t.off", {}, actor="system")
    assert [e.data["offset"] for e in events if e.type == "log"][-1] == runner.read_log(rec.id)[1]


def test_listener_exception_is_ignored(kinds, runner):
    def bad(event):
        raise RuntimeError("listener")

    runner.add_listener(bad)
    kinds.register_kind("t.ls", lambda ctx, p: ctx.log("x"), locks=no_locks)
    assert runner.run_inline("t.ls", {}, actor="system").status == "succeeded"


def test_nested_out_of_order_lock_fails_the_job(kinds, runner):
    def fn(ctx, p):
        with acquire("network", timeout=1, paths=ctx.runtime.paths):
            pass

    kinds.register_kind("t.ord", fn, locks=app_locks)
    rec = runner.run_inline("t.ord", {"app": "web"}, actor="system")
    assert rec.status == "failed" and "LockOrderError" in rec.error


def test_list_filters_newest_first(kinds, runner):
    kinds.register_kind("t.li", lambda ctx, p: None, locks=no_locks)
    a = runner.run_inline("t.li", {}, app_id="a", actor="system")
    b = runner.run_inline("t.li", {}, app_id="b", actor="system")
    assert [j.id for j in runner.list()] == [b.id, a.id]
    assert [j.id for j in runner.list(app_id="a")] == [a.id]
    assert runner.list(status="failed") == []
    with pytest.raises(KeyError):
        runner.get(999)


def test_stop_interrupts_a_job_that_ignores_cancel(kinds, rt):
    hold, started = threading.Event(), threading.Event()

    def fn(ctx, p):
        started.set()
        hold.wait(10)

    kinds.register_kind("t.stuck", fn, locks=no_locks)
    r = jobs.JobRunner(rt)
    r.start()
    job_id = r.submit("t.stuck", {}, actor="system")
    assert started.wait(10)
    r.stop(timeout=0.3)
    assert r.get(job_id).status == "interrupted"
    hold.set()
    time.sleep(0.3)
    assert r.get(job_id).status == "interrupted"  # the late finish cannot flip it


def test_start_refused_while_another_runner_holds_the_lock(kinds, rt):
    a, b = jobs.JobRunner(rt), jobs.JobRunner(rt)
    a.start()
    try:
        with pytest.raises(RuntimeError, match="already running"):
            b.start()
    finally:
        a.stop(timeout=2)


def test_prune_keeps_newest_and_deletes_old_with_files(rt):
    paths = rt.paths
    conn = rt.db.connection()
    for i in range(1, 6):
        conn.execute(
            "INSERT INTO jobs(id, kind, status, created_at, finished_at, actor, log_path) "
            "VALUES (?, 'x.y', 'succeeded', ?, ?, 'system', ?)",
            (i, "2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z", f"jobs/{i}.log"),
        )
        (paths.jobs / f"{i}.log").write_text("x")
        (paths.jobs / f"{i}.lock").write_text("")
    conn.execute(
        "INSERT INTO jobs(id, kind, status, created_at, actor, log_path) "
        "VALUES (6, 'x.y', 'running', '2020-01-01T00:00:00Z', 'system', 'jobs/6.log')"
    )
    assert prune_job_logs(rt.db, paths, keep_days=30, keep_min=3) == 3
    left = [r[0] for r in conn.execute("SELECT id FROM jobs ORDER BY id")]
    assert left == [4, 5, 6]  # newest three kept; the running row is never pruned
    assert not (paths.jobs / "1.log").exists() and not (paths.jobs / "2.lock").exists()
    assert (paths.jobs / "4.log").exists()
    assert prune_job_logs(rt.db, paths, keep_days=30, keep_min=0) == 2  # 6 is not finished


def test_recent_jobs_are_not_pruned_and_ids_are_not_reused(kinds, runner, rt):
    kinds.register_kind("t.pr", lambda ctx, p: None, locks=no_locks)
    first = runner.run_inline("t.pr", {}, actor="system")
    assert prune_job_logs(rt.db, rt.paths, keep_min=0) == 0
    rt.db.connection().execute("UPDATE jobs SET finished_at = '2020-01-01T00:00:00Z'")
    assert prune_job_logs(rt.db, rt.paths, keep_min=0) == 1
    assert runner.run_inline("t.pr", {}, actor="system").id > first.id


def test_prune_kind_runs_as_a_job(runner, rt):
    rec = runner.run_inline("jobs.prune", {"keep_min": 5}, actor="scheduler")
    assert rec.status == "succeeded"
    assert "pruned 0 jobs" in "\n".join(runner.read_log(rec.id)[0])


# -- WP-327b: an operator lane, a reserved worker, queue stats and worker health -------------------


def test_an_operator_job_runs_while_both_general_workers_wait_on_a_lock(kinds, rt):
    """CORE-5: two background jobs parked on a lock must not hold the only workers an operator click can use."""
    kinds.register_kind("t.block", lambda ctx, p: None, locks=app_locks)
    kinds.register_kind("t.op", lambda ctx, p: None, locks=no_locks)
    r = jobs.JobRunner(rt)  # two general workers plus the reserved one
    r.start()
    try:
        with acquire("app:web", timeout=1, paths=rt.paths):
            a = r.submit("t.block", {"app": "web"}, actor="scheduler")
            b = r.submit("t.block", {"app": "web"}, actor="system")
            assert wait_for(lambda: {r.get(a).status, r.get(b).status} == {"running"})
            op = r.submit("t.op", {}, actor="operator")
            assert wait_for(lambda: r.get(op).status == "succeeded", timeout=5)
    finally:
        r.stop(timeout=5)


def test_a_queued_operator_job_runs_before_an_earlier_scheduler_job(kinds, rt):
    """The high lane is served first; within a lane the order stays FIFO.

    The pool starts first because ``start()`` sweeps (and interrupts) rows queued before it; one worker is
    parked on a gate job so the two queued jobs are both waiting when it is released.
    """
    order = []
    gate = threading.Event()
    kinds.register_kind("t.gate", lambda ctx, p: gate.wait(10), locks=no_locks)
    kinds.register_kind("t.order", lambda ctx, p: order.append(p["who"]), locks=no_locks)
    r = jobs.JobRunner(rt, workers=1, reserved=0)
    r.start()
    try:
        running = r.submit("t.gate", {}, actor="operator")
        assert wait_for(lambda: r.get(running).status == "running")
        low = r.submit("t.order", {"who": "scheduler"}, actor="scheduler")
        high = r.submit("t.order", {"who": "operator"}, actor="operator")
        assert r.queue_stats()["queued"] == 2
        gate.set()  # the earlier scheduler job is queued first, the operator one after it
        assert wait_for(lambda: r.get(high).status == "succeeded")
        assert wait_for(lambda: r.get(low).status == "succeeded")
        assert order == ["operator", "scheduler"]
    finally:
        gate.set()
        r.stop(timeout=5)


def test_queue_stats_counts_from_sql_and_reports_the_oldest_age(runner, rt):
    assert runner.queue_stats() == {"queued": 0, "running": 0, "oldest_queued_age_s": None}
    conn = rt.db.connection()
    now = datetime.now(UTC)
    old = (now - timedelta(seconds=100)).isoformat(timespec="seconds").replace("+00:00", "Z")
    conn.execute(
        "INSERT INTO jobs(kind, status, created_at, actor, log_path) VALUES ('x.y','queued',?,'scheduler','')",
        (old,),
    )
    stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    conn.execute(
        "INSERT INTO jobs(kind, status, created_at, started_at, actor, log_path) "
        "VALUES ('x.y','running',?,?,'system','')",
        (stamp, stamp),
    )
    stats = runner.queue_stats()
    assert stats["queued"] == 1 and stats["running"] == 1
    assert isinstance(stats["oldest_queued_age_s"], int)
    assert 99 <= stats["oldest_queued_age_s"] <= 102


def test_lane_choice_does_not_change_which_activity_rows_are_written(kinds, runner, rt):
    """The self-rollback invariant is tied to ``actor == "scheduler"``, not to the lane."""
    kinds.register_kind("t.quiet", lambda ctx, p: None, locks=no_locks, quiet=True)
    runner.start()
    try:
        s = runner.submit("t.quiet", {}, actor="scheduler")
        assert wait_for(lambda: runner.get(s).status == "succeeded")
        y = runner.submit("t.quiet", {}, actor="system")
        assert wait_for(lambda: runner.get(y).status == "succeeded")
        o = runner.submit("t.quiet", {}, actor="operator")
        assert wait_for(lambda: runner.get(o).status == "succeeded")
    finally:
        runner.stop(timeout=5)

    def acts(job_id):
        return sorted(r.action for r in activity.list_recent(rt.db) if r.detail.get("job_id") == job_id)

    assert acts(s) == []  # a succeeded scheduler run of a quiet kind stays silent
    assert acts(y) == ["job.t.quiet.end", "job.t.quiet.start"]  # a system job writes both
    assert acts(o) == ["job.t.quiet.end", "job.t.quiet.start"]  # and so does an operator job


def test_single_flight_refuses_a_second_job_across_lanes(kinds, runner):
    kinds.register_kind("t.sf", lambda ctx, p: None, locks=no_locks, single_flight=True)
    first = runner.submit("t.sf", {}, actor="operator")
    with pytest.raises(JobConflict):
        runner.submit("t.sf", {}, actor="scheduler")
    runner.cancel(first)


def test_a_queued_job_in_either_lane_is_cancelled_and_skipped(kinds, runner):
    ran = []
    kinds.register_kind("t.cq", lambda ctx, p: ran.append(p), locks=no_locks)
    low = runner.submit("t.cq", {"lane": "low"}, actor="scheduler")
    high = runner.submit("t.cq", {"lane": "high"}, actor="operator")
    assert runner.cancel(low) is True and runner.cancel(high) is True
    runner.start()
    try:
        time.sleep(0.3)  # the workers pop the stale ids and skip them
    finally:
        runner.stop(timeout=5)
    assert ran == []
    assert runner.get(low).status == "cancelled" and runner.get(high).status == "cancelled"


def test_stop_drains_both_lanes_and_start_works_again(kinds, rt):
    release = threading.Event()
    entered = []  # a job that is cancelled before its body starts ends ``cancelled``, not ``interrupted``

    def stuck(ctx, p):
        entered.append(ctx.job_id)
        release.wait(10)

    kinds.register_kind("t.stuck", stuck, locks=no_locks)
    r = jobs.JobRunner(rt)
    r.start()
    assert len(r._threads) == 3 and r.workers_alive()
    # High-lane jobs only: a general worker may take the high job before the reserved one wakes, so mixing lanes
    # can leave a low job queued behind two busy generals (the reserved worker never takes low). Three highs
    # occupy all three workers deterministically; the two queued jobs below cover both lanes.
    busy = [r.submit("t.stuck", {}, actor="operator") for _ in range(3)]
    assert wait_for(lambda: r.queue_stats()["running"] == 3)
    assert wait_for(lambda: len(r._running) == 3)  # WP-350: 'running' in the DB is not 'registered' yet
    assert wait_for(lambda: len(entered) == 3)  # ... and registered is not 'inside its body' yet
    queued = [r.submit("t.stuck", {}, actor="scheduler"), r.submit("t.stuck", {}, actor="operator")]
    assert wait_for(lambda: r.queue_stats()["queued"] == 2)
    r.stop(timeout=0.3)
    assert [r.get(i).status for i in busy + queued] == ["interrupted"] * 5
    assert not r.workers_alive()
    r.stop(timeout=0.1)  # calling it twice is harmless
    release.set()
    time.sleep(0.2)
    r.start()  # ``_closing`` was reset
    try:
        assert r.workers_alive() and len(r._threads) == 3
    finally:
        r.stop(timeout=2)


def test_stop_interrupts_a_job_flipped_to_running_but_not_yet_registered(kinds, rt, monkeypatch):
    """WP-350: stop() between the running flip and the context registration must still interrupt the job."""
    ran = threading.Event()
    kinds.register_kind("t.race", lambda ctx, p: ran.set(), locks=no_locks)
    r = jobs.JobRunner(rt, workers=1, reserved=0)
    flipped, proceed = threading.Event(), threading.Event()
    orig = r._set_status

    def hooked(job_id, status, **kw):
        ok = orig(job_id, status, **kw)
        if status == "running":
            flipped.set()
            proceed.wait(10)  # the worker is parked between the flip and the registration
        return ok

    monkeypatch.setattr(r, "_set_status", hooked)
    r.start()
    workers = list(r._threads)
    try:
        job = r.submit("t.race", {}, actor="operator")
        assert flipped.wait(10)
        r.stop(timeout=0.3)
        assert r.get(job).status == "interrupted"
    finally:
        proceed.set()
        for t in workers:  # the parked worker must finish before the fixture closes the database
            t.join(10)
        r.stop(timeout=2)
    assert not ran.is_set()  # the cancelled token stops the job before its body
    assert r.get(job).status == "interrupted"


def test_cancel_reaches_a_job_flipped_to_running_but_not_yet_registered(kinds, rt, monkeypatch):
    """WP-350 audit F: cancel() in the start window must cancel the token held in ``_starting``."""
    ran = threading.Event()
    kinds.register_kind("t.cancelrace", lambda ctx, p: ran.set(), locks=no_locks)
    r = jobs.JobRunner(rt, workers=1, reserved=0)
    flipped, proceed = threading.Event(), threading.Event()
    orig = r._set_status

    def hooked(job_id, status, **kw):
        ok = orig(job_id, status, **kw)
        if status == "running":
            flipped.set()
            proceed.wait(10)
        return ok

    monkeypatch.setattr(r, "_set_status", hooked)
    r.start()
    workers = list(r._threads)
    try:
        job = r.submit("t.cancelrace", {}, actor="operator")
        assert flipped.wait(10)
        assert job not in r._running  # not registered yet: only ``_starting`` holds the token
        assert r.cancel(job) is True
    finally:
        proceed.set()
        for t in workers:
            t.join(10)
        r.stop(timeout=2)
    assert not ran.is_set()  # the cancelled token stops the job before its body
    assert r.get(job).status == "cancelled"


def test_a_started_runner_has_workers_and_reserved_threads_and_dies_with_one(kinds, rt):
    r = jobs.JobRunner(rt, workers=2, reserved=1)
    assert not r.workers_alive()  # before start
    r.start()
    try:
        assert len(r._threads) == 3 and r.workers_alive()
        dead = threading.Thread(target=lambda: None)
        dead.start()
        dead.join()
        r._threads.append(dead)  # one worker dead: the pool is no longer healthy
        assert not r.workers_alive()
    finally:
        r.stop(timeout=2)
