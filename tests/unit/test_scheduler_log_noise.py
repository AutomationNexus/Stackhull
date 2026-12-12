"""The scheduler no longer floods the append-only activity log."""

from __future__ import annotations

import functools
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _jobs_helpers import no_locks
from _lifecycle_helpers import StubCtx, serve

from stackhull.certs import adguard_dot
from stackhull.core import activity, jobs
from stackhull.core.jobs import QUIET_KEEP_DAYS, JobRunner, prune_job_logs
from stackhull.core.mountinfo import MountIdentity, MountRequirement
from stackhull.lifecycle import login_guard, login_policy, net_grants, records, startup
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import HOLDS_FILE
from stackhull.updates import selfrollback


def job_rows(rt, kind):
    return [r for r in activity.list_recent(rt.db, 500) if r.action.startswith(f"job.{kind}.")]


def boom(ctx, params):
    raise RuntimeError("nope")


# -- 1. the net.grant_expire schedule submits only when a grant is due ------------------------------------------


class FakeScheduler:
    def __init__(self):
        self.actions = {}

    def register(self, name, trigger, action):
        self.actions[name] = action


class FakeRunner:
    def __init__(self):
        self.submitted = []

    def submit(self, kind, params, *, app_id=None, actor):
        self.submitted.append((kind, actor))
        return len(self.submitted)


def sched_action(module, rt_db):
    sched = FakeScheduler()
    module.register_schedule(sched)
    rt = SimpleNamespace(db=rt_db, runner=FakeRunner())
    return sched.actions[module.KIND], rt


def add_grant(rt, expires_at, revoked_at=None):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO net_grants(tool, app, network, expires_at, created_at, actor, revoked_at) "
                     "VALUES ('t','a','cs-x',?,?,'operator',?)", (expires_at, "2026-01-01T00:00:00Z", revoked_at))


def test_grant_expire_is_not_submitted_while_nothing_is_due(rt):
    action, host = sched_action(net_grants, rt.db)
    assert action(host) is None
    add_grant(rt, "2999-01-01T00:00:00Z")  # active, not due
    add_grant(rt, "2020-01-01T00:00:00Z", revoked_at="2020-01-01T00:00:00Z")  # expired but already stamped
    assert action(host) is None
    assert host.runner.submitted == []


def test_grant_expire_is_submitted_when_a_grant_is_due(rt):
    action, host = sched_action(net_grants, rt.db)
    add_grant(rt, "2020-01-01T00:00:00Z")
    assert action(host) == 1
    assert host.runner.submitted == [("net.grant_expire", "scheduler")]


def test_a_precheck_that_raises_still_submits(rt, monkeypatch):
    action, host = sched_action(net_grants, rt.db)
    monkeypatch.setattr(net_grants, "due", lambda rt_: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    assert action(host) == 1
    assert host.runner.submitted == [("net.grant_expire", "scheduler")]


# -- 2. quiet kinds -----------------------------------------------------------------------------------------------


def test_quiet_scheduler_success_writes_no_activity_rows(kinds, runner, rt):
    kinds.register_kind("t.q", lambda ctx, p: ctx.log("x"), locks=no_locks, quiet=True)
    rec = runner.run_inline("t.q", {}, actor="scheduler")
    assert rec.status == "succeeded"
    assert job_rows(rt, "t.q") == []


def test_quiet_scheduler_failure_writes_start_and_end(kinds, runner, rt):
    kinds.register_kind("t.q", boom, locks=no_locks, quiet=True)
    rec = runner.run_inline("t.q", {}, app_id="web", actor="scheduler")
    assert rec.status == "failed"
    rows = {r.action: r for r in job_rows(rt, "t.q")}
    assert set(rows) == {"job.t.q.start", "job.t.q.end"}
    assert rows["job.t.q.start"].detail == {"job_id": rec.id} and rows["job.t.q.start"].target == "web"
    assert rows["job.t.q.end"].detail == {"job_id": rec.id, "status": "failed"}
    assert all(r.actor == "scheduler" for r in rows.values())


def test_quiet_scheduler_cancel_writes_start_and_end(kinds, runner, rt):
    def cancelled(ctx, params):
        raise jobs.JobCancelled()

    kinds.register_kind("t.q", cancelled, locks=no_locks, quiet=True)
    rec = runner.run_inline("t.q", {}, actor="scheduler")
    assert rec.status == "cancelled"
    assert sorted(r.action for r in job_rows(rt, "t.q")) == ["job.t.q.end", "job.t.q.start"]


@pytest.mark.parametrize("actor", ["operator", "system"])
def test_quiet_kind_run_by_another_actor_keeps_its_rows(kinds, runner, rt, actor):
    kinds.register_kind("t.q", lambda ctx, p: None, locks=no_locks, quiet=True)
    runner.run_inline("t.q", {}, actor=actor)
    assert sorted(r.action for r in job_rows(rt, "t.q")) == ["job.t.q.end", "job.t.q.start"]


def test_a_normal_kind_keeps_its_rows_for_the_scheduler(kinds, runner, rt):
    kinds.register_kind("t.n", lambda ctx, p: None, locks=no_locks)
    runner.run_inline("t.n", {}, actor="scheduler")
    assert sorted(r.action for r in job_rows(rt, "t.n")) == ["job.t.n.end", "job.t.n.start"]


# -- 3. the self-rollback invariant -------------------------------------------------------------------------------


@functools.cache
def real_kinds() -> dict[str, bool]:
    """Return ``{kind: quiet}`` as the shipped code registers it (WP-312b B2).

    A fresh interpreter imports every module that calls ``register_kind``: the ``kinds`` fixture empties
    ``jobs._KINDS``, so the in-process table says nothing about the real registrations.
    """
    script = Path(__file__).with_name("_registered_kinds.py")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    out = subprocess.run([sys.executable, "-X", "utf8", str(script)], capture_output=True, text=True,
                         check=True, env={**env, "PYTHONUTF8": "1"}, timeout=120).stdout  # noqa: S603
    return json.loads(out.strip().splitlines()[-1])


def test_the_expected_kinds_are_registered():
    reg = real_kinds()
    expected = {"mounts.reconcile", "net.grant_expire", "jobs.prune", "net.segment", "net.stack_reconcile",
                "auth.login_guard", "auth.login_policy", "adguard.dot_reconcile", "system.self_update"}
    assert expected <= set(reg), expected - set(reg)
    assert len(reg) > 40  # the whole table, not only the modules this file happens to import


def test_every_quiet_kind_is_in_safe_jobs():
    reg = real_kinds()
    quiet = {k for k, q in reg.items() if q}
    assert quiet == {"mounts.reconcile", "net.grant_expire", "jobs.prune"}
    assert quiet <= selfrollback.SAFE_JOBS
    assert startup.KIND == "mounts.reconcile"


# -- 4. regression guard: conditional and revertible kinds keep their rows ---------------------------------------


def _changes(kind):
    """Return a handler body that does what the kind's safety check looks for (None for the revertible kinds)."""
    if kind == "auth.login_guard":
        return lambda ctx: activity.record(ctx.runtime.db, actor="system", action="app.auth_mode", target="web",
                                           detail={"reason": "login_off"})
    if kind == "auth.login_policy":
        return lambda ctx: activity.record(ctx.runtime.db, actor="system", action="app.auth_mode", target="web",
                                           detail={"reason": "own login verified"})
    if kind == "adguard.dot_reconcile":
        return lambda ctx: activity.record(ctx.runtime.db, actor="system", action="adguard.dot.enabled")
    return lambda ctx: None


@pytest.mark.parametrize("kind", ["net.stack_reconcile", "net.segment", "auth.login_guard", "auth.login_policy",
                                  "adguard.dot_reconcile"])
def test_unsafe_kinds_keep_their_rows_after_scheduler_runs(kinds, runner, rt, kind):
    quiet = real_kinds()[kind]  # the real flag (WP-312b B3), not the default
    assert quiet is False
    body = _changes(kind)
    kinds.register_kind(kind, lambda ctx, p: body(ctx), locks=no_locks, quiet=quiet)
    runner.run_inline(kind, {}, actor="scheduler")
    assert sorted(r.action for r in job_rows(rt, kind)) == [f"job.{kind}.end", f"job.{kind}.start"]
    assert kind not in selfrollback.SAFE_JOBS
    assert kind in selfrollback.CONDITIONALLY_SAFE or kind in selfrollback.REVERTIBLE
    got = selfrollback.unsafe_kinds(rt.db.connection(), "2000-01-01T00:00:00Z")
    assert kind in [g.split(" ")[0] for g in got]


def test_unsafe_kinds_reports_a_conditional_kind_that_changed_something(kinds, runner, rt):
    def guard(ctx, params):
        activity.record(ctx.runtime.db, actor="system", action="app.auth_mode", target="web",
                        detail={"from": "app", "to": "sso", "reason": "login_off"})

    kinds.register_kind("auth.login_guard", guard, locks=no_locks)
    runner.run_inline("auth.login_guard", {}, actor="scheduler")
    got = selfrollback.unsafe_kinds(rt.db.connection(), "2000-01-01T00:00:00Z")
    assert [g.split(" ")[0] for g in got] == ["auth.login_guard"]


def test_real_unsafe_kinds_are_never_quiet():
    reg = real_kinds()
    for k in (*selfrollback.REVERTIBLE, *selfrollback.CONDITIONALLY_SAFE):
        assert k in reg and not reg[k], k


# -- 5. migration ---------------------------------------------------------------------------------------------


def plan(conn, sql, *args):
    return " | ".join(str(r[3]) for r in conn.execute("EXPLAIN QUERY PLAN " + sql, args))


def test_activity_indexes_serve_the_real_queries(rt):
    conn = rt.db.connection()
    names = {r[1] for r in conn.execute("PRAGMA index_list(activity)")}
    assert {"idx_activity_ts_action", "idx_activity_action_id", "idx_activity_target_action",
            "idx_activity_actor_id"} <= names
    p = plan(conn, selfrollback.RAN_SQL, "2026-01-01")
    assert "idx_activity_ts_action" in p and "SCAN activity" not in p, p
    p = plan(conn, "SELECT id FROM activity WHERE action = ? ORDER BY id DESC LIMIT 1", "x")
    assert "USING" in p and "idx_activity_action_id" in p and "SCAN activity" not in p, p
    p = plan(conn, "SELECT id FROM activity WHERE actor = ? ORDER BY id DESC LIMIT 5", "scheduler")
    assert "idx_activity_actor_id" in p and "SCAN activity" not in p, p
    p = plan(conn, "SELECT id FROM activity WHERE target = ? AND action = ? ORDER BY id DESC LIMIT 1", "a", "b")
    assert "idx_activity_target_action" in p and "SCAN activity" not in p, p


def test_migration_applies_on_a_1_7_2_database_and_keeps_the_triggers(tmp_path):
    from stackhull.core.db import Database

    db = Database(tmp_path / "old.db")
    try:
        applied = db.migrate()
        assert applied[-1] >= 2130
        conn = db.connection()
        conn.execute("DROP INDEX idx_activity_ts_action")  # a 1.7.2 database has none of them
        conn.execute("DELETE FROM schema_version WHERE version = 2130")
        for n in ("idx_activity_action_id", "idx_activity_target_action", "idx_activity_actor_id"):
            conn.execute(f"DROP INDEX {n}")
        assert db.migrate() == [2130]
        assert db.migrate() == []
        names = {r[1] for r in conn.execute("PRAGMA index_list(activity)")}
        assert "idx_activity_ts_action" in names
        trig = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert {"activity_no_update", "activity_no_delete"} <= trig
    finally:
        db.close()


# -- 6. retention ---------------------------------------------------------------------------------------------


def put_job(rt, jid, kind, status, finished):
    rt.db.connection().execute(
        "INSERT INTO jobs(id, kind, status, created_at, finished_at, actor, log_path) VALUES (?,?,?,?,?,'scheduler',?)",
        (jid, kind, status, finished, finished, f"jobs/{jid}.log"))
    (rt.paths.jobs / f"{jid}.log").write_text("x")


def test_prune_keeps_succeeded_quiet_jobs_one_day(kinds, rt):
    kinds.register_kind("t.q", lambda c, p: None, locks=no_locks, quiet=True)
    kinds.register_kind("t.n", lambda c, p: None, locks=no_locks)
    old = "2020-01-01T00:00:00Z"
    put_job(rt, 1, "t.q", "succeeded", old)
    put_job(rt, 2, "t.q", "failed", old)
    put_job(rt, 3, "t.n", "succeeded", old)
    from datetime import UTC, datetime
    now = datetime(2020, 1, 3, tzinfo=UTC)  # two days later: past the quiet window, inside the 30 days
    assert prune_job_logs(rt.db, rt.paths, keep_days=30, keep_min=0, now=now) == 1
    left = [r[0] for r in rt.db.connection().execute("SELECT id FROM jobs ORDER BY id")]
    assert left == [2, 3]
    assert not (rt.paths.jobs / "1.log").exists() and (rt.paths.jobs / "2.log").exists()


def test_prune_still_keeps_the_newest_quiet_rows(kinds, rt):
    kinds.register_kind("t.q", lambda c, p: None, locks=no_locks, quiet=True)
    put_job(rt, 1, "t.q", "succeeded", "2020-01-01T00:00:00Z")
    assert prune_job_logs(rt.db, rt.paths, keep_min=5) == 0


# -- 7. exclude_actor -------------------------------------------------------------------------------------------


def test_list_recent_exclude_actor(rt):
    for actor, action in (("operator", "a.one"), ("scheduler", "a.two"), ("system", "a.three"),
                          ("scheduler", "b.four")):
        activity.record(rt.db, actor=actor, action=action)
    got = activity.list_recent(rt.db, 50, exclude_actor=["scheduler", "system"])
    assert [r.action for r in got] == ["a.one"]
    got = activity.list_recent(rt.db, 50, exclude_actor=["scheduler"], action="a.*")
    assert sorted(r.action for r in got) == ["a.one", "a.three"]
    assert len(activity.list_recent(rt.db, 50, exclude_actor=[])) == 4


# -- 8. CORE-8 --------------------------------------------------------------------------------------------------


def test_context_creation_failure_marks_the_job_failed_and_releases_the_lock(kinds, runner, rt, monkeypatch):
    kinds.register_kind("t.c8", lambda ctx, p: None, locks=no_locks)

    def no_space(path):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(jobs, "_open_log", no_space)
    rec = runner.run_inline("t.c8", {}, actor="operator")
    assert rec.status == "failed" and "OSError" in (rec.error or "")
    lock = rt.paths.jobs / f"{rec.id}.lock"
    fd = os.open(lock, os.O_RDWR)  # the kernel lock is free again: taking it succeeds
    try:
        assert jobs._try_lock(fd)
    finally:
        os.close(fd)
    assert rec.id not in runner._running
    assert sorted(r.action for r in job_rows(rt, "t.c8")) == ["job.t.c8.end", "job.t.c8.start"]


# -- prechecks of the 15-minute kinds ---------------------------------------------------------------------------


class BrokenDb:
    def connection(self):
        raise sqlite3.OperationalError("locked")


@pytest.mark.parametrize("module", [login_guard, login_policy, adguard_dot])
def test_idle_prechecks_skip(rt, module):
    action, host = sched_action(module, rt.db)
    host.registry = SimpleNamespace(get=lambda i: (_ for _ in ()).throw(KeyError(i)))
    assert action(host) is None  # nothing installed: provably a no-op
    assert host.runner.submitted == []


@pytest.mark.parametrize("module", [login_guard, login_policy, adguard_dot])
def test_failing_prechecks_submit(rt, module):
    action, host = sched_action(module, BrokenDb())
    assert action(host) == 1
    assert host.runner.submitted == [(module.KIND, "scheduler")]


def test_login_guard_runs_when_an_app_is_in_app_mode(rt):
    records.upsert_app(rt.db, "web", options={}, exposure="lan", auth_mode="app")
    action, host = sched_action(login_guard, rt.db)
    assert action(host) is None  # upsert alone does not mark it installed
    rt.db.connection().execute("UPDATE apps SET installed = 1 WHERE id = 'web'")
    assert action(host) == 1


# -- WP-312b part B ---------------------------------------------------------------------------------------------


def acted(ctx, params):
    ctx.mark_acted()
    ctx.log("held web")


def test_a_quiet_run_that_acted_keeps_its_rows_and_its_job(kinds, runner, rt):
    kinds.register_kind("t.q", acted, locks=no_locks, quiet=True)
    rec = runner.run_inline("t.q", {}, actor="scheduler")
    assert rec.status == "succeeded"
    rows = job_rows(rt, "t.q")
    assert sorted(r.action for r in rows) == ["job.t.q.end", "job.t.q.start"]
    start = next(r for r in rows if r.action.endswith(".start"))
    end = next(r for r in rows if r.action.endswith(".end"))
    assert start.id < end.id and start.ts <= end.ts
    assert start.ts == runner.get(rec.id).started_at  # the real start time, not the time it was written
    # a quiet run that only looked: nothing
    kinds.register_kind("t.idle", lambda ctx, p: ctx.log("x"), locks=no_locks, quiet=True)
    runner.run_inline("t.idle", {}, actor="scheduler")
    assert job_rows(rt, "t.idle") == []


def test_an_acted_quiet_job_is_kept_and_an_idle_one_is_pruned(kinds, runner, rt):
    from datetime import UTC, datetime, timedelta
    kinds.register_kind("t.q", lambda ctx, p: ctx.mark_acted() if p.get("act") else None, locks=no_locks, quiet=True)
    a = runner.run_inline("t.q", {"act": True}, actor="scheduler")
    i = runner.run_inline("t.q", {}, actor="scheduler")
    assert a.status == i.status == "succeeded"
    now = datetime.now(UTC) + timedelta(days=2)  # past QUIET_KEEP_DAYS, inside the normal retention
    prune_job_logs(rt.db, rt.paths, keep_days=30, keep_min=0, now=now)
    left = {r[0] for r in rt.db.connection().execute("SELECT id FROM jobs")}
    assert a.id in left and i.id not in left
    assert (rt.paths.jobs / f"{a.id}.log").exists() and not (rt.paths.jobs / f"{i.id}.log").exists()
    later = datetime.now(UTC) + timedelta(days=40)  # the normal retention still applies to it
    prune_job_logs(rt.db, rt.paths, keep_days=30, keep_min=0, now=later)
    assert a.id not in {r[0] for r in rt.db.connection().execute("SELECT id FROM jobs")}


def test_a_failing_start_row_leaves_no_lock_and_no_running_row(kinds, runner, rt, monkeypatch):
    kinds.register_kind("t.b4", lambda ctx, p: None, locks=no_locks)
    real = activity.record

    def broken(db, *, actor, action, **kw):
        if action.endswith(".start"):
            raise sqlite3.OperationalError("database is locked")
        return real(db, actor=actor, action=action, **kw)

    monkeypatch.setattr(activity, "record", broken)
    rec = runner.run_inline("t.b4", {}, actor="operator")
    assert rec.status == "failed" and "locked" in (rec.error or "")
    assert rec.id not in runner._running
    lines, _off = runner.read_log(rec.id)
    assert any("failed:" in line for line in lines)  # the job log says why
    fd = os.open(rt.paths.jobs / f"{rec.id}.lock", os.O_RDWR)
    try:
        assert jobs._try_lock(fd)
    finally:
        os.close(fd)
    # the failed run is still traceable: the start row it could not write first is appended late, then the end row
    assert sorted(r.action for r in job_rows(rt, "t.b4")) == ["job.t.b4.end", "job.t.b4.start"]


def test_the_log_fd_is_closed_when_fstat_fails(kinds, runner, rt, monkeypatch):
    kinds.register_kind("t.b5", lambda ctx, p: None, locks=no_locks)
    opened, closed = [], []
    real_open, real_close = jobs._open_log, os.close

    def spy_open(path):
        fd = real_open(path)
        opened.append(fd)
        return fd

    def spy_close(fd):
        closed.append(fd)
        return real_close(fd)

    real_fstat = os.fstat

    def bad_fstat(fd):
        if fd in opened:  # only the job's own descriptor: pytest's fd capture calls os.fstat itself on Linux
            raise OSError(5, "I/O error")
        return real_fstat(fd)

    monkeypatch.setattr(jobs, "_open_log", spy_open)
    monkeypatch.setattr(jobs.os, "fstat", bad_fstat)
    monkeypatch.setattr(jobs.os, "close", spy_close)
    rec = runner.run_inline("t.b5", {}, actor="operator")
    assert rec.status == "failed"
    assert opened and set(opened) <= set(closed)


def test_the_quiet_retention_probe_uses_the_ts_action_index(kinds, rt):
    """WP-312b: the retention probe is bounded to the job's window, never a scan of the whole activity table."""
    kinds.register_kind("t.q", lambda c, p: None, locks=no_locks, quiet=True)
    quiet = sorted(k for k, s in jobs._KINDS.items() if s.quiet)
    assert quiet
    text = plan(rt.db.connection(), jobs._prune_sql(quiet),
                "2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z", *quiet, 0)
    assert "SCAN activity" not in text
    assert "idx_activity_ts_action" in text


# -- WP-312b: the real ``mounts.reconcile`` consumer of ``mark_acted`` -------------------------------------------

ROOT_ONLY = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
DATA_MOUNTED = ROOT_ONLY + "36 35 0:32 / /srv/cs/data rw shared:3 - nfs4 srv.example.com:/export rw\n"
DATA_MOUNT = [{"kind": "data", "target": "/data"}]


class MountHost:
    """The runtime's host seam serving one synthetic mount table."""

    def __init__(self, text):
        self.text = text

    def run(self, argv):
        return None

    def read_text(self, path):
        return self.text if path == "/proc/self/mountinfo" else None


def mounted():
    return MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4"))


@pytest.fixture
def mount_server():
    """One HTTP server for the fixture app's health probe (the install starts it)."""
    srv, port = serve()
    yield SimpleNamespace(srv=srv, port=port)
    srv.shutdown()


def install_web(life, port):
    """Install ``web`` bound to a declared data_root, with its containers running."""
    rt = life.build(web={"port": port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": mounted()})
    rt.host = MountHost(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    return rt


def run_sweep(rt):
    runner = JobRunner(rt)
    try:
        return runner.run_inline("mounts.reconcile", {}, actor="scheduler")
    finally:
        runner.stop(timeout=5)


def holds(rt):
    path = rt.paths.root / HOLDS_FILE
    return json.loads(path.read_text(encoding="utf-8"))["held"] if path.exists() else {}


def two_days_later():
    from datetime import UTC, datetime, timedelta
    return datetime.now(UTC) + timedelta(days=QUIET_KEEP_DAYS + 1)


def test_a_sweep_that_holds_a_container_keeps_its_rows_and_its_job(life, mount_server):
    rt = install_web(life, mount_server.port)
    rt.host = MountHost(ROOT_ONLY)  # the declared data_root is gone: the running web is held
    rec = run_sweep(rt)
    assert rec.status == "succeeded" and set(holds(rt)) == {"cs-web"}
    assert sorted(r.action for r in job_rows(rt, "mounts.reconcile")) == [
        "job.mounts.reconcile.end", "job.mounts.reconcile.start"]
    prune_job_logs(rt.db, rt.paths, keep_days=30, keep_min=0, now=two_days_later())
    assert rt.db.connection().execute("SELECT 1 FROM jobs WHERE id = ?", (rec.id,)).fetchone()
    assert (rt.paths.jobs / f"{rec.id}.log").exists()


def test_a_failed_start_attempt_also_counts_as_acted(life, mount_server, monkeypatch):
    from stackhull.lifecycle.health import HealthGateFailed

    rt = install_web(life, mount_server.port)
    rt.docker.stop_container("cs-web")  # a crash the sweep should recover

    def refuse(ctx, app_id):
        raise HealthGateFailed("web: health gate failed (test)")

    monkeypatch.setattr(startup, "start_app", refuse)
    rec = run_sweep(rt)
    assert rec.status == "succeeded"  # one app's failure is a refusal, not the sweep's
    assert sorted(r.action for r in job_rows(rt, "mounts.reconcile")) == [
        "job.mounts.reconcile.end", "job.mounts.reconcile.start"]


def test_a_sweep_with_nothing_to_do_is_silent_and_pruned(life, mount_server):
    rt = install_web(life, mount_server.port)  # the container is up and its mount verified
    rec = run_sweep(rt)
    assert rec.status == "succeeded" and not holds(rt)
    assert job_rows(rt, "mounts.reconcile") == []
    prune_job_logs(rt.db, rt.paths, keep_days=30, keep_min=0, now=two_days_later())
    assert rt.db.connection().execute("SELECT 1 FROM jobs WHERE id = ?", (rec.id,)).fetchone() is None
    assert not (rt.paths.jobs / f"{rec.id}.log").exists()


# -- a grant-expiry run that expired a grant keeps its activity rows --------------------------------------


def test_an_acting_grant_expiry_run_marks_itself_acted(rt, monkeypatch):
    ctx = StubCtx(rt)
    # _job calls expire(ctx.runtime, ctx) (WP-321 / R2 added the ctx argument), so the stub takes it too.
    monkeypatch.setattr(net_grants, "expire", lambda runtime, ctx=None: [{"tool": "t"}])
    net_grants._job(ctx, {})
    assert ctx.acted is True


def test_a_grant_expiry_run_that_expired_nothing_stays_quiet(rt, monkeypatch):
    ctx = StubCtx(rt)
    monkeypatch.setattr(net_grants, "expire", lambda runtime, ctx=None: [])
    net_grants._job(ctx, {})
    assert ctx.acted is False


def test_a_due_grant_run_writes_start_and_end_rows(kinds, runner, rt, monkeypatch):
    monkeypatch.setattr(net_grants, "expire", lambda runtime, ctx=None: [{"tool": "t"}])
    kinds.register_kind("net.grant_expire", net_grants._job, locks=no_locks, quiet=True)
    rec = runner.run_inline("net.grant_expire", {}, actor="scheduler")
    # The run must reach the acted path, not fail before it: a failed quiet run writes the same
    # two rows (WP-312b), so without the status check this test would pass vacuously. A quiet
    # run that neither acted nor failed writes none (test_quiet_scheduler_success_writes_no_activity_rows).
    assert rec.status == "succeeded"
    rows = {r.action: r for r in job_rows(rt, "net.grant_expire")}
    assert sorted(rows) == ["job.net.grant_expire.end", "job.net.grant_expire.start"]
    assert rows["job.net.grant_expire.start"].detail == {"job_id": rec.id}
    assert rows["job.net.grant_expire.end"].detail == {"job_id": rec.id, "status": "succeeded"}
    assert "net.grant_expire" in selfrollback.SAFE_JOBS
