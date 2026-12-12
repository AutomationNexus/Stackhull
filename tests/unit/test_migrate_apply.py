"""The apply driver and step 0 (confirmation, probes, pinned backup, snapshot)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.core.checks import CheckResult
from stackhull.core.db import Database
from stackhull.core.jobs import JobCancelled
from stackhull.migrate import apply as A
from stackhull.migrate.apply import ApplyRefused, Seams, Step, StepError, run_apply
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger, used_report_ids
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.reports import store_report
from stackhull.migrate.steps import s00_preconditions as S0
from stackhull.migrate.steps.s00_preconditions import PHRASE, Refused, confirm

READS = {"list_containers", "inspect_container", "inspect_image", "network_inspect",
         "version", "info", "list_images", "list_networks"}  # fmt: skip
GOOD = {"admin": True, "reauthed": True, "phrase": PHRASE}


class Ctx:
    """A job context stand-in: records logs, steps, progress, lock scopes and a cancel flag."""

    def __init__(self, events=None):
        self.logs, self.steps, self.pct, self.cancelled = [], [], [], False
        self.events = events if events is not None else []

    def log(self, msg):
        self.logs.append(msg)

    def step(self, name):
        self.steps.append(name)

    def progress(self, pct, note=None):
        self.pct.append(pct)

    def check_cancel(self):
        if self.cancelled:
            raise JobCancelled("cancelled")

    @contextmanager
    def locked(self, *names):
        self.events.append(("lock", names))
        yield
        self.events.append(("unlock", names))


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "cs.db")
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def fx(tmp_path):
    return build_v1(tmp_path)


@pytest.fixture
def report(fx, tmp_path):
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    doc = rep.to_dict()
    doc["blockers"] = []
    doc["generated_at"] = datetime.now(UTC).isoformat()
    return doc


@pytest.fixture
def rt(tmp_path, fx, db):
    root = tmp_path / "state"
    root.mkdir()
    return SimpleNamespace(paths=SimpleNamespace(root=root), docker=fx.docker, registry=Registry.load(),
                           db=db, bootstrap=SimpleNamespace(port=8801), host=object())  # fmt: skip


def seams(**kw):
    base = {"probes": lambda env: {"root_squash": (True, "ok"), "hardlink": (True, "ok"), "bridge_host": (True, "ok")},
            "backup": lambda env: "set-1", "free_bytes": lambda p: 1 << 60}  # fmt: skip
    return Seams(**{**base, **kw})


# ------------------------------------------------------------------ confirm


def test_blockers_refused(db, report):
    report["blockers"] = [{"code": "x", "message": "m"}]
    store_report(db, report, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD)
    assert exc.value.code == "blockers"


def test_a_fresh_clean_report_is_returned(db, report):
    store_report(db, report, "cli")
    assert confirm(db, **GOOD)["id"] == report["id"]
    assert confirm(db, **GOOD, report_id=report["id"])["id"] == report["id"]


def test_yes_is_refused_even_with_everything_else_right(db, report):
    store_report(db, report, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD, yes=True)
    assert exc.value.code == "yes_refused"


@pytest.mark.parametrize("who", [{"admin": False, "reauthed": True}, {"admin": True, "reauthed": False},
                                 {"admin": False, "reauthed": False}])  # fmt: skip
def test_auth_needs_a_reauthed_admin_or_the_local_token(db, report, who):
    store_report(db, report, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **{**GOOD, **who})
    assert exc.value.code == "auth"
    assert confirm(db, admin=False, local_token=True, phrase=PHRASE)["id"] == report["id"]


@pytest.mark.parametrize("phrase", [None, "", "migrate", "Migrate StackHull", "finalize migration"])
def test_the_typed_phrase_must_match(db, report, phrase):
    store_report(db, report, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **{**GOOD, "phrase": phrase})
    assert exc.value.code == "phrase"


def test_stale_missing_and_unknown_reports_are_refused(db, report):
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD)
    assert exc.value.code == "no_report"
    report["generated_at"] = (datetime.now(UTC) - timedelta(hours=1, seconds=1)).isoformat()
    store_report(db, report, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD)
    assert exc.value.code == "report_stale"
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD, report_id="nope")
    assert exc.value.code == "no_report"


def test_the_one_hour_edge(db, report):
    store_report(db, report, "cli")
    made = datetime.fromisoformat(report["generated_at"])
    assert confirm(db, **GOOD, now=made + timedelta(minutes=59))["id"] == report["id"]
    with pytest.raises(Refused):
        confirm(db, **GOOD, now=made + timedelta(hours=1))


# ------------------------------------------------------------------ the driver


def fake_steps(log, *, fail=None, cancel=None):
    def mk(sid, pre_lock=False):
        def do(env):
            log.append(("do", sid))
            if fail == sid:
                raise RuntimeError("FAKE-SECRET-do-not-use")
            if cancel == sid:
                env.ctx.cancelled = True

        return Step(sid, f"step {sid}", do, lambda env: log.append(("undo", sid)), pre_lock=pre_lock)

    return [mk("a", True), mk("b"), mk("c")]


def test_steps_run_in_order_and_locks_start_after_the_pre_lock_step(rt, report, monkeypatch):
    log: list = []
    ctx = Ctx(log)
    monkeypatch.setattr(A, "STEPS", fake_steps(log))
    led = run_apply(rt, ctx, report, seams=seams())
    assert log == [("do", "a"), ("lock", ("network", "edge")), ("do", "b"), ("do", "c"), ("unlock", ("network", "edge"))]
    assert led.state == "applied" and led.data["applied_at"]
    assert {s: led.step(s)["state"] for s in "abc"} == {"a": "done", "b": "done", "c": "done"}
    assert ctx.steps == ["a step a", "b step b", "c step c"] and ctx.pct == sorted(ctx.pct)


def test_parts_b_to_d_append_steps_without_changing_the_driver(rt, report, monkeypatch):
    log: list = []
    monkeypatch.setattr(A, "STEPS", [S0.STEP])
    A.register_step(Step("s4", "later part", lambda env: log.append("s4")))
    assert [s.id for s in A.STEPS] == ["s0", "s4"]
    with pytest.raises(ValueError):
        A.register_step(Step("s4", "again", lambda env: None))
    A.register_step(Step("s1", "inserted", lambda env: None), after="s0")
    assert [s.id for s in A.STEPS] == ["s0", "s1", "s4"]


def test_default_steps_start_with_step_0():
    from stackhull.migrate import steps  # noqa: F401

    assert [s.id for s in A.STEPS][0] == "s0" and A.STEPS[0].pre_lock


def test_a_failed_step_undoes_itself_stops_the_run_and_stores_no_message(rt, report, monkeypatch):
    log: list = []
    ctx = Ctx(log)
    monkeypatch.setattr(A, "STEPS", fake_steps(log, fail="b"))
    with pytest.raises(RuntimeError):
        run_apply(rt, ctx, report, seams=seams())
    led = Ledger.newest(rt.paths.root)
    assert led.state == "stopped" and ("undo", "b") in log and ("do", "c") not in log
    assert led.step("a")["state"] == "done" and led.step("b")["state"] == "reverted"
    assert led.step("b")["error"] == "RuntimeError"
    text = (led.run_dir / "ledger.json").read_text("utf-8") + "\n".join(ctx.logs)
    assert "FAKE-SECRET" not in text


def test_a_step_error_stores_its_code(rt, report, monkeypatch):
    def boom(env):
        raise StepError("probe_hardlink", "details with /some/path")

    monkeypatch.setattr(A, "STEPS", [Step("a", "a", boom)])
    with pytest.raises(StepError):
        run_apply(rt, Ctx(), report, seams=seams())
    assert Ledger.newest(rt.paths.root).step("a") == {**Ledger.newest(rt.paths.root).step("a"), "state": "failed", "error": "probe_hardlink"}


def test_resume_skips_done_steps_and_retries_the_failed_one(rt, report, monkeypatch):
    log: list = []
    monkeypatch.setattr(A, "STEPS", fake_steps(log, fail="b"))
    with pytest.raises(RuntimeError):
        run_apply(rt, Ctx(log), report, seams=seams())
    log.clear()
    monkeypatch.setattr(A, "STEPS", fake_steps(log))
    led = run_apply(rt, Ctx(log), report, seams=seams())
    # b already undid itself when it failed (state reverted), so the resume only redoes it
    assert [e for e in log if e[0] in ("do", "undo")] == [("do", "b"), ("do", "c")]
    assert led.state == "applied" and len(list((rt.paths.root / "migration").iterdir())) == 1


def test_a_step_left_running_by_an_interruption_is_undone_then_retried(rt, report, monkeypatch):
    log: list = []
    led = Ledger.create(rt.paths.root, report["id"])
    led.set_step("a", "done")
    led.set_step("b", "running")  # the process died inside b
    monkeypatch.setattr(A, "STEPS", fake_steps(log))
    done = run_apply(rt, Ctx(log), report, seams=seams())
    assert [e for e in log if e[0] in ("do", "undo")] == [("undo", "b"), ("do", "b"), ("do", "c")]
    assert done.run_dir == led.run_dir and done.state == "applied"


def test_cancel_is_honoured_between_steps_and_resumes(rt, report, monkeypatch):
    log: list = []
    ctx = Ctx(log)
    monkeypatch.setattr(A, "STEPS", fake_steps(log, cancel="b"))
    with pytest.raises(JobCancelled):
        run_apply(rt, ctx, report, seams=seams())
    led = Ledger.newest(rt.paths.root)
    assert led.state == "stopped" and led.step("b")["state"] == "done" and ("do", "c") not in log
    assert led.step("c")["state"] == "pending"
    monkeypatch.setattr(A, "STEPS", fake_steps(log))
    assert run_apply(rt, Ctx(log), report, seams=seams()).state == "applied"


def test_a_cancel_inside_a_step_undoes_it(rt, report, monkeypatch):
    def slow(env):
        env.ctx.cancelled = True
        env.ctx.check_cancel()

    log: list = []
    monkeypatch.setattr(A, "STEPS", [Step("a", "a", slow, lambda env: log.append("undone"))])
    with pytest.raises(JobCancelled):
        run_apply(rt, Ctx(), report, seams=seams())
    led = Ledger.newest(rt.paths.root)
    assert log == ["undone"] and led.state == "stopped" and led.step("a")["error"] == "cancelled"


def test_another_report_or_an_applied_run_refuses_a_new_start(rt, report, monkeypatch):
    monkeypatch.setattr(A, "STEPS", fake_steps([]))
    Ledger.create(rt.paths.root, "some-other-report")
    with pytest.raises(ApplyRefused) as exc:
        run_apply(rt, Ctx(), report, seams=seams())
    assert exc.value.code == "run_in_progress"
    other = Ledger.newest(rt.paths.root)
    other.set_state("rolled_back")
    assert run_apply(rt, Ctx(), report, seams=seams()).state == "applied"
    with pytest.raises(ApplyRefused) as exc:
        run_apply(rt, Ctx(), report, seams=seams())
    assert exc.value.code == "already_applied"


# ------------------------------------------------------------------ step 0


@pytest.fixture(autouse=True)
def only_step_0(request, monkeypatch):
    """Steps 1-3 have their own tests; the step 0 tests below run the driver with step 0 alone."""
    if request.node.name.startswith("test_default_steps"):
        return
    monkeypatch.setattr(A, "STEPS", [S0.STEP])


def run_step0(rt, report, **kw):
    ctx = Ctx()
    try:
        run_apply(rt, ctx, report, seams=seams(**kw))
    finally:
        step0.update(ctx=ctx)
    return Ledger.newest(rt.paths.root), ctx


step0: dict = {}


def writes(docker):
    return [c.method for c in docker.calls if c.method not in READS]


def test_step_0_takes_the_backup_then_the_snapshot_and_writes_nothing_to_docker(rt, report, fx):
    order = []
    led, ctx = run_step0(rt, report, backup=lambda env: order.append("backup") or "set-1")
    assert order == ["backup"] and led.state == "applied" and led.step("s0")["state"] == "done"
    assert writes(fx.docker) == []
    assert led.data["facts"]["backup_set"] == "set-1"
    assert led.data["facts"]["probes"] == {"bridge_host": "ok", "hardlink": "ok", "root_squash": "ok"}
    assert (led.run_dir / "v1" / "index.json").is_file() and set(led.data["v1_images"]) == {a["app_id"] for a in report["plan"]["apps"]}
    assert led.data["facts"]["snapshot"]["containers"] > 0


def test_the_backup_is_taken_before_the_first_snapshot_read_of_docker(rt, report, fx):
    seen = {}

    def backup(env):
        seen["calls_at_backup"] = len(fx.docker.calls)
        return "set-1"

    n = len(fx.docker.calls) + 1  # the retired-v1 guard's one list_containers read runs first
    run_step0(rt, report, backup=backup)
    assert seen["calls_at_backup"] == n and len(fx.docker.calls) > n


@pytest.mark.parametrize("bad", ["root_squash", "hardlink", "bridge_host"])
def test_a_failing_write_probe_stops_before_the_backup_and_any_docker_write(rt, report, fx, bad):
    called = []
    probes = {k: (k != bad, "fail" if k == bad else "ok") for k in ("root_squash", "hardlink", "bridge_host")}
    n = len(fx.docker.calls) + 1  # the retired-v1 guard's one list_containers read runs first
    with pytest.raises(StepError) as exc:
        run_step0(rt, report, probes=lambda env: probes, backup=lambda env: called.append(1) or "x")
    led = Ledger.newest(rt.paths.root)
    assert exc.value.code == f"probe_{bad}" and called == [] and writes(fx.docker) == []
    assert len(fx.docker.calls) == n and not (led.run_dir / "v1").exists()
    assert led.state == "stopped" and led.step("s0")["error"] == f"probe_{bad}"
    assert led.data["facts"]["probes"][bad] == "fail"


def test_too_little_disk_stops_before_anything_else(rt, report, fx):
    called = []
    report["snapshot_estimate_bytes"] = 1000
    with pytest.raises(StepError) as exc:
        run_step0(rt, report, free_bytes=lambda p: 1099, probes=lambda env: called.append(1) or {},
                  backup=lambda env: called.append(2) or "x")  # fmt: skip
    assert exc.value.code == "disk_space" and called == []
    led = Ledger.newest(rt.paths.root)
    disk = led.data["facts"]["disk"]  # the snapshot plus both pinned backups, with their headroom
    assert disk["ok"] is False and disk["snapshot_need_bytes"] >= 1100 and disk["checks"][0]["free_bytes"] == 1099
    assert disk["checks"][0]["need_bytes"] >= disk["snapshot_need_bytes"] + disk["backup_need_bytes"]
    assert "free" in str(exc.value) and "backups.target" in str(exc.value)


def test_enough_disk_with_headroom_passes(rt, report):
    report["snapshot_estimate_bytes"] = 1000
    led, _ = run_step0(rt, report, free_bytes=lambda p: 1 << 30)  # the exact boundary: test_migrate_disk_preflight
    assert led.step("s0")["state"] == "done" and led.data["facts"]["disk"]["ok"] is True


def test_the_ledger_and_the_log_hold_no_values(rt, report, fx):
    led, ctx = run_step0(rt, report)
    text = (led.run_dir / "ledger.json").read_text("utf-8") + "\n".join(ctx.logs)
    assert fx.canaries.all and not any(c in text for c in fx.canaries.all)


# ------------------------------------------------------------------ the real probe runner and backup rule


def test_real_probes_map_check_results(rt, report, monkeypatch):
    monkeypatch.setattr(S0, "_candidate", lambda env: object())
    monkeypatch.setattr(S0, "CheckContext", lambda *a: SimpleNamespace(args=a))
    monkeypatch.setattr(S0, "check_root_squash", lambda c: CheckResult("storage.root_squash", "warn", "not root"))
    monkeypatch.setattr(S0, "check_hardlink", lambda c: CheckResult("storage.hardlink", "fail", "EXDEV"))
    monkeypatch.setattr(S0, "check_bridge_host", lambda c: CheckResult("net.bridge_host", "pass", "ok"))
    got = S0.real_probes(SimpleNamespace(rt=rt, plan=report["plan"]))
    assert got == {"root_squash": (True, "warn"), "hardlink": (False, "fail"), "bridge_host": (True, "pass")}


def backup_env(monkeypatch, sets_after_first, sets_after_second):
    """A fake runtime where the first run_backup returns a foreign job's id (a conflict)."""
    state = {"submits": [], "sets": []}

    def fake_run_backup(rt, **kw):
        state["submits"].append(kw)
        state["sets"] = sets_after_first if len(state["submits"]) == 1 else sets_after_second
        return len(state["submits"])

    monkeypatch.setattr(S0, "run_backup", fake_run_backup)
    monkeypatch.setattr(S0, "list_sets", lambda rt: [dict(s) for s in state["sets"]])
    monkeypatch.setattr(S0.time, "sleep", lambda s: None)
    rt = SimpleNamespace(runner=SimpleNamespace(get=lambda jid: SimpleNamespace(status="succeeded")))
    return SimpleNamespace(rt=rt, ctx=Ctx()), state


def test_backup_conflict_waits_then_runs_its_own_pinned_backup(monkeypatch):
    foreign = [{"id": "set-A", "pinned": False, "status": "ok"}]
    mine = [*foreign, {"id": "set-B", "pinned": True, "status": "ok"}]
    env, state = backup_env(monkeypatch, foreign, mine)
    assert S0.backup_pinned(env) == "set-B"
    assert len(state["submits"]) == 2 and all(k["pinned"] and k["label"] == "pre-migration" for k in state["submits"])


def test_backup_taken_first_time_is_used_and_a_partial_set_is_not(monkeypatch):
    env, state = backup_env(monkeypatch, [{"id": "s1", "pinned": True, "status": "ok"}], [])
    assert S0.backup_pinned(env) == "s1" and len(state["submits"]) == 1
    env, state = backup_env(monkeypatch, [{"id": "s1", "pinned": True, "status": "partial"}], [])
    with pytest.raises(StepError) as exc:
        S0.backup_pinned(env)
    assert exc.value.code == "backup_failed" and len(state["submits"]) == 2


# ------------------------------------------------------------------ resuming after the hour


def test_a_stopped_run_resumes_with_its_own_report_after_the_hour(db, report):
    report["generated_at"] = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
    store_report(db, report, "cli")
    assert confirm(db, **GOOD, unfinished=report["id"])["id"] == report["id"]
    assert confirm(db, **GOOD, unfinished=report["id"], report_id=report["id"])["id"] == report["id"]
    with pytest.raises(Refused) as exc:  # starting a run with the same stale report is still refused
        confirm(db, **GOOD)
    assert exc.value.code == "report_stale" and "run the dry-run again" in str(exc.value)


def test_a_resume_uses_the_runs_report_even_after_a_newer_dry_run(db, report):
    report["generated_at"] = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    store_report(db, report, "cli")
    store_report(db, {**report, "id": "newer", "generated_at": datetime.now(UTC).isoformat()}, "cli")
    assert confirm(db, **GOOD, unfinished=report["id"])["id"] == report["id"]


def test_a_new_report_while_a_run_is_unfinished_is_refused_with_what_to_do(db, report):
    store_report(db, report, "cli")
    store_report(db, {**report, "id": "newer"}, "cli")
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD, unfinished=report["id"], report_id="newer")
    assert exc.value.code == "run_in_progress"
    assert "resume it with --apply" in str(exc.value) and "roll back first" in str(exc.value)
    with pytest.raises(Refused) as exc:
        confirm(db, **GOOD, unfinished="gone")
    assert exc.value.code == "no_report" and "roll back first" in str(exc.value)


def test_the_driver_refusal_says_what_to_do(rt, report, monkeypatch):
    monkeypatch.setattr(A, "STEPS", fake_steps([]))
    Ledger.create(rt.paths.root, "some-other-report").set_state("stopped")
    with pytest.raises(ApplyRefused) as exc:
        run_apply(rt, Ctx(), report, seams=seams())
    assert exc.value.code == "run_in_progress" and "resume it with --apply" in str(exc.value)


# ------------------------------------------------------------------ a report starts one run


@pytest.mark.parametrize("state", ["rolled_back", "applied", "finalized"])
def test_a_report_an_earlier_run_used_is_refused_and_a_fresh_dry_run_is_accepted(db, report, state, tmp_path):
    store_report(db, report, "cli")
    Ledger.create(tmp_path / "state", report["id"]).set_state(state)
    used = used_report_ids(tmp_path / "state")
    for kw in ({}, {"report_id": report["id"]}):
        with pytest.raises(Refused) as exc:
            confirm(db, **GOOD, used=used, **kw)
        assert exc.value.code == "report_used" and "run the dry-run again" in str(exc.value)
    store_report(db, {**report, "id": "fresh"}, "cli")  # the dry-run after the rollback
    assert confirm(db, **GOOD, used=used)["id"] == "fresh"


def test_a_resume_uses_its_own_report_although_it_is_used(db, report, tmp_path):
    store_report(db, report, "cli")
    Ledger.create(tmp_path / "state", report["id"]).set_state("stopped")
    used = used_report_ids(tmp_path / "state")
    assert report["id"] in used
    assert confirm(db, **GOOD, used=used, unfinished=report["id"])["id"] == report["id"]


def test_the_driver_refuses_a_used_report_after_a_rollback(rt, report, monkeypatch):
    monkeypatch.setattr(A, "STEPS", fake_steps([]))
    first = run_apply(rt, Ctx(), report, seams=seams())
    first.set_state("rolled_back")
    with pytest.raises(ApplyRefused) as exc:
        run_apply(rt, Ctx(), report, seams=seams())
    assert exc.value.code == "report_used"
    assert Ledger.newest(rt.paths.root).run_dir == first.run_dir  # no new run dir
    led = run_apply(rt, Ctx(), {**report, "id": "fresh"}, seams=seams())
    assert led.state == "applied" and led.run_dir != first.run_dir
