"""``Scheduler.entries()`` and ``Scheduler.run_now()``."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from stackhull.core.jobs import JobConflict
from stackhull.core.scheduler import Daily, Interval, ScheduleDisabled, Scheduler, UnknownSchedule

START = datetime(2026, 6, 1, 12, 0).astimezone()


class Clock:
    def __init__(self, start=START):
        self.t = start

    def now(self):
        return self.t

    def advance(self, **kw):
        self.t = (self.t + timedelta(**kw)).astimezone()
        return self.t


class Store:
    def add_listener(self, fn):
        pass


class Action:
    """A registered action that records each call and queues one ``t.demo`` job as ``scheduler``."""

    def __init__(self, result="job"):
        self.calls, self.result = [], result

    def __call__(self, rt):
        self.calls.append(rt)
        if self.result == "job":
            return rt.runner.submit("t.demo", {}, actor="scheduler")
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def world(rt, runner, kinds):
    """A scheduler on a real database and runner (not started: queued jobs stay live)."""
    kinds.register_kind("t.demo", lambda ctx, p: None, locks=lambda p, r: [])
    rt.runner, rt.store, rt.settings = runner, Store(), SimpleNamespace(on=True)
    clock = Clock()
    s = Scheduler(rt, clock=clock)

    def start():
        """Compute the first runs, then stop the loop thread: the tests call ``run_pending``."""
        s.start()
        s.stop()

    yield SimpleNamespace(rt=rt, s=s, clock=clock, start=start)
    s.stop()


def schedule_rows(rt):
    rows = rt.db.connection().execute("SELECT * FROM activity WHERE action = 'schedule.run' ORDER BY id")
    return [(r["actor"], r["target"], json.loads(r["detail_json"])) for r in rows]


def test_entries_lists_every_schedule_sorted_with_its_trigger_and_never_calls_an_action(world):
    a, b, c = Action(), Action(), Action()
    world.s.register("zeta.tick", Interval(900), a)
    world.s.register("alpha.nightly", Daily("04:15", jitter=600), b)
    world.s.register("mid.off", lambda settings: None, c)
    before = world.s.entries()
    assert [e["name"] for e in before] == ["alpha.nightly", "mid.off", "zeta.tick"]
    assert before[0] == {"name": "alpha.nightly", "enabled": True, "next_run": None, "last_job": None,
                         "live": False, "trigger": {"kind": "daily", "at": "04:15", "jitter": 600}}  # fmt: skip
    assert before[1]["enabled"] is False and before[1]["trigger"] is None
    assert before[2]["trigger"] == {"kind": "interval", "seconds": 900, "jitter": 0}
    world.start()
    after = {e["name"]: e for e in world.s.entries()}
    nxt = world.s.next_runs()
    assert after["zeta.tick"]["next_run"] == (START + timedelta(seconds=900)).isoformat(timespec="seconds")
    assert datetime.fromisoformat(after["alpha.nightly"]["next_run"]).utcoffset() is not None
    assert after["alpha.nightly"]["next_run"] == nxt["alpha.nightly"].isoformat(timespec="seconds")
    assert after["mid.off"]["next_run"] is None
    assert a.calls == b.calls == c.calls == []


def test_entries_report_the_last_job_and_whether_it_is_live(world):
    world.s.register("demo.job", Interval(60), Action())
    job = world.s.run_now("demo.job", "operator")
    (e,) = world.s.entries()
    assert (e["last_job"], e["live"]) == (job, True)
    world.rt.runner.cancel(job)
    (e,) = world.s.entries()
    assert (e["last_job"], e["live"]) == (job, False)


def test_run_now_calls_the_action_unchanged_and_records_the_operator(world):
    action = Action()
    world.s.register("demo.job", Interval(60), action)
    job = world.s.run_now("demo.job", "operator")
    assert action.calls == [world.rt]  # the same call a natural fire makes
    assert world.rt.runner.get(job).actor == "scheduler"  # the action's own actor in the job row
    assert schedule_rows(world.rt) == [("operator", "demo.job", {"job": job})]


def test_the_activity_actor_comes_from_the_caller(world):
    world.s.register("demo.job", Interval(60), Action())
    job = world.s.run_now("demo.job", "system")
    assert schedule_rows(world.rt) == [("system", "demo.job", {"job": job})]


def test_run_now_leaves_the_next_natural_run_unchanged(world):
    world.s.register("demo.tick", Interval(600, jitter=30), Action())
    world.s.register("demo.nightly", Daily("03:30"), Action())
    world.start()
    before = world.s.next_runs()
    world.clock.advance(seconds=200)
    world.s.run_now("demo.tick", "operator")
    world.s.run_now("demo.nightly", "operator")
    assert world.s.next_runs() == before
    assert world.s.run_pending(world.clock.t) == []  # nothing came due because of the run-now


def test_run_now_refuses_while_the_last_job_is_live(world):
    action = Action()
    world.s.register("demo.job", Interval(60), action)
    job = world.s.run_now("demo.job", "operator")
    with pytest.raises(JobConflict, match="still running"):
        world.s.run_now("demo.job", "operator")
    assert len(action.calls) == 1 and len(schedule_rows(world.rt)) == 1
    world.rt.runner.cancel(job)
    assert world.s.run_now("demo.job", "operator") > job


def test_a_natural_fire_skips_while_the_run_now_job_is_live(world):
    action = Action()
    world.s.register("demo.tick", Interval(60), action)
    world.start()
    world.s.run_now("demo.tick", "operator")
    assert world.s.run_pending(world.clock.advance(seconds=60)) == []
    assert len(action.calls) == 1


def test_run_now_refuses_while_the_natural_fire_job_is_live(world):
    action = Action()
    world.s.register("demo.tick", Interval(60), action)
    world.start()
    assert world.s.run_pending(world.clock.advance(seconds=60)) == ["demo.tick"]
    with pytest.raises(JobConflict):
        world.s.run_now("demo.tick", "operator")
    assert len(action.calls) == 1 and schedule_rows(world.rt) == []


def test_a_natural_fire_waits_for_a_run_now_in_flight_then_skips(world):
    entered, release, calls = threading.Event(), threading.Event(), []

    def slow(rt):
        calls.append("run")
        entered.set()
        assert release.wait(5)
        return rt.runner.submit("t.demo", {}, actor="scheduler")

    world.s.register("demo.tick", Interval(60), slow)
    world.start()
    worker = threading.Thread(target=world.s.run_now, args=("demo.tick", "operator"))
    worker.start()
    assert entered.wait(5)
    ran: list[list[str]] = []
    fire = threading.Thread(target=lambda: ran.append(world.s.run_pending(world.clock.advance(seconds=60))))
    fire.start()
    fire.join(0.2)
    assert fire.is_alive()  # blocked on the scheduler lock while the run-now action runs
    release.set()
    worker.join(5)
    fire.join(5)
    assert ran == [[]] and calls == ["run"]


def test_an_unknown_name_is_a_typed_not_found(world):
    with pytest.raises(UnknownSchedule):
        world.s.run_now("no.such", "operator")


def test_a_disabled_schedule_is_refused_from_a_fresh_trigger(world):
    action = Action()
    world.s.register("demo.opt", lambda settings: Interval(60) if settings.on else None, action)
    assert world.s.run_now("demo.opt", "operator") is not None  # before start(): the cached trigger is None
    world.start()
    world.rt.settings.on = False  # switched off; the loop has not re-evaluated yet
    with pytest.raises(ScheduleDisabled, match="^schedule demo.opt is disabled$"):
        world.s.run_now("demo.opt", "operator")
    assert len(action.calls) == 1 and len(schedule_rows(world.rt)) == 1
    assert world.s.entries()[0]["enabled"] is False


def test_an_action_that_queues_nothing_is_a_normal_outcome(world):
    world.s.register("demo.guarded", Daily("05:10"), Action(result=None))
    assert world.s.run_now("demo.guarded", "operator") is None
    assert world.s.entries()[0]["last_job"] is None
    assert schedule_rows(world.rt) == [("operator", "demo.guarded", {"job": None})]


def test_an_action_that_raises_propagates_and_records_nothing(world):
    world.s.register("demo.boom", Interval(60), Action(result=RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        world.s.run_now("demo.boom", "operator")
    assert world.s.entries()[0]["last_job"] is None and schedule_rows(world.rt) == []
