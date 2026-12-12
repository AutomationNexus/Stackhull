"""The in-process scheduler."""

from __future__ import annotations

import logging
import random
import threading
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from stackhull.core.jobs import JobConflict
from stackhull.core.scheduler import Daily, Interval, Scheduler, SystemClock


class Clock:
    """A settable clock; ``now`` is timezone-aware in the host zone like ``SystemClock``."""

    def __init__(self, start: datetime):
        self.t = start

    def now(self):
        return self.t

    def advance(self, **kw):
        self.t = (self.t + timedelta(**kw)).astimezone()
        return self.t


class FakeStore:
    def __init__(self):
        self.listeners = []

    def add_listener(self, fn):
        self.listeners.append(fn)

    def fire(self, group="backups", changed=("schedule",), actor="operator"):
        for fn in self.listeners:
            fn(group, list(changed), actor)


def runtime(**settings):
    jobs = {}
    return SimpleNamespace(
        settings=SimpleNamespace(**settings), store=FakeStore(), jobs=jobs,
        runner=SimpleNamespace(get=lambda i: SimpleNamespace(status=jobs[i])),
    )


def local(*args) -> datetime:
    return datetime(*args).astimezone()


@pytest.fixture
def make():
    """``make(rt, clock)`` returns a started scheduler (the thread sleeps; tests call run_pending)."""
    made = []

    def build(rt=None, clock=None, **kw):
        s = Scheduler(rt or runtime(), clock=clock or Clock(local(2026, 6, 1, 12, 0)), **kw)
        made.append(s)
        return s

    yield build
    for s in made:
        s.stop()


def start(s, name, trigger, action=lambda rt: None):
    s.register(name, trigger, action)
    s.start()


def test_interval_first_run_is_one_interval_after_start(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    ran = []
    start(s, "demo.tick", Interval(60), lambda rt: ran.append(1))
    first = clock.t + timedelta(seconds=60)
    assert s.next_runs()["demo.tick"] == first
    assert s.run_pending(clock.advance(seconds=59)) == [] and ran == []
    assert s.run_pending(clock.advance(seconds=1)) == ["demo.tick"] and ran == [1]
    assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=60)


def test_jitter_stays_within_bounds(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock, rng=random.Random(7))
    start(s, "demo.tick", Interval(100, jitter=30))
    seen = set()
    for _ in range(30):
        due = s.next_runs()["demo.tick"]
        delay = (due - clock.t).total_seconds()
        assert 100 <= delay <= 130
        seen.add(round(delay, 3))
        assert s.run_pending(clock.advance(seconds=delay + 0.01)) == ["demo.tick"]
    assert len(seen) > 5  # actually random


def test_daily_runs_at_the_next_local_occurrence(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    s.register("demo.late", Daily("23:30"), lambda rt: None)
    s.register("demo.early", Daily("04:15"), lambda rt: None)
    s.start()
    runs = s.next_runs()
    assert (runs["demo.late"].day, runs["demo.late"].hour, runs["demo.late"].minute) == (1, 23, 30)
    assert (runs["demo.early"].day, runs["demo.early"].hour, runs["demo.early"].minute) == (2, 4, 15)


def test_daily_rejects_a_bad_time():
    for bad in ("4:15", "24:00", "12:60", "noon"):
        with pytest.raises(ValueError):
            Daily(bad)


def test_callable_trigger_follows_settings_and_none_disables(make):
    rt = runtime(when="03:00")
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)
    ran = []
    start(s, "demo.cfg", lambda st: Daily(st.when) if st.when else None, lambda r: ran.append(1))
    assert s.next_runs()["demo.cfg"].hour == 3

    rt.settings.when = None
    rt.store.fire()  # a settings change re-evaluates
    s.run_pending(clock.t)
    assert s.next_runs()["demo.cfg"] is None
    assert s.run_pending(clock.advance(days=2)) == [] and ran == []

    rt.settings.when = "05:00"
    rt.store.fire()
    s.run_pending(clock.t)
    assert s.next_runs()["demo.cfg"].hour == 5


def test_callable_trigger_is_re_evaluated_every_five_minutes(make):
    rt = runtime(when="03:00")
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)
    start(s, "demo.cfg", lambda st: Daily(st.when))
    s.run_pending(clock.t)
    rt.settings.when = "06:00"  # an out-of-process write: no hook fires
    s.run_pending(clock.advance(seconds=60))
    assert s.next_runs()["demo.cfg"].hour == 3
    s.run_pending(clock.advance(seconds=300))
    assert s.next_runs()["demo.cfg"].hour == 6


def test_a_failing_trigger_keeps_the_previous_one(make, caplog):
    rt = runtime(when="03:00")
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)

    def trigger(st):
        if st.when == "boom":
            raise RuntimeError("bad settings")
        return Daily(st.when)

    start(s, "demo.cfg", trigger)
    rt.settings.when = "boom"
    rt.store.fire()
    with caplog.at_level(logging.ERROR):
        s.run_pending(clock.t)
    assert s.next_runs()["demo.cfg"].hour == 3


def test_a_run_is_skipped_while_the_previous_job_is_running(make, caplog):
    rt = runtime()
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)
    calls = []

    def action(r):
        calls.append(1)
        rt.jobs[5] = "running"
        return 5

    start(s, "demo.job", Interval(60), action)
    assert s.run_pending(clock.advance(seconds=60)) == ["demo.job"]
    with caplog.at_level(logging.INFO):
        assert s.run_pending(clock.advance(seconds=60)) == []
    assert "schedule demo.job skipped: job 5 still running" in caplog.text
    assert len(calls) == 1
    rt.jobs[5] = "succeeded"
    assert s.run_pending(clock.advance(seconds=60)) == ["demo.job"]
    assert len(calls) == 2


def test_a_raising_action_does_not_stop_the_scheduler(make, caplog):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    good = []
    s.register("demo.bad", Interval(60), lambda rt: 1 / 0)
    s.register("demo.good", Interval(60), lambda rt: good.append(1))
    s.start()
    with caplog.at_level(logging.ERROR):
        assert sorted(s.run_pending(clock.advance(seconds=60))) == ["demo.bad", "demo.good"]
    assert "schedule demo.bad failed" in caplog.text
    assert good == [1]
    assert sorted(s.run_pending(clock.advance(seconds=60))) == ["demo.bad", "demo.good"]


def test_a_queued_twin_skips_the_run_with_one_plain_line(make, caplog):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)

    def action(rt):
        raise JobConflict("a demo.job job is already queued or running")

    start(s, "demo.job", Interval(60), action)
    with caplog.at_level(logging.INFO):
        assert s.run_pending(clock.advance(seconds=60)) == ["demo.job"]
    (rec,) = [r for r in caplog.records if r.name == "stackhull.core.scheduler"]
    assert rec.levelno == logging.INFO and rec.exc_info is None
    assert rec.getMessage() == "schedule demo.job skipped: a demo.job job is already queued or running"


def test_no_catch_up_after_a_long_gap(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    ran = []
    start(s, "demo.daily", Daily("04:15"), lambda rt: ran.append(1))
    assert s.run_pending(clock.advance(days=10)) == ["demo.daily"]
    assert ran == [1]  # once, not ten times
    assert s.next_runs()["demo.daily"] > clock.t


def test_names_are_validated_and_unique(make):
    s = make()
    s.register("demo.one", Interval(60), lambda rt: None)
    with pytest.raises(ValueError, match="already registered"):
        s.register("demo.one", Interval(60), lambda rt: None)
    for bad in ("Demo", "demo..x", "", "1x"):
        with pytest.raises(ValueError):
            s.register(bad, Interval(60), lambda rt: None)


def test_registering_after_start_schedules_it(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    s.start()
    s.register("demo.late", Interval(30), lambda rt: None)
    assert s.next_runs()["demo.late"] == clock.t + timedelta(seconds=30)


def test_the_loop_thread_runs_actions_and_stops_promptly():
    count = threading.Event()
    s = Scheduler(runtime(), clock=SystemClock())
    s.register("demo.fast", Interval(0.05), lambda rt: count.set())
    s.start()
    try:
        assert count.wait(5)
        assert any(t.name == "cs-scheduler" and t.daemon for t in threading.enumerate())
    finally:
        began = time.monotonic()
        s.stop()
    assert time.monotonic() - began < 3
    assert not any(t.name == "cs-scheduler" for t in threading.enumerate())


@pytest.fixture
def tz(monkeypatch):
    """Set the process zone (Linux only; the tests using it are marked)."""

    def use(name):
        monkeypatch.setenv("TZ", name)
        time.tzset()

    yield use
    monkeypatch.undo()
    time.tzset()


@pytest.mark.linux
def test_daily_time_in_a_dst_gap_runs_at_the_first_valid_minute(make, tz):
    tz("America/New_York")
    clock = Clock(local(2026, 3, 8, 0, 0))  # 02:30 does not exist on this day
    s = make(clock=clock)
    ran = []
    start(s, "demo.gap", Daily("02:30"), lambda rt: ran.append(1))
    due = s.next_runs()["demo.gap"]
    assert (due.month, due.day, due.hour, due.minute) == (3, 8, 3, 0)
    assert s.run_pending(due) == ["demo.gap"] and ran == [1]
    nxt = s.next_runs()["demo.gap"]
    assert (nxt.day, nxt.hour, nxt.minute) == (9, 2, 30)  # a normal day again


@pytest.mark.linux
def test_daily_time_in_a_dst_fold_runs_once(make, tz):
    tz("America/New_York")
    clock = Clock(local(2026, 11, 1, 0, 0))  # 01:30 happens twice on this day
    s = make(clock=clock)
    ran = []
    start(s, "demo.fold", Daily("01:30"), lambda rt: ran.append(1))
    first = s.next_runs()["demo.fold"]
    assert (first.hour, first.minute) == (1, 30)
    assert s.run_pending(first) == ["demo.fold"]
    assert s.run_pending(first + timedelta(hours=1)) == []  # the second 01:30
    assert ran == [1]
    nxt = s.next_runs()["demo.fold"]
    assert (nxt.day, nxt.hour, nxt.minute) == (2, 1, 30)


class MonoClock(Clock):
    """A clock whose wall time (``now``) and monotonic time (``mono``) move independently."""

    def __init__(self, start: datetime, mono: float = 1000.0):
        super().__init__(start)
        self.m = mono

    def mono(self):
        return self.m

    def step_wall(self, **kw):
        """A clock step (NTP, ``date``): the wall moves, the monotonic clock does not."""
        return self.advance(**kw)

    def tick(self, seconds):
        """Real elapsed time: the monotonic clock moves, the wall stays where it is."""
        self.m += seconds


def test_wall_clock_jumping_back_does_not_stall_an_interval(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.tick", Interval(60))
    clock.step_wall(hours=-1)
    clock.tick(60)
    assert s.run_pending(clock.now()) == ["demo.tick"]


def test_wall_clock_jumping_forward_does_not_fire_an_interval(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.tick", Interval(60))
    clock.step_wall(hours=1)
    assert s.run_pending(clock.now()) == []
    clock.tick(60)
    assert s.run_pending(clock.now()) == ["demo.tick"]


def test_an_interval_fires_on_monotonic_time_with_a_frozen_wall_clock(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.tick", Interval(60))
    clock.tick(59)
    assert s.run_pending(clock.now()) == []
    clock.tick(1)
    assert s.run_pending(clock.now()) == ["demo.tick"]


def test_daily_still_follows_the_wall_clock(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.daily", Daily("04:15"))
    clock.tick(86400)  # a day of monotonic time, wall frozen: not due
    assert s.run_pending(clock.now()) == []
    clock.step_wall(days=1)
    assert s.run_pending(clock.now()) == ["demo.daily"]


def test_a_clock_without_mono_falls_back_to_wall_time(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    assert not hasattr(clock, "mono")
    s = make(clock=clock)
    ran = []
    start(s, "demo.tick", Interval(60), lambda rt: ran.append(1))
    assert s.run_pending(clock.advance(seconds=59)) == []
    assert s.run_pending(clock.advance(seconds=1)) == ["demo.tick"] and ran == [1]
    assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=60)


def test_an_equal_callable_interval_does_not_reset_the_base(make):
    rt = runtime(every=600)
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)
    start(s, "demo.cfg", lambda st: Interval(st.every))
    clock.tick(540)  # 0.9 of the interval
    assert s.run_pending(clock.now()) == []
    clock.tick(300)  # crosses the 300 s re-evaluation point; the interval is due
    assert s.run_pending(clock.now()) == ["demo.cfg"]
    rt.settings.every = 100
    clock.tick(300)  # re-evaluated with a changed trigger: the base is recomputed from now
    assert s.run_pending(clock.now()) == []
    assert (s.next_runs()["demo.cfg"] - clock.t).total_seconds() == 100
    clock.tick(100)
    assert s.run_pending(clock.now()) == ["demo.cfg"]


def test_an_equal_callable_interval_keeps_its_due_time_across_re_evaluation(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(runtime(every=600), clock)
    start(s, "demo.cfg", lambda st: Interval(st.every))
    due = s.entries()[0]["next_run"]
    clock.tick(299)
    s.run_pending(clock.now())
    clock.tick(2)  # re-evaluation fires here
    s.run_pending(clock.now())
    remaining = (s.next_runs()["demo.cfg"] - clock.t).total_seconds()
    assert remaining == 600 - 301
    assert due is not None


def test_switching_trigger_type_clears_the_old_field(make):
    rt = runtime(kind="interval")
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(rt, clock)
    start(s, "demo.cfg", lambda st: Interval(60) if st.kind == "interval" else Daily("23:30"))
    entry = s._entries["demo.cfg"]
    assert entry.next is None and entry.next_mono is not None
    rt.settings.kind = "daily"
    rt.store.fire()
    s.run_pending(clock.now())
    assert entry.next is not None and entry.next_mono is None
    rt.settings.kind = "interval"
    rt.store.fire()
    s.run_pending(clock.now())
    assert entry.next is None and entry.next_mono == clock.m + 60


def test_run_now_leaves_the_monotonic_base_alone(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    rt = runtime()
    rt.db = None
    s = make(rt, clock)
    start(s, "demo.tick", Interval(60))
    before_runs, before_mono = s.next_runs(), s._entries["demo.tick"].next_mono
    import stackhull.core.scheduler as mod

    orig = mod.activity.record
    mod.activity.record = lambda *a, **k: None
    try:
        s.run_now("demo.tick", "operator")
    finally:
        mod.activity.record = orig
    assert s.next_runs() == before_runs
    assert s._entries["demo.tick"].next_mono == before_mono


def test_display_derives_a_wall_time_from_the_monotonic_remainder(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.tick", Interval(600))
    clock.tick(100)
    clock.step_wall(hours=3)  # a step moves the display with the wall, the remainder stays 500 s
    want = clock.t + timedelta(seconds=500)
    assert s.next_runs()["demo.tick"] == want
    row = s.entries()[0]
    assert set(row) == {"name", "enabled", "trigger", "next_run", "last_job", "live"}
    assert row["next_run"] == want.isoformat(timespec="seconds")


def test_interval_offset_applies_to_the_first_run_only(make):
    clock = MonoClock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)
    start(s, "demo.tick", Interval(600, offset=60))
    entry = s._entries["demo.tick"]
    assert entry.next_mono == clock.m + 660
    clock.tick(660)
    assert s.run_pending(clock.now()) == ["demo.tick"]
    assert entry.next_mono == clock.m + 600


def test_alive_follows_the_loop_thread(make):
    s = make()
    assert s.alive is False
    s.register("demo.tick", Interval(60), lambda rt: None)
    s.start()
    assert s.alive is True
    s.stop()
    assert s.alive is False
    with pytest.raises(AttributeError):
        s.alive = True


# -- catch-up after a restart ----------------------------------------------------------------------


def catch_up_runtime(state_dir, last_run=None, actor="scheduler", status="succeeded"):
    """A runtime with a migrated database holding at most one ``demo.tick`` job created at ``last_run``."""
    from stackhull.core.db import Database

    db = Database(state_dir.db)
    db.migrate()
    if last_run is not None:
        stamp = last_run.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO jobs(kind, params_json, status, created_at, actor, log_path) "
                "VALUES ('demo.tick', '{}', ?, ?, ?, '')", (status, stamp, actor))
    rt = runtime()
    rt.db = db
    return rt


@pytest.mark.parametrize(("ago", "expected"), [
    (timedelta(hours=2), 300),  # overdue: soon after start
    (timedelta(minutes=5), 3300),  # not overdue: the normal remainder of the hour
    (timedelta(minutes=59), 300),  # nearly due: still not sooner than the catch-up delay
    (None, 300),  # never ran
])
def test_overdue_schedule_runs_soon_after_start(make, state_dir, ago, expected):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, None if ago is None else clock.t - ago)
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=expected)
        assert s.run_pending(clock.advance(seconds=expected)) == ["demo.tick"]
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=3600)  # then the normal cadence
    finally:
        rt.db.close()


@pytest.mark.parametrize(("ago", "expected"), [(timedelta(hours=2), 300 + 120), (timedelta(minutes=5), 3300 + 120)])
def test_catch_up_keeps_the_offset(make, state_dir, ago, expected):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, clock.t - ago)
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600, offset=120, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=expected)
    finally:
        rt.db.close()


@pytest.mark.parametrize("ago", [None, timedelta(seconds=30)])
def test_catch_up_of_a_short_interval_waits_no_longer_than_the_interval(make, state_dir, ago):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, None if ago is None else clock.t - ago)
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(120, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=120)
    finally:
        rt.db.close()


def test_catch_up_ignores_jobs_an_operator_started(make, state_dir):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, clock.t - timedelta(minutes=5), actor="operator")
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=300)
    finally:
        rt.db.close()


def test_interval_without_catch_up_is_unchanged_by_old_jobs(make, state_dir):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, clock.t - timedelta(hours=2))
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=3600)
    finally:
        rt.db.close()


def test_catch_up_without_a_database_falls_back_to_the_normal_first_run(make):
    clock = Clock(local(2026, 6, 1, 12, 0))
    s = make(clock=clock)  # the plain test runtime has no db
    start(s, "demo.tick", Interval(3600, catch_up=True))
    assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=3600)


@pytest.mark.parametrize("status", ["interrupted", "cancelled"])
def test_catch_up_does_not_count_a_job_that_never_finished(make, state_dir, status):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, clock.t - timedelta(minutes=5), status=status)
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=300)
    finally:
        rt.db.close()


def test_catch_up_wait_is_never_longer_than_one_interval(make, state_dir):
    clock = Clock(local(2026, 6, 1, 12, 0))
    rt = catch_up_runtime(state_dir, clock.t + timedelta(hours=5))  # the clock stepped back since the job
    try:
        s = make(rt=rt, clock=clock)
        start(s, "demo.tick", Interval(3600, catch_up=True))
        assert s.next_runs()["demo.tick"] == clock.t + timedelta(seconds=3600)
    finally:
        rt.db.close()
