"""Quarantine after a scheduled failure, on a fake clock."""

from __future__ import annotations

import json
from types import SimpleNamespace
from datetime import timedelta


from stackhull.docker.controller import ComposeResult


def row(upd):
    return dict(upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone())


def fail_pull(upd):
    upd.rt.docker.fail_next("pull_image", ComposeResult(False, 1, ("boom",), 0.0))
    return upd.run(manual=False, actor="scheduler")


def test_quarantine_doubles_and_is_capped(upd):
    waited = []
    for _ in range(10):
        assert fail_pull(upd).status == "failed"
        r = row(upd)
        from datetime import datetime

        waited.append(round((datetime.fromisoformat(r["quarantined_until"]) - upd.clock.now).total_seconds() / 60))
        upd.clock.now += timedelta(minutes=waited[-1], seconds=1)
    assert waited[:3] == [15, 30, 60] and waited[-1] == 24 * 60 and max(waited) == 24 * 60
    assert row(upd)["fail_count"] == 10


def test_a_quarantined_app_is_skipped_when_scheduled(upd):
    fail_pull(upd)
    upd.rt.docker.calls.clear()
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded" and "pull_image" not in upd.methods()
    upd.clock.now += timedelta(minutes=16)
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert "pull_image" in upd.methods()


def test_a_manual_update_ignores_quarantine_and_success_clears_it(upd):
    fail_pull(upd)
    assert row(upd)["quarantined_until"]
    assert upd.run(manual=True).status == "succeeded"
    r = row(upd)
    assert r["quarantined_until"] is None and r["fail_count"] == 0


def test_a_manual_failure_does_not_count(upd):
    upd.rt.docker.fail_next("pull_image", ComposeResult(False, 1, ("boom",), 0.0))
    assert upd.run(manual=True).status == "failed"
    r = row(upd)
    assert r["fail_count"] == 0 and r["quarantined_until"] is None


def test_a_rolled_back_scheduled_update_counts_too(upd):
    upd.script_gate("nope", True)
    assert upd.run(manual=False, actor="scheduler").status == "failed"
    assert row(upd)["fail_count"] == 1


# -- the window, apply-all and the auto-apply tick -------------------------------

from datetime import datetime  # noqa: E402

import pytest  # noqa: E402

from stackhull.core.settings import DEFAULT_WINDOW, parse_window  # noqa: E402
from stackhull.lifecycle import records  # noqa: E402
from stackhull.updates import apply  # noqa: E402


def set_window(upd, text):
    object.__setattr__(upd.rt.settings.updates, "window", text)


def window_around(upd, before_min, after_min):
    now = upd.clock.now.astimezone()
    lo, hi = now - timedelta(minutes=before_min), now + timedelta(minutes=after_min)
    return f"{lo:%H:%M}-{hi:%H:%M}"


def queued(upd):
    return [dict(r) for r in upd.rt.db.connection().execute("SELECT * FROM jobs WHERE kind = ? ORDER BY id", (apply.KIND,))]


def test_parse_window_validation():
    assert parse_window(None) == parse_window(DEFAULT_WINDOW)
    assert parse_window("22:00–02:00")[0].hour == 22
    for bad in ("3-5", "25:00-26:00", "03:00", "03:00-03:00", "03:00-05:00-06:00", "ab:cd-ef:gh"):
        with pytest.raises(ValueError):
            parse_window(bad)


def test_window_end_handles_midnight_wrap():
    tz = datetime.fromisoformat("2026-10-17T12:00:00+02:00").tzinfo
    at = lambda h, m=0, d=17: datetime(2026, 10, d, h, m, tzinfo=tz)  # noqa: E731
    assert apply.window_end("03:00-05:00", at(4)) == at(5)
    assert apply.window_end("03:00-05:00", at(5)) is None and apply.window_end("03:00-05:00", at(2, 59)) is None
    assert apply.window_end("22:00-02:00", at(23)) == at(2, d=18)
    assert apply.window_end("22:00-02:00", at(1)) == at(2)
    assert apply.window_end("22:00-02:00", at(12)) is None


def test_auto_apply_outside_the_window_does_nothing(upd):
    now = upd.clock.now.astimezone()
    set_window(upd, f"{now + timedelta(hours=2):%H:%M}-{now + timedelta(hours=3):%H:%M}")
    assert apply.auto_apply_tick(upd.rt) == [] and queued(upd) == []


def test_auto_apply_inside_the_window_queues_the_effective_on_apps(upd):
    set_window(upd, window_around(upd, 5, 60))
    ids = apply.auto_apply_tick(upd.rt)
    jobs = queued(upd)
    assert [j["id"] for j in jobs] == ids and len(ids) == 1
    assert jobs[0]["app_id"] == "web" and jobs[0]["actor"] == "scheduler"
    params = json.loads(jobs[0]["params_json"])
    assert params["manual"] is False and datetime.fromisoformat(params["until"]) > upd.clock.now


def test_auto_apply_skips_apps_with_the_toggle_off_or_nothing_available(upd):
    set_window(upd, window_around(upd, 5, 60))
    records.set_auto_update(upd.rt.db, "web", False)
    assert apply.auto_apply_tick(upd.rt) == []
    records.set_auto_update(upd.rt.db, "web", True)
    upd.rt.db.connection().execute("UPDATE updates SET available_digest = NULL")
    upd.rt.db.connection().commit()
    assert apply.auto_apply_tick(upd.rt) == []


def test_no_new_app_starts_after_the_window_closes(upd):
    set_window(upd, window_around(upd, 5, 30))
    (jid,) = apply.auto_apply_tick(upd.rt)
    upd.clock.now += timedelta(minutes=31)  # the queue was slow: the window has closed
    params = json.loads(queued(upd)[0]["params_json"])
    rec = upd.rt.runner.run_inline(apply.KIND, params, app_id="web", actor="scheduler")
    assert rec.status == "succeeded" and "pull_image" not in upd.methods() and upd.deployments()[0]["rev"] == 1
    assert len(upd.deployments()) == 1 and jid


def test_a_manual_apply_all_has_no_window(upd):
    set_window(upd, window_around(upd, -120, 180))  # closed
    assert len(apply.apply_all(upd.rt, actor="operator")) == 1
    assert "until" not in json.loads(queued(upd)[0]["params_json"])


def test_register_schedule_uses_the_window_start(upd):
    from stackhull.core.scheduler import Daily

    set_window(upd, "01:30-04:00")
    got = {}
    apply.register_schedule(SimpleNamespace(register=lambda name, trig, act: got.update(name=name, trig=trig(upd.rt.settings))))
    assert got["name"] == "updates.auto_apply" and got["trig"] == Daily("01:30")


def test_a_second_tick_does_not_queue_an_app_twice(upd):
    set_window(upd, window_around(upd, 5, 60))
    assert len(apply.auto_apply_tick(upd.rt)) == 1
    assert apply.auto_apply_tick(upd.rt) == [] and len(queued(upd)) == 1
