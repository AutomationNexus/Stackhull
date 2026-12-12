"""WP-312b part C: follow-ups to the WP-314 audit (fixed list, boot-safe, per-member busy, re-arm, notices)."""

from __future__ import annotations

import sqlite3

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn_boot_check import deployed_member
from test_shared_vpn_boot_check import srt as _srt
from test_vpn_self_heal import Runner, rows, stale, tick
from test_vpn_self_heal import _clean as _clean  # noqa: F401  (the autouse clock fixture)

from stackhull import notify
from stackhull.lifecycle import shared_vpn
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.updates import selfrollback

srt = _srt


@pytest.fixture
def sunk(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def hold(monkeypatch, *held):
    def mounts(ctx, app_id, **kw):
        if app_id in held:
            raise LifecycleError(f"{app_id}: a mount is missing")

    monkeypatch.setattr(shared_vpn, "require_app_mounts", mounts)


def fixed_of(rt):
    return rows(rt, shared_vpn.BOOT_DONE)[0].detail["fixed"]


# -- C1 ---------------------------------------------------------------------------------------------


def test_c1_a_held_member_is_not_recorded_as_fixed(srt, monkeypatch):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    stale(srt, "b")
    hold(monkeypatch, "b")
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["fixed"] == ["a"]
    assert fixed_of(srt) == ["a"]


def test_c1_only_a_held_member_records_nothing_fixed(srt, monkeypatch):
    deployed_member(srt, "a")
    stale(srt, "a")
    hold(monkeypatch, "a")
    assert shared_vpn._boot_check_job(StubCtx(srt), {})["fixed"] == []
    assert fixed_of(srt) == []


def test_c1_a_cascade_that_raises_lists_every_member_it_may_have_touched(srt, monkeypatch):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    stale(srt, "b")

    def gate(ctx, m, **kw):
        raise RuntimeError("unhealthy")

    monkeypatch.setattr(shared_vpn, "health_gate", gate)
    with pytest.raises(LifecycleError):
        shared_vpn._boot_check_job(StubCtx(srt), {})
    assert fixed_of(srt) == ["a", "b"]


# -- C2 ---------------------------------------------------------------------------------------------


def activity_db(*rows_):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE activity(id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, action TEXT, target TEXT, "
                 "detail_json TEXT)")
    for action, detail in rows_:
        conn.execute("INSERT INTO activity(ts, actor, action, target, detail_json) VALUES "
                     "('2999-01-01T00:00:00Z', 'system', ?, NULL, ?)", (action, detail))
    return conn


START, DONE, DOWN = "job.vpn.boot_check.start", "vpn.boot_check", "vpn.boot_tunnel_down"
SINCE = "2000-01-01T00:00:00Z"


def test_c2_a_start_row_without_a_result_is_unsafe_even_after_an_older_clean_result():
    conn = activity_db((START, "{}"), (DONE, '{"fixed": []}'), (START, "{}"))
    assert selfrollback._vpn_boot_safe(conn, SINCE) is not None


def test_c2_two_starts_with_one_result_is_unsafe():
    conn = activity_db((START, "{}"), (START, "{}"), (DONE, '{"fixed": []}'))
    assert selfrollback._vpn_boot_safe(conn, SINCE) is not None


def test_c2_every_start_with_a_clean_result_is_safe():
    conn = activity_db((START, "{}"), (DONE, '{"fixed": []}'), (START, "{}"), (DONE, '{"fixed": []}'))
    assert selfrollback._vpn_boot_safe(conn, SINCE) is None


def test_c2_a_tunnel_down_row_closes_a_start_and_a_fixed_member_still_refuses():
    conn = activity_db((START, "{}"), (DOWN, '{"stopped": []}'), (START, "{}"), (DONE, '{"fixed": []}'))
    assert selfrollback._vpn_boot_safe(conn, SINCE) is None
    assert selfrollback._vpn_boot_safe(activity_db((START, "{}"), (DONE, '{"fixed": ["a"]}')), SINCE) is not None


# -- C3 ---------------------------------------------------------------------------------------------


def live_job(rt, kind, app_id):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path) "
                     "VALUES (?, ?, '{}', 'running', '2026-01-01T00:00:00Z', 'system', '')", (kind, app_id))


def test_c3_a_live_job_on_one_member_does_not_stop_the_repair_of_another(srt):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    stale(srt, "b")
    live_job(srt, "app.redeploy", "a")
    srt.runner = Runner()
    tick(srt)
    assert len(srt.runner.submitted) == 1
    assert rows(srt, "vpn.self_heal")[0].detail["stuck"] == ["b"]


# -- C4 ---------------------------------------------------------------------------------------------


def give_up(rt, clean):
    for _ in range(3):
        tick(rt)
        clean["now"] += 600
    tick(rt)


def test_c4_a_gave_up_member_is_repaired_again_after_gluetun_restarts(srt, _clean):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    give_up(srt, _clean)
    assert len(srt.runner.submitted) == 3 and len(rows(srt, "vpn.self_heal_gave_up")) == 1
    srt.docker._need("cs-vpn-gluetun").started_at = "2031-01-01T00:00:00Z"  # gluetun restarted
    tick(srt)
    assert len(srt.runner.submitted) == 4


def test_c4_the_gap_still_applies_after_a_re_arm(srt, _clean):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    tick(srt)
    srt.docker._need("cs-vpn-gluetun").started_at = "2031-01-01T00:00:00Z"
    _clean["now"] += 60
    tick(srt)
    assert len(srt.runner.submitted) == 1


# -- C5, C6 -----------------------------------------------------------------------------------------


def test_c5_two_members_giving_up_on_one_tick_write_two_rows_and_one_notice(srt, _clean, sunk):
    deployed_member(srt, "a")
    deployed_member(srt, "b")
    stale(srt, "a")
    stale(srt, "b")
    srt.runner = Runner()
    give_up(srt, _clean)
    assert {r.target for r in rows(srt, "vpn.self_heal_gave_up")} == {"a", "b"}
    notices = [d for e, d in sunk if e == "vpn_self_heal_gave_up"]
    assert len(notices) == 1 and notices[0]["stuck"] == "a,b"


def test_c6_a_failed_give_up_row_write_is_retried_on_the_next_tick(srt, _clean, monkeypatch, sunk):
    deployed_member(srt)
    stale(srt)
    srt.runner = Runner()
    for _ in range(3):
        tick(srt)
        _clean["now"] += 600
    real, box = shared_vpn.activity.record, {"fail": True}

    def record(db, **kw):
        if kw.get("action") == shared_vpn.HEAL_GAVE_UP and box.pop("fail", False):
            raise sqlite3.OperationalError("database is locked")
        return real(db, **kw)

    monkeypatch.setattr(shared_vpn.activity, "record", record)
    shared_vpn._watch(srt)  # the write fails: not marked, no notice
    assert not rows(srt, "vpn.self_heal_gave_up") and not [e for e, _ in sunk if e == "vpn_self_heal_gave_up"]
    shared_vpn._watch(srt)
    assert len(rows(srt, "vpn.self_heal_gave_up")) == 1


# -- C7 ---------------------------------------------------------------------------------------------


def test_c7_the_repair_started_notice_is_keyed_by_tunnel_with_a_one_hour_window():
    from stackhull.notify import events

    spec = events.EVENTS["vpn_self_heal"]
    assert spec.key == ("tunnel",) and spec.window == events.HOUR
