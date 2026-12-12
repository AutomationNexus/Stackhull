"""The ``switches`` table (migration 2040), its row lifecycle, aliases and the startup sweep."""

from __future__ import annotations

import sqlite3

import pytest
from _api_helpers import make_api

from stackhull.apps import switch
from stackhull.core.db import Database
from stackhull.lifecycle import records, switch_state

EXCL = {"group": "remote-desktop", "exclusive": True}
APPS = {"deska": {"switch": EXCL}, "deskb": {"switch": EXCL}}


@pytest.fixture
def api(cli):
    return make_api(cli, apps=APPS)


def mk(db, **kw):
    return switch_state.create(db, group="remote-desktop", from_app="deska", to_app="deskb", **kw)


def job(db, status):
    with db.transaction() as conn:
        return int(conn.execute(
            "INSERT INTO jobs(kind, status, created_at, params_json, actor, log_path) VALUES ('app.switch', ?, 'now', '{}', 'system', '')",
            (status,)).lastrowid)  # fmt: skip


def test_migration_2040_applies_after_2030_and_is_forward_only(tmp_path):
    db = Database(tmp_path / "cs.db")
    applied = db.migrate()
    assert applied.index(2030) < applied.index(2040) < applied.index(2050)
    assert db.migrate() == []  # idempotent
    cols = {r["name"] for r in db.connection().execute("PRAGMA table_info(switches)")}
    assert {"group_id", "from_app", "to_app", "job_id", "state", "phase", "snapshot_id", "to_snapshot_id",
            "retained_path", "window_end", "report_json", "created_at", "updated_at"} <= cols  # fmt: skip
    alias_cols = {r["name"] for r in db.connection().execute("PRAGMA table_info(switch_aliases)")}
    assert alias_cols == {"group_id", "host_label", "from_app", "switch_id", "created_at"}


def test_row_lifecycle(api):
    db = api.rt.db
    sid = mk(db, job_id=None, report={"tag": "1.0"})
    row = switch_state.get(db, sid)
    assert (row.state, row.phase, row.report) == ("running", "preflight", {"tag": "1.0"})
    switch_state.advance(db, sid, "snapshot", snapshot_id="20260101T000000Z-ab12")
    switch_state.advance(db, sid, "parked", retained_path="/cfg/Deska", window_end="2026-01-08T00:00:00Z")
    switch_state.set_state(db, sid, "parked")
    row = switch_state.get(db, sid)
    assert (row.state, row.phase, row.snapshot_id, row.retained_path) == ("parked", "parked", "20260101T000000Z-ab12", "/cfg/Deska")
    assert row.window_end == "2026-01-08T00:00:00Z"
    switch_state.set_report(db, sid, {"keys": {"a": "b"}})
    assert switch_state.get(db, sid).report == {"keys": {"a": "b"}}
    assert switch_state.active_for_group(db, "remote-desktop").id == sid
    switch_state.set_state(db, sid, "finalized")
    assert switch_state.active_for_group(db, "remote-desktop") is None
    assert [s.id for s in switch_state.list_(db)] == [sid]
    assert switch_state.list_(db, state="parked") == []
    assert switch_state.list_(db, group="other") == []
    assert switch_state.get(db, 999) is None


def test_bad_state_column_and_row_are_refused(api):
    db = api.rt.db
    sid = mk(db)
    with pytest.raises(ValueError):
        switch_state.set_state(db, sid, "gone")
    with pytest.raises(ValueError):
        switch_state.advance(db, sid, "x", state="parked")  # state goes through set_state
    with pytest.raises(KeyError):
        switch_state.set_state(db, 999, "parked")
    with pytest.raises(sqlite3.IntegrityError):  # the CHECK also holds in SQL
        with db.transaction() as conn:
            conn.execute("UPDATE switches SET state = 'bogus' WHERE id = ?", (sid,))


def test_alias_label_is_unique_and_crud(api):
    db = api.rt.db
    sid = mk(db)
    switch_state.add_alias(db, "remote-desktop", "desk", "deska", sid)
    with pytest.raises(sqlite3.IntegrityError):
        switch_state.add_alias(db, "remote-desktop", "desk", "deskb", sid)
    assert [(a.host_label, a.from_app, a.switch_id) for a in switch_state.aliases(db, "remote-desktop")] == [("desk", "deska", sid)]
    assert switch_state.aliases(db, "other") == []
    assert switch_state.remove_alias(db, "desk") is True
    assert switch_state.remove_alias(db, "desk") is False


def test_sweep_marks_a_non_terminal_row_whose_job_is_not_live(api):
    db = api.rt.db
    dead = mk(db, job_id=job(db, "interrupted"))
    nojob = mk(db)
    live = mk(db, job_id=job(db, "running"))
    queued = mk(db, job_id=job(db, "queued"))
    rolling = mk(db, job_id=job(db, "failed"))
    switch_state.set_state(db, rolling, "rolling_back")
    parked = mk(db, job_id=job(db, "succeeded"))
    switch_state.set_state(db, parked, "parked")
    assert switch_state.sweep_interrupted(api.rt) == [dead, nojob, rolling]
    state = {s.id: s.state for s in switch_state.list_(db)}
    assert state == {dead: "interrupted", nojob: "interrupted", live: "running", queued: "running",
                     rolling: "interrupted", parked: "parked"}  # fmt: skip
    assert switch_state.sweep_interrupted(api.rt) == []


def test_sweep_is_a_startup_hook():
    from stackhull.api import lifespan

    assert switch_state.sweep_interrupted in lifespan.STARTUP_HOOKS


def test_a_parked_member_feeds_the_conflict_helper(api):
    db = api.rt.db
    assert switch_state.parked_members(db, "remote-desktop") == ()
    assert switch.group_conflict(api.rt, "deskb") is None
    sid = mk(db)
    assert switch.group_conflict(api.rt, "deskb") is None  # running is not parked
    switch_state.set_state(db, sid, "parked")
    assert switch_state.parked_members(db, "remote-desktop") == ("deska",)
    c = switch.group_conflict(api.rt, "deskb")
    assert (c.installed, c.parked) == ("deska", True)
    records.upsert_app(db, "deska", options={}, exposure="lan", auth_mode="none")
    assert switch.summary(api.rt, "deskb")["parked_by"] == "deska"
    switch_state.set_state(db, sid, "rolled_back")
    assert switch.group_conflict(api.rt, "deskb") is None
