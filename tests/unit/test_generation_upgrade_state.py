"""The ``app_generation_upgrades`` rows, the 7-day window, and migration 2061's backfill of 2051 rows."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import state
from stackhull.apps.stalwart_upgrade import job
from stackhull.apps.stalwart_upgrade.provider import PROVIDER
from stackhull.core.db import Database, load_migrations


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def ts(dt):
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def test_rows_are_per_app_and_carry_the_hop(db):
    a = state.create(db, "fakeapp", 0, 1, 11)
    b = su.create(db, 12)
    assert state.get(db, a)["app_id"] == "fakeapp" and state.get(db, b, "stalwart")["to_generation"] == 1
    assert state.get(db, a, "stalwart") is None and su.get(db, a) is None  # another app's row is not Stalwart's
    assert state.latest(db, "fakeapp")["id"] == a and su.latest(db)["id"] == b
    assert [r["id"] for r in state.list_(db)] == [b, a] and [r["id"] for r in state.list_(db, "fakeapp")] == [a]
    with pytest.raises(KeyError):
        su.update(db, a, phase="x")  # Stalwart's update never touches another app's row


def test_a_terminal_state_stamps_finished_at(db):
    row = state.create(db, "fakeapp", 0, 1, None)
    assert state.get(db, row)["finished_at"] is None
    state.update(db, row, phase="snapshot", snapshot_id="set-1", counts={"n": 1}, images={"main": {"tag": "1"}})
    got = state.get(db, row)
    assert got["finished_at"] is None and got["counts"] == {"n": 1} and got["images"]["main"]["tag"] == "1"
    state.update(db, row, state="done", verdict="ok")
    got = state.get(db, row)
    assert got["finished_at"] and got["snapshot_id"] == "set-1" and got["state"] == "done"
    with pytest.raises(ValueError):
        state.update(db, row, state="finalized")  # finalize is a stamp, not a state


def test_the_window_is_seven_days_from_finished_and_never_deletes(db):
    row = state.create(db, "fakeapp", 0, 1, None)
    state.update(db, row, state="done", snapshot_id="set-1")
    r = state.get(db, row)
    done = datetime.fromisoformat(r["finished_at"].replace("Z", "+00:00"))
    assert state.window_end(r) == done + timedelta(days=7)
    assert state.window_remaining(r, done + timedelta(days=2)) == timedelta(days=5)
    assert state.needs_finalize(r, done + timedelta(days=6)) is False
    late = done + timedelta(days=8)
    assert state.needs_finalize(r, late) is True and state.window_remaining(r, late) == timedelta(0)
    w = state.window(r, late)
    assert w["needs_finalize"] is True and w["finalizable"] is True and w["window_remaining_seconds"] == 0
    assert w["window_end"] == ts(done + timedelta(days=7)) and w["finalized_at"] is None
    # past the window nothing changes by itself: no auto-finalize, nothing deleted
    assert state.get(db, row)["state"] == "done" and state.get(db, row)["finalized_at"] is None


def test_finalized_and_other_states_have_no_window(db):
    row = state.create(db, "fakeapp", 0, 1, None)
    assert state.window_end(state.get(db, row)) is None and not state.finalizable(state.get(db, row))
    state.update(db, row, state="restore_needed")
    assert not state.finalizable(state.get(db, row)) and state.window_end(state.get(db, row)) is None
    state.update(db, row, state="rolled_back")
    assert state.finalizable(state.get(db, row)) and not state.needs_finalize(state.get(db, row))
    state.update(db, row, state="done")
    assert state.mark_finalized(db, row) is True and state.mark_finalized(db, row) is False
    r = state.get(db, row)
    assert not state.finalizable(r) and state.window_end(r) is None and state.window(r)["finalized_at"]
    assert state.needs_finalize(None) is False and state.window(None)["window_end"] is None


def test_latest_filters_by_hop_and_a_naive_stamp_reads_as_utc(db):
    a = state.create(db, "fakeapp", 0, 1, None)
    b = state.create(db, "fakeapp", 1, 2, None)
    assert state.latest(db, "fakeapp")["id"] == b and state.latest(db, "fakeapp", 1)["id"] == a
    assert state.latest(db, "fakeapp", 2)["id"] == b and state.latest(db, "fakeapp", 3) is None
    naive = {"state": "done", "finished_at": "2026-11-22T02:00:00", "finalized_at": None}
    assert state.window_end(naive) == datetime(2026, 11, 29, 2, 0, tzinfo=UTC)
    assert state.needs_finalize(naive, datetime(2026, 11, 30, tzinfo=UTC)) is True  # no naive/aware TypeError


def test_unpin_releases_a_pinned_set_once(db):
    with db.transaction() as conn:
        conn.execute("INSERT INTO backups(id, ts, scope, path, status, pinned) VALUES (?,?,?,?,?,?)",
                     ("set-1", "2026-11-22T00:00:00Z", "stalwart", "/backups/set-1", "ok", 1))  # fmt: skip
    assert state.unpin_snapshot(db, "set-1") is True and state.unpin_snapshot(db, "set-1") is False
    assert state.unpin_snapshot(db, "missing") is False
    assert db.connection().execute("SELECT pinned FROM backups WHERE id='set-1'").fetchone()[0] == 0


# -- migration 2061: the backfill of `stalwart_upgrades` (production already holds a `done` row) --------------


SNAP = "20261122T010000Z-stalwart-upgrade"
IMAGES = {"main": {"repo": "stalwartlabs/stalwart", "tag": "v0.15.5", "digest": "sha256:" + "a" * 64}}


def _old_row(conn, rid, state_, phase, updated, snapshot=None):
    conn.execute(
        "INSERT INTO stalwart_upgrades(id, job_id, phase, state, snapshot_id, counts_json, images_json, verdict, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (rid, rid * 10, phase, state_, snapshot, json.dumps({"accounts": 2, "dkim": 1}), json.dumps(IMAGES),
         f"row {rid}", "2026-11-20T00:00:00Z", updated),
    )  # fmt: skip


@pytest.fixture
def old_db(state_dir):
    d = Database(state_dir.db)
    d.migrate([m for m in load_migrations() if m[0] <= 2051])
    with d.transaction() as conn:
        _old_row(conn, 2, "failed", "migrate", "2026-11-20T01:00:00Z", "20261120T000000Z-stalwart-upgrade")
        _old_row(conn, 4, "rolled_back", "rollback", "2026-11-21T01:00:00Z", "20261121T000000Z-stalwart-upgrade")
        _old_row(conn, 7, "done", "verify", "2026-11-22T02:00:00Z", SNAP)
    yield d
    d.close()


def test_the_backfill_keeps_ids_and_columns_and_the_old_table(old_db):
    assert 2061 in old_db.migrate()  # (2060+ from other v1.3 WPs may apply too)
    rows = {r["id"]: r for r in state.list_(old_db, "stalwart")}
    assert sorted(rows) == [2, 4, 7]
    done = rows[7]
    assert (done["state"], done["phase"], done["snapshot_id"], done["job_id"]) == ("done", "verify", SNAP, 70)
    assert (done["from_generation"], done["to_generation"], done["finalized_at"]) == (0, 1, None)
    assert done["images"] == IMAGES and done["counts"] == {"accounts": 2, "dkim": 1} and done["verdict"] == "row 7"
    assert all(r["finished_at"] == r["updated_at"] for r in rows.values())  # terminal rows: their last update
    assert old_db.connection().execute("SELECT count(*) FROM stalwart_upgrades").fetchone()[0] == 3  # never dropped
    assert su.create(old_db, None) > 7  # AUTOINCREMENT continues after the copied ids


def test_a_running_row_is_backfilled_without_finished_at(old_db):
    with old_db.transaction() as conn:
        _old_row(conn, 9, "running", "convert", "2026-11-22T03:00:00Z", SNAP)
    old_db.migrate()
    assert state.get(old_db, 9)["finished_at"] is None and state.get(old_db, 9)["state"] == "running"


def test_the_backfilled_done_row_is_last_and_rollback_still_targets_it(old_db):
    old_db.migrate()
    rt = SimpleNamespace(db=old_db)
    assert PROVIDER.last(rt)["id"] == 7 and su.latest(old_db)["id"] == 7
    assert job.rollback_target(rt)["id"] == 7
    row = PROVIDER.rollback_state(rt)  # job.rollback_target: done, after the cutover, with its pinned snapshot
    assert row["id"] == 7 and row["snapshot_id"] == SNAP and row["images"] == IMAGES
    end = state.window_end(row)
    assert end == datetime(2026, 11, 22, 2, 0, tzinfo=UTC) + timedelta(days=7)  # counted from its finished time
    assert state.needs_finalize(row, datetime(2026, 11, 28, tzinfo=UTC)) is False
    assert state.needs_finalize(row, datetime(2026, 11, 30, tzinfo=UTC)) is True


def test_migrating_twice_does_not_copy_again(old_db):
    old_db.migrate()
    assert old_db.migrate() == []
    assert old_db.connection().execute("SELECT count(*) FROM app_generation_upgrades").fetchone()[0] == 3
