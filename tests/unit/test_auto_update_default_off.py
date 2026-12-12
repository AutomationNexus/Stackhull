"""Auto-update is off by default; migration 2020 switches every installed app off once."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from stackhull.core.db import Database, load_migrations
from stackhull.core.settings import SettingsStore
from stackhull.lifecycle import records
from stackhull.updates import apply

TS = "2026-11-01T00:00:00Z"


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "cs.db")
    d.migrate([m for m in load_migrations() if m[0] < 2020])  # a v1.1.11-shaped database
    yield d
    d.close()


def add_apps(d, n=3):
    """Add ``n`` installed apps with auto-update on, plus one removed app (its row stays, it is not counted)."""
    rows = [(f"app{i}", 1) for i in range(n)] + [("zremoved", 0)]
    for app_id, installed in rows:
        d.connection().execute(
            "INSERT INTO apps(id, installed, options_json, exposure, auth_mode, auto_update, created_at, updated_at)"
            " VALUES (?, ?, '{}', 'lan', 'app', 1, ?, ?)", (app_id, installed, TS, TS))  # fmt: skip
    d.connection().commit()


def toggles(d):
    return [r[0] for r in d.connection().execute("SELECT auto_update FROM apps ORDER BY id")]


def activity(d):
    return [(r[0], json.loads(r[1])) for r in d.connection().execute(
        "SELECT action, detail_json FROM activity WHERE action = 'updates.auto_off_default'")]  # fmt: skip


def test_the_migration_switches_every_app_off_once_and_a_reopen_is_a_no_op(db):
    add_apps(db)
    assert db.migrate() == [2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]  # the forward_cells table comes from a later migration
    assert toggles(db) == [0, 0, 0, 0]  # the removed row too: a reinstall keeps its toggle
    assert activity(db) == [("updates.auto_off_default", {"apps": 3})]
    assert db.migrate() == []  # never re-run


def test_an_operator_toggle_after_the_migration_survives_a_restart(db, tmp_path):
    add_apps(db, 2)
    db.migrate()
    records.set_auto_update(db, "app0", True)
    db.close()
    again = Database(tmp_path / "cs.db")
    assert again.migrate() == []
    assert toggles(again) == [1, 0, 0]
    again.close()


def test_a_stored_old_value_cannot_re_enable_the_default(db):
    add_apps(db, 1)
    db.connection().execute("INSERT INTO settings VALUES ('updates', ?, ?)",
                            (json.dumps({"notify_only_default": False, "schedule": "2h"}), TS))  # fmt: skip
    db.connection().commit()
    db.migrate()
    got = SettingsStore(db).get("updates")
    assert got.notify_only_default is True and got.schedule == "2h"


def test_a_fresh_database_writes_no_activity_row_and_defaults_to_notify_only(tmp_path):
    d = Database(tmp_path / "fresh.db")
    d.migrate()
    assert activity(d) == []
    assert SettingsStore(d).load().updates.notify_only_default is True
    d.close()


def test_the_checker_still_records_offers_while_nothing_is_auto_applied(upd):
    records.set_auto_update(upd.rt.db, "web", False)
    now = upd.clock.now.astimezone()
    window = f"{now - timedelta(minutes=5):%H:%M}-{now + timedelta(minutes=60):%H:%M}"
    object.__setattr__(upd.rt.settings.updates, "window", window)
    offers = upd.rt.db.connection().execute(
        "SELECT COUNT(*) FROM updates WHERE available_digest IS NOT NULL").fetchone()[0]
    assert offers >= 1
    assert apply.auto_apply_tick(upd.rt) == []
    assert upd.rt.db.connection().execute(
        "SELECT COUNT(*) FROM updates WHERE available_digest IS NOT NULL").fetchone()[0] == offers
