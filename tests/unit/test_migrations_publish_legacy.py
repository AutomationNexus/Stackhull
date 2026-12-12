"""Migration 2140 adds ``apps.publish_legacy`` and grandfathers only what publishes today.

The backfill sets the flag on an app that is installed, on ``internal`` and has ``ports`` rows: the apps whose host
ports the release would otherwise close on their next redeploy. Every other row, and every row written after the
migration, has the flag off. The migration is forward-only and accretive: a column and a backfill, nothing removed.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from stackhull.core.db import Database, load_migrations
from stackhull.lifecycle import records
from stackhull.updates import selfrollback

NUMBER = 2140
SQL = Path(__file__).parents[2] / "src" / "stackhull" / "core" / "migrations" / "2140_publish_legacy.sql"
WHEN = "2026-01-01T00:00:00Z"
# id -> (exposure, installed, has port rows); only the first is what the migration grandfathers
APPS = {
    "legacy": ("internal", True, True),
    "quiet": ("internal", True, False),
    "onlan": ("lan", True, True),
    "ondomain": ("domain", True, True),
    "gone": ("internal", False, True),
}


def seed(db, app_id, exposure, installed, rows):
    records.upsert_app(db, app_id, options={}, exposure=exposure, auth_mode="sso")
    records.mark_installed(db, app_id, 1)
    conn = db.connection()
    if not installed:  # a removed app keeps its row (raw SQL: the record reader needs the column this test adds)
        conn.execute("UPDATE apps SET installed = 0 WHERE id = ?", (app_id,))
        conn.commit()
    if rows:
        for family, host_ip in (("v4", "0.0.0.0"), ("v6", "::")):  # noqa: S104 - a row as the allocator writes it
            conn.execute(
                "INSERT INTO ports (app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
                " VALUES (?, 'main', 9000, 'tcp', ?, ?, 39000, ?)", (app_id, family, host_ip, WHEN))  # fmt: skip
        conn.commit()


def flags(db):
    return {r["id"]: r["publish_legacy"] for r in db.connection().execute("SELECT id, publish_legacy FROM apps")}


@pytest.fixture
def old(tmp_path):
    """A database as the release before left it: every migration below 2140, and one app of each kind."""
    db = Database(tmp_path / "old.db")
    db.migrate([m for m in load_migrations() if m[0] < NUMBER])
    for app_id, (exposure, installed, rows) in APPS.items():
        seed(db, app_id, exposure, installed, rows)
    yield db
    db.close()


def test_the_release_before_has_no_such_column(old):
    names = {r["name"] for r in old.connection().execute("PRAGMA table_info(apps)")}
    assert "publish_legacy" not in names and NUMBER not in selfrollback.schema_ids(old.connection())


def test_only_an_installed_internal_app_that_publishes_is_grandfathered(old):
    assert NUMBER in old.migrate()
    assert flags(old) == {"legacy": 1, "quiet": 0, "onlan": 0, "ondomain": 0, "gone": 0}
    assert records.get_app(old, "legacy").publish_legacy is True and records.get_app(old, "quiet").publish_legacy is False
    assert NUMBER in selfrollback.schema_ids(old.connection())


def test_the_backfill_runs_once(old):
    old.migrate()
    records.set_publish_legacy(old, "legacy", 0)  # the operator closed the ports
    assert old.migrate() == []
    assert flags(old)["legacy"] == 0  # a later start never grandfathers the app again


def test_the_column_is_not_null_and_defaults_to_zero(old):
    old.migrate()
    (col,) = [r for r in old.connection().execute("PRAGMA table_info(apps)") if r["name"] == "publish_legacy"]
    assert (col["type"], col["notnull"], col["dflt_value"]) == ("INTEGER", 1, "0")


def test_a_row_written_after_the_migration_is_never_grandfathered(old):
    old.migrate()
    seed(old, "fresh", "internal", True, True)  # installed on internal with rows: only the migration sets the flag
    assert flags(old)["fresh"] == 0 and records.get_app(old, "fresh").publish_legacy is False


def test_a_fresh_database_grandfathers_nothing(tmp_path):
    db = Database(tmp_path / "new.db")
    try:
        assert NUMBER in db.migrate()
        seed(db, "fresh", "internal", True, True)
        assert flags(db) == {"fresh": 0}
    finally:
        db.close()


def test_an_older_backup_restored_later_is_grandfathered_by_the_migration_that_follows(old, tmp_path):
    restored = tmp_path / "restored.db"
    with closing(sqlite3.connect(old.path)) as src, closing(sqlite3.connect(restored)) as dest:
        src.backup(dest)  # the database of a backup taken on the release before
    db = Database(restored)
    try:
        assert db.migrate() == [m[0] for m in load_migrations() if m[0] >= NUMBER]
        assert flags(db) == {"legacy": 1, "quiet": 0, "onlan": 0, "ondomain": 0, "gone": 0}
    finally:
        db.close()


def test_the_migration_is_forward_only_and_accretive():
    text = SQL.read_text(encoding="utf-8")
    assert re.search(r"drop|delete|trigger", text, re.IGNORECASE) is None  # the migration gate's own words
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("--"))
    statements = [" ".join(s.split()) for s in code.split(";") if s.strip()]
    assert [s.split()[0].upper() for s in statements] == ["ALTER", "UPDATE"]
    assert statements[0] == "ALTER TABLE apps ADD COLUMN publish_legacy INTEGER NOT NULL DEFAULT 0"
    assert statements[1].startswith("UPDATE apps SET publish_legacy = 1 WHERE installed = 1 AND exposure = 'internal'")
