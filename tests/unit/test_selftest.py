"""``cs selftest`` checks imports, manifests, migrations on a copy, and the settings."""

from __future__ import annotations

import hashlib
import sqlite3

from stackhull.cli import commands
from stackhull.core.db import Database
from stackhull.updates import selftest


def rows(state_dir, **kw) -> dict[str, tuple[bool, str]]:
    return {name: (ok, detail) for name, ok, detail in selftest.run(state_dir=state_dir.root, **kw)}


def test_without_a_database_the_migration_check_is_skipped_and_says_so(state_dir):
    got = rows(state_dir)
    assert all(ok for ok, _ in got.values())
    assert set(got) == {"imports", "manifests", "database"}
    assert got["database"][1] == "skipped, no database yet"
    assert not state_dir.db.exists()  # it never creates the live database


def test_a_live_database_is_checked_through_a_copy_and_left_untouched(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    db.close()
    before = hashlib.sha256(state_dir.db.read_bytes()).hexdigest()
    got = rows(state_dir)
    assert got["database"][0] and "applied to a copy" in got["database"][1]
    assert hashlib.sha256(state_dir.db.read_bytes()).hexdigest() == before


def test_an_explicit_db_copy_is_migrated_in_place(state_dir, tmp_path):
    copy = tmp_path / "copy.db"
    sqlite3.connect(copy).close()
    assert rows(state_dir, db_copy=copy)["database"][0]
    with sqlite3.connect(copy) as c:
        assert c.execute("SELECT count(*) FROM schema_version").fetchone()[0] > 0


def test_a_database_from_a_newer_version_fails_the_check(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    db.connection().execute("INSERT INTO schema_version VALUES (9990, '2026-01-01T00:00:00Z')")
    db.close()
    ok, detail = rows(state_dir)["database"]
    assert not ok and "DatabaseTooNew" in detail


def test_a_failing_check_does_not_stop_the_others(state_dir, monkeypatch):
    def boom() -> str:
        raise ImportError("no module named gone")

    monkeypatch.setattr(selftest, "_imports", boom)
    got = rows(state_dir)
    assert got["imports"] == (False, "ImportError: no module named gone")
    assert got["manifests"][0] and got["database"][0]


def test_the_command_exits_one_when_a_check_fails(state_dir, monkeypatch, capsys):
    monkeypatch.setattr(selftest, "run", lambda db_copy=None: [("imports", True, "9 modules"), ("database", False, "x")])
    assert commands.selftest(type("A", (), {"db_copy": None})()) == 1
    out = capsys.readouterr().out
    assert "ok   imports: 9 modules" in out and "FAIL database: x" in out
    monkeypatch.setattr(selftest, "run", lambda db_copy=None: [("imports", True, "9 modules")])
    assert commands.selftest(type("A", (), {"db_copy": None})()) == 0
