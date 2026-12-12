"""The stored dry-run reports (newest 20, latest, get)."""

from __future__ import annotations

import json

import pytest

from stackhull.core.db import Database
from stackhull.migrate import reports


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "cs.db")
    d.migrate()
    yield d
    d.close()


def report(n: int, blockers: int = 0) -> dict:
    return {"id": f"id-{n:03d}", "generated_at": "2030-01-01T00:00:00+00:00", "v1_version": "0.1.5",
            "plan_hash": f"hash-{n}", "blockers": [{"code": "x"}] * blockers, "stored": False,
            "stored_hint": "cli only"}  # fmt: skip


def test_store_marks_stored_and_round_trips(db):
    doc = reports.store_report(db, report(1, blockers=2), "job")
    assert doc["stored"] is True and "stored_hint" not in doc
    assert reports.get_report(db, "id-001") == doc
    row = db.connection().execute("SELECT * FROM migrate_reports").fetchone()
    assert (row["source"], row["blocker_count"], row["plan_hash"]) == ("job", 2, "hash-1")
    assert json.loads(row["report_json"]) == doc


def test_an_unknown_id_and_an_empty_store_are_none(db):
    assert reports.latest_report(db) is None and reports.get_report(db, "nope") is None


def test_latest_is_the_newest_stored(db):
    for n in (1, 2, 3):
        reports.store_report(db, report(n), "cli")
    assert reports.latest_report(db)["id"] == "id-003"


def test_only_the_newest_20_are_kept(db):
    for n in range(1, 26):
        reports.store_report(db, report(n), "cli")
    ids = [r["id"] for r in db.connection().execute("SELECT id FROM migrate_reports ORDER BY rowid")]
    assert ids == [f"id-{n:03d}" for n in range(6, 26)]
    assert reports.get_report(db, "id-005") is None and reports.latest_report(db)["id"] == "id-025"


def test_a_bad_source_is_refused(db):
    with pytest.raises(Exception, match="CHECK"):
        reports.store_report(db, report(1), "other")
