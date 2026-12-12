"""Migration 2160 adds ``deployment_files``, forward-only and with no backfill."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest

from stackhull.core.db import Database, load_migrations
from stackhull.lifecycle import records
from stackhull.updates import selfrollback

NUMBER = 2160
SQL = Path(__file__).parents[2] / "src" / "stackhull" / "core" / "migrations" / "2160_deployment_files.sql"


def seed(db):
    records.upsert_app(db, "web", options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(db, "web", 1)
    return records.insert_deployment(
        db, "web", rev=1, image_refs={"main": {"repo": "example.com/web", "tag": "1", "digest": "sha256:x"}},
        render_hash="sha256:" + "a" * 64, status="active",
    )  # fmt: skip


@pytest.fixture
def old(tmp_path):
    """A database as the release before left it: every migration below 2160, with one app and deployment."""
    db = Database(tmp_path / "old.db")
    db.migrate([m for m in load_migrations() if m[0] < NUMBER])
    seed(db)
    yield db
    db.close()


def test_the_release_before_has_no_such_table(old):
    names = {r["name"] for r in old.connection().execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "deployment_files" not in names and NUMBER not in selfrollback.schema_ids(old.connection())


def test_the_migration_adds_an_empty_forward_only_table(old):
    applied = old.migrate()
    assert applied[0] == NUMBER  # everything below 2160 is already in; later migrations may follow

    assert old.connection().execute("SELECT count(*) FROM deployment_files").fetchone()[0] == 0
    assert NUMBER in selfrollback.schema_ids(old.connection())
    assert old.migrate() == []


def test_replace_and_read_round_trip(old):
    old.migrate()
    dep = records.active_deployment(old, "web").id
    rows = [
        records.FileRecord(".env", "sha256:" + "b" * 64, 12, 0o600),
        records.FileRecord("compose.yml", "sha256:" + "c" * 64, 34, 0o600),
        records.FileRecord("files/conf/app.conf", "sha256:" + "d" * 64, 56, 0o640),
    ]
    records.replace_deployment_files(old, dep, rows)
    assert records.deployment_files(old, dep) == sorted(rows, key=lambda r: r.path)


def test_an_empty_replacement_clears_the_baseline(old):
    old.migrate()
    dep = records.active_deployment(old, "web").id
    records.replace_deployment_files(old, dep, [records.FileRecord(".env", "sha256:" + "b" * 64, 12, 0o600)])
    records.replace_deployment_files(old, dep, [])
    assert records.deployment_files(old, dep) is None


def test_an_unknown_deployment_is_refused_by_the_foreign_key(old):
    old.migrate()
    with pytest.raises(sqlite3.IntegrityError):
        records.replace_deployment_files(old, 9999, [records.FileRecord(".env", "sha256:" + "b" * 64, 12, 0o600)])


def test_the_migration_is_forward_only():
    text = SQL.read_text(encoding="utf-8")
    assert re.search(r"drop|delete|update|trigger", text, re.IGNORECASE) is None  # the migration gate's own words
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("--"))
    statements = [" ".join(s.split()) for s in code.split(";") if s.strip()]
    assert [s.split()[0].upper() for s in statements] == ["CREATE"]
    assert statements[0].startswith("CREATE TABLE deployment_files (")
