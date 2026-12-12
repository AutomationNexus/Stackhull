"""Retention: every table classified, the nightly prune, the orphan sweep and the WAL bound.

These tests are written to fail on the code before retention existed: there is no registry, no ``retention.run``,
no orphan sweep and no checkpoint.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.core import hostchecks, jobs, retention
from stackhull.core.db import load_migrations

# --- helpers ------------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def _insert(conn: sqlite3.Connection, table: str, **cols: object) -> None:
    names = ", ".join(cols)
    marks = ", ".join("?" for _ in cols)
    conn.execute(f"INSERT INTO {table}({names}) VALUES ({marks})", tuple(cols.values()))


def _copy_db(src: Path, dst: Path) -> None:
    source, target = sqlite3.connect(src), sqlite3.connect(dst)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


# ``CREATE [TEMP] TABLE [IF NOT EXISTS] x`` / ``DROP TABLE x`` / ``ALTER TABLE x RENAME TO y`` in order.
_STMT = re.compile(
    r"CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<create>[A-Za-z0-9_]+)"
    r"|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?P<drop>[A-Za-z0-9_]+)"
    r"|ALTER\s+TABLE\s+(?P<old>[A-Za-z0-9_]+)\s+RENAME\s+TO\s+(?P<new>[A-Za-z0-9_]+)",
    re.IGNORECASE,
)


def _created_tables(sqls: list[str]) -> set[str]:
    """Return the tables every migration leaves behind, in file order (drops and renames applied)."""
    tables: set[str] = set()
    for sql in sqls:
        body = re.sub(r"--[^\n]*", "", sql)  # a comment may name a table
        for m in _STMT.finditer(body):
            if m.group("create"):
                tables.add(m.group("create"))
            elif m.group("drop"):
                tables.discard(m.group("drop"))
            else:
                tables.discard(m.group("old"))
                tables.add(m.group("new"))
    return tables


def _symlink(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:  # Windows without developer mode
        pytest.skip(f"symlinks are unavailable: {exc}")


# --- 1. classification --------------------------------------------------------------------


def test_every_table_is_classified(fresh_db, tmp_path):
    db = fresh_db(tmp_path / "classify.db")
    try:
        live = {
            r[0]
            for r in db.connection().execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
    finally:
        db.close()
    parsed = _created_tables([sql for _id, sql in load_migrations()])
    assert parsed == live  # the parse matches the database
    assert retention.unclassified(live) == set()
    assert set(retention.TABLES) <= live  # and every registry entry names a real table


def test_the_classifier_catches_an_unclassified_table(tmp_path):
    planted = tmp_path / "9999_surprise.sql"
    planted.write_text("CREATE TABLE surprise (id INTEGER);\n", encoding="utf-8")
    parsed = _created_tables([sql for _id, sql in load_migrations()] + [planted.read_text(encoding="utf-8")])
    assert "surprise" in retention.unclassified(parsed)


# --- 2. prune rules -----------------------------------------------------------------------


def test_prune_rules_delete_exactly_the_old_rows(rt):
    now = datetime.now(UTC)
    epoch = time.time()
    window = 900.0
    with rt.db.transaction() as conn:
        # sessions: one live, one expired
        _insert(conn, "sessions", id_hash="live", kind="admin", login_id="a", created_at=_iso(now),
                last_seen=_iso(now), expires_at=_iso(now + timedelta(hours=1)))
        _insert(conn, "sessions", id_hash="dead", kind="admin", login_id="b", created_at=_iso(now),
                last_seen=_iso(now), expires_at=_iso(now - timedelta(hours=1)))
        # login_challenges: 6-minute TTL + 1 minute of slack
        _insert(conn, "login_challenges", id_hash="fresh", created_at=_iso(now - timedelta(minutes=1)))
        _insert(conn, "login_challenges", id_hash="old", created_at=_iso(now - timedelta(hours=1)))
        # login_limit: a locked address is protected, a stale one is not, a fresh failure is kept
        _insert(conn, "login_limit", key="locked", fails="[]", until=epoch + 600, last_fail=epoch - 2 * window)
        _insert(conn, "login_limit", key="stale", fails="[]", until=epoch - 10, last_fail=epoch - 2 * window)
        _insert(conn, "login_limit", key="recent", fails="[]", until=0.0, last_fail=epoch - 10)
        # setup_tokens: used-old dies, used-new is kept, unused-expired-old dies, unexpired is protected
        _insert(conn, "setup_tokens", token_hash="used_old", created_at=_iso(now),
                expires_at=_iso(now), used_at=_iso(now - timedelta(days=40)))
        _insert(conn, "setup_tokens", token_hash="used_new", created_at=_iso(now),
                expires_at=_iso(now), used_at=_iso(now - timedelta(days=1)))
        _insert(conn, "setup_tokens", token_hash="unused_dead", created_at=_iso(now),
                expires_at=_iso(now - timedelta(days=40)))
        _insert(conn, "setup_tokens", token_hash="unused_live", created_at=_iso(now),
                expires_at=_iso(now + timedelta(days=1)))
        # net_grants: only a revoked row is pruned; an active or unprocessed one is not
        common = {"tool": "sonarr", "app": "radarr", "network": "cs-a", "actor": "operator"}
        _insert(conn, "net_grants", expires_at=_iso(now), created_at=_iso(now), revoked_at=_iso(now - timedelta(days=40)),
                **common)
        _insert(conn, "net_grants", expires_at=_iso(now), created_at=_iso(now), revoked_at=_iso(now - timedelta(days=1)),
                **common)
        _insert(conn, "net_grants", expires_at=_iso(now + timedelta(days=1)), created_at=_iso(now), revoked_at=None,
                **common)
        _insert(conn, "net_grants", expires_at=_iso(now - timedelta(days=1)), created_at=_iso(now), revoked_at=None,
                **common)

    counts = retention.run(rt)
    assert counts == {
        "sessions": 1,
        "login_challenges": 1,
        "login_limit": 1,
        "setup_tokens": 2,
        "net_grants": 1,
    }

    conn = rt.db.connection()
    sessions = {r[0] for r in conn.execute("SELECT id_hash FROM sessions")}
    challenges = {r[0] for r in conn.execute("SELECT id_hash FROM login_challenges")}
    limits = {r[0] for r in conn.execute("SELECT key FROM login_limit")}
    tokens = {r[0] for r in conn.execute("SELECT token_hash FROM setup_tokens")}
    grants = [r[0] for r in conn.execute("SELECT revoked_at FROM net_grants ORDER BY id")]
    assert sessions == {"live"}
    assert challenges == {"fresh"}
    assert limits == {"locked", "recent"}
    assert tokens == {"used_new", "unused_live"}
    assert len(grants) == 3 and sum(g is None for g in grants) == 2  # both unprocessed/active grants stay

    assert retention.run(rt) == {"sessions": 0, "login_challenges": 0, "login_limit": 0,
                                 "setup_tokens": 0, "net_grants": 0}  # idempotent


# --- 3. activity is untouchable -----------------------------------------------------------


def test_activity_is_never_pruned(rt):
    now = _iso(datetime.now(UTC))
    with rt.db.transaction() as conn:
        for i in range(5):
            _insert(conn, "activity", ts=now, actor="system", action=f"test.row.{i}", detail_json="{}")
        before = [(r[0], r[1]) for r in conn.execute("SELECT id, action FROM activity ORDER BY id")]

    with pytest.raises(sqlite3.IntegrityError, match="activity is append-only"):
        rt.db.connection().execute("DELETE FROM activity")

    with pytest.raises(ValueError):
        retention.register(retention.Entry("activity", "prune", "no", retention.Rule(age_days=1)))
    assert "activity" not in {t for t, e in retention.TABLES.items() if e.kind == "prune"}

    retention.run(rt)
    after = [(r[0], r[1]) for r in rt.db.connection().execute("SELECT id, action FROM activity ORDER BY id")]
    assert after == before


# --- 4. orphan job files ------------------------------------------------------------------


def test_orphan_job_files_are_swept_safely(rt):
    jobs_dir = rt.paths.jobs
    now = time.time()
    old, recent = now - 8 * 86400, now - 6 * 86400

    def touch(name: str, ts: float) -> Path:
        p = jobs_dir / name
        p.write_text("x", encoding="utf-8")
        os.utime(p, (ts, ts))
        return p

    with rt.db.transaction() as conn:
        _insert(conn, "jobs", id=9, kind="t", status="succeeded", created_at=_iso(datetime.now(UTC)),
                actor="system", log_path="jobs/9.log")

    gone = [touch("7.log", old), touch("7.lock", old)]
    kept = [touch("8.log", recent), touch("9.log", old), touch("runner.lock", old), touch("notes.txt", old)]
    link = jobs_dir / "10.log"
    _symlink(jobs_dir / "notes.txt", link)

    assert retention.sweep_orphan_job_files(rt) == 2
    assert not any(p.exists() for p in gone)
    assert all(p.exists() for p in kept)
    assert link.is_symlink()  # a symlink is never a candidate


def test_the_orphan_sweep_is_capped(rt):
    jobs_dir = rt.paths.jobs
    old = time.time() - 8 * 86400
    for i in range(retention.ORPHAN_MAX + 5):
        p = jobs_dir / f"{1_000_000 + i}.log"
        p.write_text("x", encoding="utf-8")
        os.utime(p, (old, old))
    assert retention.sweep_orphan_job_files(rt) == retention.ORPHAN_MAX
    left = sum((jobs_dir / f"{1_000_000 + i}.log").exists() for i in range(retention.ORPHAN_MAX + 5))
    assert left == 5


# --- 5. WAL -------------------------------------------------------------------------------


def test_the_nightly_prune_truncates_the_wal(rt, runner):
    now = _iso(datetime.now(UTC))
    with rt.db.transaction() as conn:  # grow the WAL
        for _ in range(400):
            _insert(conn, "activity", ts=now, actor="system", action="test.wal", detail_json='{"pad": "' + "x" * 200 + '"}')
    wal = Path(str(rt.paths.db) + "-wal")
    assert wal.exists() and wal.stat().st_size > 0

    rec = runner.run_inline("jobs.prune", {}, actor="scheduler")
    assert rec.status == "succeeded"
    assert wal.stat().st_size < 65536  # TRUNCATE leaves only the post-checkpoint status write


def test_a_blocked_checkpoint_is_logged_not_raised(rt, runner):
    reader = sqlite3.connect(rt.paths.db, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM jobs").fetchone()  # a read mark in the WAL
    try:
        rec = runner.run_inline("jobs.prune", {}, actor="scheduler")
    finally:
        reader.execute("ROLLBACK")
        reader.close()
    assert rec.status == "succeeded"
    lines, _ = runner.read_log(rec.id)
    assert any("checkpoint skipped" in line for line in lines)


# --- 6. doctor ----------------------------------------------------------------------------


def test_db_size_reports_numbers_only(rt):
    res = hostchecks.check_db_size(SimpleNamespace(db=rt.db, paths=rt.paths))
    assert res.status == "ok"
    assert set(res.data) == {"db_bytes", "wal_bytes", "free_bytes"}
    assert all(isinstance(v, int) for v in res.data.values())
    assert str(rt.paths.db) not in res.summary


def test_db_size_warns_on_a_large_wal(rt, monkeypatch):
    monkeypatch.setattr(hostchecks, "_file_bytes",
                        lambda p: 300 * 1024 * 1024 if str(p).endswith("-wal") else 1024)
    res = hostchecks.check_db_size(SimpleNamespace(db=rt.db, paths=rt.paths))
    assert res.status == "warn"
    assert res.data["wal_bytes"] == 300 * 1024 * 1024


@pytest.mark.parametrize("ctx", [
    SimpleNamespace(db=None, paths=None),
    SimpleNamespace(db=None, paths=SimpleNamespace(db=Path("/nonexistent/cs.db"))),
], ids=["no-db-no-paths", "missing-file"])
def test_db_size_never_fails_without_a_database(ctx):
    res = hostchecks.check_db_size(ctx)
    assert res.status == "ok"
    assert res.data == {"db_bytes": 0, "wal_bytes": 0, "free_bytes": 0}


def test_db_size_never_fails_on_an_unreadable_file(tmp_path):
    garbage = tmp_path / "not-a-db.sqlite"
    garbage.write_bytes(b"this is not a sqlite database")
    res = hostchecks.check_db_size(
        SimpleNamespace(db=None, paths=SimpleNamespace(db=garbage)))
    assert res.status == "ok"
    assert res.data == {"db_bytes": 0, "wal_bytes": 0, "free_bytes": 0}
    assert str(garbage) not in res.summary


# --- 7. self-rollback unaffected ----------------------------------------------------------


def test_self_rollback_is_unaffected(rt, runner, tmp_path):
    from stackhull.updates import selfrollback

    assert "jobs.prune" in selfrollback.SAFE_JOBS
    assert "jobs.prune" in jobs._KINDS

    now = datetime.now(UTC)
    with rt.db.transaction() as conn:
        _insert(conn, "sessions", id_hash="live", kind="admin", login_id="a", created_at=_iso(now),
                last_seen=_iso(now), expires_at=_iso(now + timedelta(hours=1)))
        _insert(conn, "sessions", id_hash="dead", kind="admin", login_id="b", created_at=_iso(now),
                last_seen=_iso(now), expires_at=_iso(now - timedelta(hours=1)))
    backup = tmp_path / "pre.db"
    _copy_db(rt.paths.db, backup)

    before = selfrollback.security_changed(rt.db.connection(), backup)
    rec = runner.run_inline("jobs.prune", {}, actor="scheduler")
    after = selfrollback.security_changed(rt.db.connection(), backup)
    assert before is False and after is False  # an expired, pruned session is not a "security change"
    assert rec.status == "succeeded"
    started = rt.db.connection().execute(
        "SELECT COUNT(*) FROM activity WHERE action LIKE 'job.jobs.prune.%'").fetchone()[0]
    assert started == 0  # a quiet scheduler run writes no start/end activity row


# --- 8. one failing rule does not stop the rest -------------------------------------------


def test_one_failing_rule_does_not_stop_the_rest(rt, runner, monkeypatch):
    now = datetime.now(UTC)
    epoch = time.time()
    with rt.db.transaction() as conn:
        _insert(conn, "sessions", id_hash="dead", kind="admin", login_id="a", created_at=_iso(now),
                last_seen=_iso(now), expires_at=_iso(now - timedelta(hours=1)))
        _insert(conn, "login_limit", key="stale", fails="[]", until=epoch - 10, last_fail=epoch - 2 * 900.0)

    real_delete = retention._delete

    def failing(conn, table, rule, params):
        if table == "login_limit":
            raise RuntimeError("boom")
        return real_delete(conn, table, rule, params)

    monkeypatch.setattr(retention, "_delete", failing)
    rec = runner.run_inline("jobs.prune", {}, actor="scheduler")

    assert rec.status == "succeeded"
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_limit").fetchone()[0] == 1
    assert rt.db.connection().execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    lines, _ = runner.read_log(rec.id)
    assert any("login_limit" in line and "failed" in line for line in lines)
