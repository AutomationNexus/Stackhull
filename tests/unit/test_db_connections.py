"""Per-thread connections do not outlive their thread (prod 2026-11-29: 490 leaked, fd limit hit)."""

import gc
import os
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

from stackhull.core.db import Database, OtherDatabasePresent


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.connection().execute("CREATE TABLE IF NOT EXISTS t (v INTEGER)")
    yield d
    d.close()


def test_a_new_connection_caps_the_wal_with_journal_size_limit(db):
    # A per-connection pragma, so every connection after the update carries it
    assert int(db.connection().execute("PRAGMA journal_size_limit").fetchone()[0]) == 67108864


def _churn(db: Database, n: int) -> list[sqlite3.Connection]:
    """Run ``n`` short-lived threads that each touch the DB once; return their connections."""
    seen: list[sqlite3.Connection] = []

    def work() -> None:
        conn = db.connection()
        conn.execute("SELECT count(*) FROM t").fetchone()
        seen.append(conn)

    for _ in range(n):
        t = threading.Thread(target=work)
        t.start()
        t.join()
    gc.collect()
    return seen


def _is_closed(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_a_dead_threads_connection_is_closed(db):
    conns = _churn(db, 50)
    assert all(_is_closed(c) for c in conns)


def test_the_registry_holds_only_live_threads(db):
    _churn(db, 200)
    box: dict[str, list[threading.Thread]] = {}

    def probe() -> None:
        db.connection()  # opening a connection sweeps the dead owners
        with db._lock:
            box["owners"] = [t for t, _ in db._all]

    t = threading.Thread(target=probe)
    t.start()
    t.join()
    owners = box["owners"]
    assert len(owners) == 2  # the fixture's thread and the probe; none of the 200 dead ones
    assert threading.current_thread() in owners


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc/self/fd is Linux-only")
def test_thread_churn_does_not_grow_open_db_descriptors(db):
    def db_fds() -> int:
        n = 0
        for fd in os.listdir("/proc/self/fd"):
            try:
                if Path(os.readlink(f"/proc/self/fd/{fd}")).name.startswith(db.path.name):
                    n += 1
            except OSError:
                pass
        return n

    _churn(db, 5)
    before = db_fds()
    _churn(db, 200)
    assert db_fds() <= before + 2  # was +400: two fds (db + wal) per dead thread


def test_a_live_threads_connection_survives_the_sweep_and_transactions_work(db):
    mine = db.connection()
    _churn(db, 20)
    assert db.connection() is mine and not _is_closed(mine)
    with db.transaction() as conn:
        conn.execute("INSERT INTO t VALUES (1)")
    assert mine.execute("SELECT count(*) FROM t").fetchone()[0] == 1


def test_a_live_worker_keeps_its_connection_while_others_churn(db):
    ready, release = threading.Event(), threading.Event()
    box: dict[str, object] = {}

    def worker() -> None:
        box["conn"] = db.connection()
        ready.set()
        release.wait(10)
        box["closed"] = _is_closed(box["conn"])  # type: ignore[arg-type]

    t = threading.Thread(target=worker)
    t.start()
    ready.wait(10)
    _churn(db, 20)
    release.set()
    t.join()
    assert box["closed"] is False


def test_close_closes_every_connection(state_dir):
    d = Database(state_dir.db)
    mine = d.connection()
    d.close()
    assert _is_closed(mine)
    assert not _is_closed(d.connection())  # usable again after close
    d.close()


class _FakeResource:
    RLIMIT_NOFILE = 7
    RLIM_INFINITY = -1

    def __init__(self, soft: int, hard: int) -> None:
        self.limits = (soft, hard)

    def getrlimit(self, _which: int) -> tuple[int, int]:
        return self.limits

    def setrlimit(self, _which: int, limits: tuple[int, int]) -> None:
        self.limits = limits


@pytest.mark.parametrize(
    ("soft", "hard", "want"),
    [
        (1024, 524288, (65536, 524288)),  # systemd default: raised to the target
        (1024, 4096, (4096, 4096)),  # capped at the hard limit
        (1024, -1, (65536, -1)),  # unlimited hard limit
        (100000, 524288, (100000, 524288)),  # never lowered
    ],
)
def test_serve_raises_the_soft_fd_limit(monkeypatch, soft, hard, want):
    from stackhull import cli

    fake = _FakeResource(soft, hard)
    monkeypatch.setitem(sys.modules, "resource", fake)
    cli.raise_fd_limit()
    assert fake.limits == want


def test_rollback_already_done_by_sqlite_does_not_mask_the_error(db):
    with pytest.raises(KeyError, match="boom"):
        with db.transaction() as conn:
            conn.execute("INSERT INTO t VALUES (1)")
            conn.execute("ROLLBACK")  # as SQLite does itself on SQLITE_FULL / IOERR
            raise KeyError("boom")
    with db.transaction() as conn:  # the depth was reset and nothing is left open
        conn.execute("INSERT INTO t VALUES (2)")
    assert [r[0] for r in db.connection().execute("SELECT v FROM t")] == [2]


class _FailingCommit:
    """Wraps a connection; ``COMMIT`` raises (the C type cannot be patched per instance)."""

    def __init__(self, real: sqlite3.Connection) -> None:
        self._real = real

    @property
    def in_transaction(self) -> bool:
        return self._real.in_transaction

    def execute(self, sql, *args):
        if sql == "COMMIT":
            raise sqlite3.OperationalError("disk I/O error")
        return self._real.execute(sql, *args)


def test_a_failed_commit_is_rolled_back_and_the_thread_can_begin_again(db):
    real = db.connection()
    db._local.conn = _FailingCommit(real)
    try:
        with pytest.raises(sqlite3.OperationalError, match="disk I/O"):
            with db.transaction() as conn:
                conn.execute("INSERT INTO t VALUES (1)")
    finally:
        db._local.conn = real
    assert not real.in_transaction
    with db.transaction() as conn:
        conn.execute("INSERT INTO t VALUES (2)")
    assert [r[0] for r in real.execute("SELECT v FROM t")] == [2]


def test_nested_transactions_join_and_a_nested_error_rolls_everything_back(db):
    with db.transaction() as outer:
        outer.execute("INSERT INTO t VALUES (1)")
        with db.transaction() as inner:
            assert inner is outer
            inner.execute("INSERT INTO t VALUES (2)")
    assert db.connection().execute("SELECT count(*) FROM t").fetchone()[0] == 2
    with pytest.raises(RuntimeError):
        with db.transaction() as outer:
            outer.execute("INSERT INTO t VALUES (3)")
            with db.transaction() as inner:
                inner.execute("INSERT INTO t VALUES (4)")
                raise RuntimeError("nested")
    assert db.connection().execute("SELECT count(*) FROM t").fetchone()[0] == 2


class _BrokenRollback:
    """A connection whose transaction stays open and whose ROLLBACK raises."""

    in_transaction = True

    def __init__(self) -> None:
        self.closed = False

    def execute(self, sql, *args):
        if sql == "ROLLBACK":
            raise sqlite3.OperationalError("disk I/O error")

    def close(self) -> None:
        self.closed = True


def test_a_rollback_that_fails_discards_the_connection_and_keeps_the_original_error(db):
    real = db.connection()
    fake = _BrokenRollback()
    db._local.conn = fake
    db._all.append((threading.current_thread(), fake))
    with pytest.raises(KeyError, match="boom"):
        with db.transaction():
            raise KeyError("boom") from None
    # the BEGIN above went to the fake, which accepts anything but ROLLBACK
    assert fake.closed and db._local.conn is None
    assert all(e[1] is not fake for e in db._all)
    fresh = db.connection()  # a new connection, not "cannot start a transaction within a transaction"
    assert fresh is not fake
    with db.transaction() as conn:
        conn.execute("INSERT INTO t VALUES (9)")
    real.close()


def test_rollback_on_a_closed_connection_does_not_mask_the_error(db):
    conn = db.connection()
    with pytest.raises(KeyError, match="boom"):
        with db.transaction():
            conn.close()
            raise KeyError("boom")


def test_open_connections_counts_live_owners_only(db):
    base = db.open_connections()
    _churn(db, 5)  # five threads came and went
    assert db.open_connections() == base  # dead owners are listed until the next sweep but not counted


def test_no_database_is_created_beside_another_one(state_dir):
    other = state_dir.db.with_name("other.db")
    other.write_bytes(b"")
    with pytest.raises(OtherDatabasePresent, match="other.db"):
        Database(state_dir.db)
    assert not state_dir.db.exists()  # nothing was created


def test_an_existing_database_opens_beside_another_one(state_dir):
    Database(state_dir.db).close()
    state_dir.db.with_name("other.db").write_bytes(b"")
    d = Database(state_dir.db)
    d.connection().execute("SELECT 1")
    d.close()


def test_other_databases_may_be_created_side_by_side(tmp_path):
    for name in ("a.db", "b.db"):
        Database(tmp_path / name).close()
    assert sorted(p.name for p in tmp_path.glob("*.db")) == ["a.db", "b.db"]


def test_side_files_and_subdirectories_do_not_block_a_new_database(state_dir):
    for name in (f"{state_dir.db.name}-wal", f"{state_dir.db.name}.restore"):
        state_dir.db.with_name(name).write_bytes(b"")
    (state_dir.root / "selfupdate" / "x").mkdir(parents=True, exist_ok=True)
    (state_dir.root / "selfupdate" / "x" / "copy.db").write_bytes(b"")
    Database(state_dir.db).close()
    assert state_dir.db.is_file()
