"""SQLite access: per-thread connections, transactions and numbered migrations."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import weakref
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

from stackhull.core import naming

log = logging.getLogger(__name__)
_MIGRATION_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
Migration = tuple[int, str]  # (id, sql)


class DatabaseTooNew(RuntimeError):
    """The database records a migration this code does not know (a downgrade)."""


class OtherDatabasePresent(RuntimeError):
    """The manager database is missing, but its directory holds another ``*.db``.

    Creating an empty database there would start the manager with no apps, users or settings beside
    the real one (for example after the file name changed), so the open is refused instead.
    """


def now_iso() -> str:
    """UTC ISO-8601 timestamp with a trailing ``Z``."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def load_migrations() -> list[Migration]:
    """Read the packaged ``core/migrations/*.sql`` files, ascending by id."""
    found: dict[int, str] = {}
    for entry in resources.files("stackhull.core.migrations").iterdir():
        m = _MIGRATION_RE.match(entry.name)
        if m:
            mid = int(m.group(1))
            if mid in found:
                raise RuntimeError(f"duplicate migration id {mid:04d}")
            found[mid] = entry.read_text(encoding="utf-8")
    return sorted(found.items())


class _Slot:
    """Lives in one thread's ``threading.local``; its finaliser closes that thread's connection."""


def _alive(thread: threading.Thread) -> bool:
    try:
        return thread.is_alive()
    except Exception:  # an odd Thread object must not break every new connection; treat it as dead
        return False


class Database:
    """One SQLite file with one connection per thread.

    A connection lives as long as its thread. Short-lived threads (anyio threadpool workers,
    which exit after 10 s idle, and per-hook and other one-off threads) open one each, so a dead
    thread's connection must be closed. Otherwise every one leaks two descriptors (``cs.db`` and
    ``cs.db-wal``) until the process hits its fd limit (prod, 2026-11-29: 490 leaked in 3.7 days).
    Two mechanisms close it: a finaliser tied to the thread's local slot, and a sweep of dead
    owners each time a new connection opens. Open descriptors then track peak concurrency.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if self.path.name == naming.DB_FILE and not self.path.exists():
            others = sorted(p.name for p in self.path.parent.glob("*.db") if p.name != self.path.name)
            if others:
                raise OtherDatabasePresent(
                    f"{self.path.name} does not exist but {self.path.parent} holds {', '.join(others)}; "
                    "refusing to create a new, empty database beside it"
                )
        # SQLite gives -wal/-shm the main file's mode, so pre-create it at 0600.
        os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
        os.chmod(self.path, 0o600)
        self._local = threading.local()
        self._all: list[tuple[threading.Thread, sqlite3.Connection]] = []
        self._lock = threading.Lock()

    def connection(self) -> sqlite3.Connection:
        """Return this thread's connection, opening it on first use."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)  # close() may run elsewhere
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA journal_size_limit=67108864")  # cap the WAL at 64 MiB per connection
            self._local.conn = conn
            self._local.depth = 0
            self._local.slot = slot = _Slot()
            closer = weakref.finalize(slot, conn.close)  # runs when this thread's local storage is freed
            closer.atexit = False  # never close a connection a still-running thread uses at interpreter exit
            owner = threading.current_thread()
            with self._lock:
                live, dead = [], []
                for entry in self._all:
                    (live if _alive(entry[0]) else dead).append(entry)
                live.append((owner, conn))
                self._all = live
            for _, old in dead:
                old.close()
        return conn

    def open_connections(self) -> int:
        """Count connections whose owner thread is alive (read-only; a dead owner stays listed until the next sweep)."""
        with self._lock:
            return sum(1 for thread, _ in self._all if _alive(thread))

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` .. commit/rollback; a nested call joins the outer one."""
        conn = self.connection()
        if self._local.depth:
            yield conn
            return
        conn.execute("BEGIN IMMEDIATE")
        self._local.depth = 1
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            self._rollback(conn)  # the original exception (or the COMMIT error) always propagates
            raise
        finally:
            self._local.depth = 0

    def _rollback(self, conn: sqlite3.Connection) -> None:
        """Roll back only if a transaction is still open; SQLite may already have done it itself.

        Never raises: the caller re-raises the original exception. If the transaction cannot be
        ended, the connection is discarded so the thread's next transaction gets a fresh one.
        """
        try:
            if not conn.in_transaction:
                return
            conn.execute("ROLLBACK")
        except sqlite3.Error as exc:
            log.warning("rollback failed: %s: %s", type(exc).__name__, exc)
            self._discard(conn)

    def _discard(self, conn: sqlite3.Connection) -> None:
        """Drop a connection whose transaction is stuck open; closing it releases the write lock."""
        try:
            stuck = conn.in_transaction
        except sqlite3.Error:
            stuck = True
        if not stuck:
            return
        if getattr(self._local, "conn", None) is conn:
            self._local.conn = None
        with self._lock:
            self._all = [e for e in self._all if e[1] is not conn]
        try:
            conn.close()
        except sqlite3.Error as exc:
            log.warning("closing a stuck connection failed: %s: %s", type(exc).__name__, exc)

    def migrate(self, migrations: Sequence[Migration] | None = None) -> list[int]:
        """Apply every migration id not yet recorded, ascending; return the new ids."""
        migrations = load_migrations() if migrations is None else sorted(migrations)
        conn = self.connection()
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'"
        ).fetchone()
        applied = (
            {r[0] for r in conn.execute("SELECT version FROM schema_version")}
            if has_table
            else set()
        )
        unknown = applied - {mid for mid, _ in migrations}
        if unknown:
            raise DatabaseTooNew(
                f"database has unknown migrations {sorted(unknown)}; refusing to start"
            )
        done = []
        for mid, sql in migrations:
            if mid in applied:
                continue
            script = (
                f"BEGIN;\n{sql}\n;INSERT INTO schema_version(version, applied_at) "  # nosec B608 - int id, fixed-format ts
                f"VALUES ({int(mid)}, '{now_iso()}');\nCOMMIT;"
            )
            try:
                conn.executescript(script)
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            done.append(mid)
        return done

    def close(self) -> None:
        """Close every connection this object opened.

        Only safe once no other thread is using this ``Database`` (shutdown): a connection opened
        concurrently can be closed by its finaliser when the old thread-local storage is dropped.
        """
        with self._lock:
            entries, self._all = self._all, []
        for _, conn in entries:
            conn.close()
        self._local = threading.local()
