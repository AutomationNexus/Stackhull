"""The login lockout survives a restart (``login_limit``, migration 2063).

The limiter kept its records in memory, so restarting the service refunded an attacker's
failures. These tests drive one limiter, build a second one on the same database (a restart in
the way the app does it: ``bind`` after migrations) and check the lock is still there.
"""

from __future__ import annotations

import pytest
from _auth_helpers import freeze

from stackhull.core.auth import PER_IP, WINDOW, LoginLimiter
from stackhull.core.db import Database

IP = "192.168.1.9"


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def rows(db: Database) -> dict[str, tuple]:
    return {
        r["key"]: (r["fails"], r["strikes"], r["until"])
        for r in db.connection().execute("SELECT key, fails, strikes, until FROM login_limit")
    }


def lock_ip(limiter: LoginLimiter, ip: str = IP, n: int = PER_IP) -> None:
    for _ in range(n):
        limiter.fail(ip)


def test_lock_survives_a_restart(db, monkeypatch):
    freeze(monkeypatch)
    first = LoginLimiter(db)
    lock_ip(first)
    assert first.check(IP) == 61  # the 5th failure earned the first lock

    second = LoginLimiter(db)  # a restart: new process, same database
    assert second.check(IP) == 61
    assert IP in rows(db)


def test_failures_below_the_lock_survive_too(db, monkeypatch):
    """Three failures then a restart must not refund two fresh guesses: the next two lock."""
    freeze(monkeypatch)
    first = LoginLimiter(db)
    lock_ip(first, n=PER_IP - 2)
    assert first.check(IP) == 0

    second = LoginLimiter(db)
    lock_ip(second, n=2)
    assert second.check(IP) == 61


def test_a_success_clears_the_persisted_record(db, monkeypatch):
    freeze(monkeypatch)
    first = LoginLimiter(db)
    lock_ip(first)
    first.success(IP)
    assert LoginLimiter(db).check(IP) == 0
    assert IP not in rows(db)


def test_the_global_ceiling_survives_a_restart(db, monkeypatch):
    freeze(monkeypatch)
    first = LoginLimiter(db)
    for i in range(5):  # four failures each from five addresses: no per-IP lock, 20 counted
        lock_ip(first, ip=f"172.30.0.{10 + i}", n=4)
    assert first.check("10.0.0.1") == 61  # the global lock covers a never-seen address

    assert LoginLimiter(db).check("10.0.0.1") == 61


def test_quiet_rows_are_pruned(db, monkeypatch):
    clock = freeze(monkeypatch)
    limiter = LoginLimiter(db)
    limiter.fail(IP)
    assert IP in rows(db)

    clock.advance(seconds=WINDOW + 1)
    limiter.fail("172.30.0.99")  # any later failure prunes what has been quiet for a window
    assert IP not in rows(db)
    assert limiter.check(IP) == 0


def test_an_unbound_limiter_stays_memory_only(monkeypatch):
    freeze(monkeypatch)
    limiter = LoginLimiter()
    lock_ip(limiter)
    assert limiter.check(IP) == 61
    limiter.success(IP)
    assert limiter.check(IP) == 0
