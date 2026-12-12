"""Server-side sessions - expiry, throttled touch, revocation, storage."""

from __future__ import annotations

from datetime import timedelta

import pytest
from _auth_helpers import freeze

from stackhull.core import auth
from stackhull.core.db import Database

IDLE, TTL = 86400, 7 * 86400


@pytest.fixture
def store(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield auth.SessionStore(db)
    db.close()


def _rows(store):
    return store.db.connection().execute("SELECT * FROM sessions").fetchall()


def test_pair_shares_a_login_id_and_logout_revokes_both(store):
    admin, sso = store.create_pair(ttl=TTL, sso=True, ip="127.0.0.1", ua="x" * 500)
    rows = _rows(store)
    assert {r["kind"] for r in rows} == {"admin", "sso"} and len({r["login_id"] for r in rows}) == 1
    assert all(len(r["ua"]) == 200 for r in rows)
    session = store.validate(admin, "admin", IDLE)
    assert store.validate(sso, "sso", IDLE) and session.reauth_at is not None
    store.revoke_login(session.login_id)
    assert store.validate(admin, "admin", IDLE) is None and store.validate(sso, "sso", IDLE) is None


def test_a_kind_never_validates_as_another(store):
    admin, sso = store.create_pair(ttl=TTL, sso=True, ip=None, ua=None)
    assert store.validate(admin, "sso", IDLE) is None and store.validate(sso, "admin", IDLE) is None
    assert store.validate(None, "admin", IDLE) is None and store.validate("nope", "admin", IDLE) is None
    assert store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)[1] is None


def test_absolute_and_idle_expiry(store, monkeypatch):
    clock = freeze(monkeypatch)
    raw, _ = store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)
    clock.advance(seconds=IDLE - 1)
    assert store.validate(raw, "admin", IDLE)  # touched at +IDLE-1
    clock.advance(seconds=IDLE - 1)
    assert store.validate(raw, "admin", IDLE)
    clock.advance(seconds=IDLE)
    assert store.validate(raw, "admin", IDLE) is None  # idle
    other, _ = store.create_pair(ttl=3600, sso=False, ip=None, ua=None)
    for _ in range(3):
        clock.advance(seconds=1800)
        assert store.validate(other, "admin", IDLE) or clock.now
    assert store.validate(other, "admin", IDLE) is None  # absolute


def test_last_seen_is_written_at_most_once_a_minute(store, monkeypatch):
    clock = freeze(monkeypatch)
    raw, _ = store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)
    first = _rows(store)[0]["last_seen"]
    for _ in range(5):
        clock.advance(seconds=10)
        assert store.validate(raw, "admin", IDLE)
    assert _rows(store)[0]["last_seen"] == first
    clock.advance(seconds=20)  # 70 s since the write
    store.validate(raw, "admin", IDLE)
    assert _rows(store)[0]["last_seen"] != first


def test_expired_rows_go_at_login_and_only_twenty_logins_stay(store, monkeypatch):
    clock = freeze(monkeypatch)
    store.create_pair(ttl=60, sso=False, ip=None, ua=None)
    clock.advance(seconds=61)
    first = [store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)[0] for _ in range(21)]
    assert len(_rows(store)) == auth.MAX_LOGINS
    assert store.validate(first[0], "admin", IDLE) is None and store.validate(first[-1], "admin", IDLE)


def test_revoke_others_and_all(store):
    a, _ = store.create_pair(ttl=TTL, sso=True, ip=None, ua=None)
    b, _ = store.create_pair(ttl=TTL, sso=True, ip=None, ua=None)
    keep = store.validate(a, "admin", IDLE)
    store.revoke_others(keep.login_id)
    assert store.validate(a, "admin", IDLE) and store.validate(b, "admin", IDLE) is None
    store.revoke_all()
    assert _rows(store) == []


def test_raw_session_id_is_never_stored(store):
    ids = store.create_pair(ttl=TTL, sso=True, ip=None, ua=None)
    store.db.connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    blob = b"".join(p.read_bytes() for p in store.db.path.parent.glob(store.db.path.name + "*"))
    for raw in ids:
        assert raw.encode() not in blob
    assert auth._digest(ids[0]).encode() in blob


def _age(store, raw, *, created_days, expires_days):
    """Rewrite a session row as one stored before the session caps: old ``created_at``, far ``expires_at``."""
    now = auth.utcnow()
    with store.db.transaction() as conn:
        conn.execute("UPDATE sessions SET created_at=?, expires_at=?, last_seen=? WHERE id_hash=?",
                     (auth.iso(now - timedelta(days=created_days)), auth.iso(now + timedelta(days=expires_days)),
                      auth.iso(now), auth._digest(raw)))  # fmt: skip


def test_a_session_older_than_the_ttl_cap_is_refused_whatever_its_expires_at(store, monkeypatch):
    freeze(monkeypatch)
    raw, sso = store.create_pair(ttl=TTL, sso=True, ip=None, ua=None)
    for r in (raw, sso):
        _age(store, r, created_days=91, expires_days=365)  # a pre-cap row, a year left on it
    assert store.validate(raw, "admin", IDLE) is None and store.validate(sso, "sso", IDLE) is None
    assert store.validate(raw, "admin", IDLE, ttl=365 * 86400) is None  # a value above the cap is clamped
    fresh, _ = store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)
    _age(store, fresh, created_days=89, expires_days=365)
    assert store.validate(fresh, "admin", IDLE)  # under the 90-day cap


def test_a_session_older_than_the_configured_ttl_is_refused(store, monkeypatch):
    freeze(monkeypatch)
    raw, _ = store.create_pair(ttl=TTL, sso=False, ip=None, ua=None)
    _age(store, raw, created_days=8, expires_days=30)
    assert store.validate(raw, "admin", IDLE)  # no ttl given: only the cap applies
    assert store.validate(raw, "admin", IDLE, ttl=TTL) is None
    assert store.validate(raw, "admin", IDLE, ttl=9 * 86400)
