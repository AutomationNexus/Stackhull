"""Authentication logic with no web imports: passwords, sessions, setup tokens, rate limits.

Notes
-----
Time comes from ``utcnow`` so tests can freeze it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from stackhull.core.db import Database
from stackhull.core.secrets import SecretNotFound
from stackhull.core.settings import AUTH_CAPS

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MIN_PASSWORD, MAX_PASSWORD = 12, 1024
CSRF_KEY = "manager.csrf_key"
SETUP_TOKEN_TTL = timedelta(hours=24)
TOUCH_EVERY = 60  # seconds between last_seen writes
MAX_LOGINS = 20

log = logging.getLogger(__name__)
_HASHER = PasswordHasher()  # argon2id defaults
_SLOTS = threading.BoundedSemaphore(2)  # each hash takes about 64 MiB
_key_lock = threading.Lock()
_dummy: list[str] = []


class AdminExists(Exception):
    """An admin account already exists."""


class InvalidSetupToken(Exception):
    """The setup token is unknown, used or expired."""


def utcnow() -> datetime:
    """Return the current UTC time (replaced in tests)."""
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    """Format a UTC time as ISO-8601 with a ``Z`` suffix."""
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# --- passwords ---------------------------------------------------------------------------


def check_policy(username: str, password: str) -> None:
    """Raise ``ValueError`` unless the pair meets the policy (no composition rules)."""
    if not USERNAME_RE.match(username):
        raise ValueError("username must be 1-64 characters of letters, digits, '.', '_' or '-'")
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"password must be {MIN_PASSWORD}-{MAX_PASSWORD} characters")
    if password == username:
        raise ValueError("password must differ from the username")


def hash_password(password: str) -> str:
    """Return an argon2id hash (at most two run at once)."""
    with _SLOTS:
        return _HASHER.hash(password)


def verify_password(stored: str, password: str) -> bool:
    """Return whether ``password`` matches ``stored``."""
    with _SLOTS:
        try:
            return _HASHER.verify(stored, password)
        except (VerificationError, InvalidHashError):
            return False


# Derived-secret hashes for apps that want a hash in their environment.
_DERIVED_ARGON2 = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)


def bcrypt_hash(value: str) -> str:
    """Return a bcrypt hash (cost 12, ``$2a$`` prefix); bcrypt reads at most 72 bytes."""
    if len(value.encode()) > 72:
        raise ValueError("bcrypt reads at most 72 bytes")
    with _SLOTS:
        return bcrypt.hashpw(value.encode(), bcrypt.gensalt(rounds=12, prefix=b"2a")).decode()


def bcrypt_verify(stored: str, value: str) -> bool:
    """Return whether ``value`` matches the bcrypt hash ``stored``."""
    try:
        return bcrypt.checkpw(value.encode(), stored.encode())
    except ValueError:
        return False


def argon2id_hash(value: str) -> str:
    """Return an argon2id hash with m=19456, t=2, p=1 (the OWASP minimum)."""
    with _SLOTS:
        return _DERIVED_ARGON2.hash(value)


def argon2id_verify(stored: str, value: str) -> bool:
    """Return whether ``value`` matches the argon2id hash ``stored``."""
    with _SLOTS:
        try:
            return _DERIVED_ARGON2.verify(stored, value)
        except (VerificationError, InvalidHashError):
            return False


DERIVED_ALGOS = {
    "bcrypt": (bcrypt_hash, bcrypt_verify),
    "argon2id": (argon2id_hash, argon2id_verify),
}


def needs_rehash(stored: str) -> bool:
    """Return whether ``stored`` uses older parameters than the hasher's."""
    return _HASHER.check_needs_rehash(stored)


def admin_row(db: Database):
    """Return the admin row, or ``None`` before setup."""
    return db.connection().execute("SELECT * FROM admin WHERE id = 1").fetchone()


def verify_login(db: Database, username: str, password: str) -> bool:
    """Check a login; an unknown username still costs one verify against a dummy hash."""
    row = admin_row(db)
    known = row is not None and hmac.compare_digest(row["username"].encode(), username.encode())
    if not known and not _dummy:
        _dummy.append(hash_password(secrets.token_urlsafe(16)))
    ok = verify_password(row["argon2id_hash"] if known else _dummy[0], password) and known
    if ok and needs_rehash(row["argon2id_hash"]):
        set_password(db, hash_password(password))
    return ok


def set_password(db: Database, new_hash: str) -> None:
    """Replace the admin's password hash."""
    with db.transaction() as conn:
        conn.execute("UPDATE admin SET argon2id_hash=?, password_changed_at=? WHERE id=1",
                     (new_hash, iso(utcnow())))  # fmt: skip


# --- CSRF --------------------------------------------------------------------------------


def csrf_key(store) -> bytes:
    """Return the CSRF HMAC key, generating the secret on first use."""
    try:
        return store.get(CSRF_KEY).reveal().encode()
    except SecretNotFound:
        with _key_lock:  # one generator at a time; a lost race just reads the winner's key
            if not store.exists(CSRF_KEY):
                store.generate(CSRF_KEY, kind="token")
        return store.get(CSRF_KEY).reveal().encode()


def csrf_token_for(key: bytes, session_id: str) -> str:
    """Return the CSRF token bound to an admin session id."""
    mac = hmac.new(key, session_id.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


# --- sessions ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Session:
    """A validated session row."""

    id_hash: str
    kind: str
    login_id: str
    reauth_at: datetime | None


class SessionStore:
    """Server-side sessions; no cache, so a revocation is immediate."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create_pair(self, *, ttl: int, sso: bool, ip: str | None, ua: str | None) -> tuple[str, str | None]:
        """Create an admin row (and an sso row if ``sso``) sharing one ``login_id``.

        Returns the raw ids; only their hashes are stored. Expired rows are deleted and the
        oldest login goes past ``MAX_LOGINS``.
        """
        now, login_id = utcnow(), secrets.token_hex(8)
        ids = {"admin": secrets.token_urlsafe(32), "sso": secrets.token_urlsafe(32) if sso else None}
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (iso(now),))
            conn.execute(
                "DELETE FROM sessions WHERE login_id IN (SELECT login_id FROM sessions "
                "GROUP BY login_id ORDER BY MIN(created_at) DESC, MIN(rowid) DESC LIMIT -1 OFFSET ?)",
                (MAX_LOGINS - 1,),
            )
            for kind, raw in ids.items():
                if raw:
                    conn.execute(
                        "INSERT INTO sessions(id_hash, kind, login_id, created_at, last_seen, "
                        "reauth_at, expires_at, ip, ua) VALUES (?,?,?,?,?,?,?,?,?)",
                        (_digest(raw), kind, login_id, iso(now), iso(now),
                         iso(now) if kind == "admin" else None,
                         iso(now + timedelta(seconds=ttl)), ip, (ua or "")[:200]),
                    )  # fmt: skip
        return ids["admin"], ids["sso"]

    def validate(self, raw: str | None, kind: str, idle: int, ttl: int | None = None) -> Session | None:
        """Return the live session for a cookie value of ``kind``, touching ``last_seen``.

        A session is also refused once ``created_at`` is ``ttl`` (the configured ``session_ttl``) old, never
        more than the ``AUTH_CAPS`` cap, so a row stored before a lower cap keeps no longer ``expires_at``.
        """
        if not raw:
            return None
        row = self.db.connection().execute(
            "SELECT * FROM sessions WHERE id_hash=? AND kind=?", (_digest(raw), kind)
        ).fetchone()
        now, cap = utcnow(), min(ttl or AUTH_CAPS["session_ttl"], AUTH_CAPS["session_ttl"])
        if row is None or min(_parse(row["expires_at"]), _parse(row["created_at"]) + timedelta(seconds=cap)) <= now:
            return None
        seen = _parse(row["last_seen"])
        if seen + timedelta(seconds=idle) <= now:
            return None
        if (now - seen).total_seconds() >= TOUCH_EVERY:
            with self.db.transaction() as conn:
                conn.execute("UPDATE sessions SET last_seen=? WHERE id_hash=?", (iso(now), row["id_hash"]))
        reauth = row["reauth_at"]
        return Session(row["id_hash"], kind, row["login_id"], _parse(reauth) if reauth else None)

    def reauth(self, session: Session) -> datetime:
        """Stamp ``reauth_at`` on the session's admin row; return the stamp."""
        now = utcnow()
        with self.db.transaction() as conn:
            conn.execute("UPDATE sessions SET reauth_at=? WHERE id_hash=?", (iso(now), session.id_hash))
        return now

    def revoke_login(self, login_id: str) -> None:
        """Revoke both rows of one login."""
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE login_id=?", (login_id,))

    def revoke_others(self, login_id: str) -> None:
        """Revoke every login except ``login_id``."""
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE login_id<>?", (login_id,))

    def revoke_all(self) -> None:
        """Revoke every session."""
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions")


# --- TOTP second factor ------------------------------------------------
#
# The secret itself never reaches this module's callers except through the secret store
# (``auth.totp_secret`` for the live one, ``auth.totp_pending`` for an enrolment in progress).

TOTP_SECRET, TOTP_PENDING = "auth.totp_secret", "auth.totp_pending"
CHALLENGE_TTL = timedelta(minutes=5)
MAX_CHALLENGE_ATTEMPTS = 5
MAX_CHALLENGES = 5  # live challenges kept; a new password step drops the oldest
RECOVERY_CODE_COUNT = 10
_RECOVERY_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # RFC 4648 base32: exactly 5 bits each
_RECOVERY_LEN = 10  # 10 characters = 50 bits


def totp_row(db: Database):
    """Return the ``admin_totp`` row, or ``None`` while TOTP has never been enabled."""
    return db.connection().execute(
        "SELECT enabled, enrolled_at, last_step FROM admin_totp WHERE id = 1"
    ).fetchone()


def totp_enabled(db: Database) -> bool:
    """Return whether the admin has a live second factor."""
    row = totp_row(db)
    return bool(row and row["enabled"])


def totp_enrolled_at(db: Database) -> str | None:
    """Return when TOTP was enabled, or ``None``."""
    row = totp_row(db)
    return row["enrolled_at"] if row else None


def enable_totp(db: Database, step: int, codes: list[str]) -> None:
    """Turn TOTP on with a fresh set of recovery codes, in one transaction.

    ``step`` is the step the confirming code used, so that code cannot then log in.
    """
    now = iso(utcnow())
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO admin_totp(id, enabled, enrolled_at, last_step) VALUES (1, 1, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET enabled=1, enrolled_at=excluded.enrolled_at, "
            "last_step=excluded.last_step",
            (now, step),
        )
        conn.execute("DELETE FROM admin_recovery_codes")
        for code in codes:
            conn.execute("INSERT INTO admin_recovery_codes(hash) VALUES (?)",
                         (argon2id_hash(normalise_recovery_code(code)),))  # fmt: skip


def disable_totp(db: Database) -> None:
    """Forget the factor: the row, every recovery code and every pending challenge."""
    with db.transaction() as conn:
        conn.execute("DELETE FROM admin_totp")
        conn.execute("DELETE FROM admin_recovery_codes")
        conn.execute("DELETE FROM login_challenges")


def accept_step(db: Database, step: int) -> bool:
    """Claim a time step for this login (the replay guard); False when it is not newer.

    One conditional ``UPDATE`` is the compare-and-set: two concurrent requests carrying the same
    code cannot both see a changed row, so only one of them logs in.
    """
    with db.transaction() as conn:
        changed = conn.execute(
            "UPDATE admin_totp SET last_step=? WHERE id=1 AND enabled=1 "
            "AND (last_step IS NULL OR last_step < ?)",
            (int(step), int(step)),
        ).rowcount
    return changed == 1


def new_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Return fresh recovery codes, grouped ``xxxxx-xxxxx``; each carries 50 bits of entropy."""
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_LEN))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def normalise_recovery_code(text: str) -> str:
    """Drop the grouping and the case, so a typed code matches the hash of the shown one."""
    return "".join(text.split()).replace("-", "").upper()


def use_recovery_code(db: Database, code: str) -> bool:
    """Burn one unused recovery code; False when it matches none.

    Only unused rows are checked, so a second use fails. The cost is up to ten argon2id
    verifications, which is why the route sits behind a live challenge or a session plus the
    login limiter.
    """
    wanted = normalise_recovery_code(code)
    if len(wanted) != _RECOVERY_LEN:
        return False
    rows = db.connection().execute(
        "SELECT id, hash FROM admin_recovery_codes WHERE used_at IS NULL"
    ).fetchall()
    for row in rows:
        if argon2id_verify(row["hash"], wanted):
            with db.transaction() as conn:
                changed = conn.execute(
                    "UPDATE admin_recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL",
                    (iso(utcnow()), row["id"]),
                ).rowcount
            return changed == 1
    return False


def recovery_codes_left(db: Database) -> int:
    """Return how many recovery codes are still unused."""
    return int(db.connection().execute(
        "SELECT COUNT(*) FROM admin_recovery_codes WHERE used_at IS NULL"
    ).fetchone()[0])


def create_challenge(db: Database) -> str:
    """Create the challenge a correct password earns; return the raw id (only its hash is stored)."""
    raw, now = secrets.token_urlsafe(32), utcnow()
    with db.transaction() as conn:
        conn.execute("DELETE FROM login_challenges WHERE created_at <= ?",
                     (iso(now - CHALLENGE_TTL),))  # fmt: skip
        conn.execute(
            "DELETE FROM login_challenges WHERE id_hash NOT IN (SELECT id_hash FROM "
            "login_challenges ORDER BY created_at DESC, rowid DESC LIMIT ?)",
            (MAX_CHALLENGES - 1,),
        )
        conn.execute("INSERT INTO login_challenges(id_hash, created_at, attempts) VALUES (?,?,0)",
                     (_digest(raw), iso(now)))  # fmt: skip
    return raw


def load_challenge(db: Database, raw: str | None):
    """Return the live challenge row for a cookie value; an expired one is dropped and is ``None``."""
    if not raw:
        return None
    row = db.connection().execute(
        "SELECT id_hash, created_at, attempts FROM login_challenges WHERE id_hash=?",
        (_digest(raw),),
    ).fetchone()
    if row is None:
        return None
    if _parse(row["created_at"]) + CHALLENGE_TTL <= utcnow():
        delete_challenge(db, raw)
        return None
    return row


def delete_challenge(db: Database, raw: str) -> None:
    """Drop one challenge (it was used, expired or ran out of attempts)."""
    with db.transaction() as conn:
        conn.execute("DELETE FROM login_challenges WHERE id_hash=?", (_digest(raw),))


def fail_challenge(db: Database, raw: str) -> int | None:
    """Count a wrong code against the challenge; ``None`` when it was dropped at the ceiling."""
    digest = _digest(raw)
    with db.transaction() as conn:
        conn.execute("UPDATE login_challenges SET attempts=attempts+1 WHERE id_hash=?", (digest,))
        row = conn.execute("SELECT attempts FROM login_challenges WHERE id_hash=?", (digest,)).fetchone()
        if row is not None and row["attempts"] >= MAX_CHALLENGE_ATTEMPTS:
            conn.execute("DELETE FROM login_challenges WHERE id_hash=?", (digest,))
            return None
    return int(row["attempts"]) if row else 0


# --- setup token --------------------------------------------------------------------


def issue_setup_token(db: Database) -> str:
    """Issue the one valid setup token (24 h); raise ``AdminExists`` once an admin exists."""
    token, now = secrets.token_urlsafe(24), utcnow()
    with db.transaction() as conn:
        if admin_row(db) is not None:
            raise AdminExists
        conn.execute("DELETE FROM setup_tokens WHERE used_at IS NULL")
        conn.execute("INSERT INTO setup_tokens(token_hash, created_at, expires_at) VALUES (?,?,?)",
                     (_digest(token), iso(now), iso(now + SETUP_TOKEN_TTL)))  # fmt: skip
    return token


def consume_setup_token(db: Database, token: str, username: str, password_hash: str) -> None:
    """Burn ``token`` and create the admin in one transaction.

    Raises ``AdminExists`` or ``InvalidSetupToken``; nothing is written then.
    """
    with db.transaction() as conn:
        if admin_row(db) is not None:
            raise AdminExists
        now = iso(utcnow())
        used = conn.execute(
            "UPDATE setup_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?",
            (now, _digest(token), now),
        ).rowcount
        if not used:
            raise InvalidSetupToken
        conn.execute("INSERT INTO admin(id, username, argon2id_hash, password_changed_at) "
                     "VALUES (1,?,?,?)", (username, password_hash, now))  # fmt: skip
        conn.execute("DELETE FROM setup_tokens")


def reset_admin(db: Database) -> None:
    """Delete the admin, every session, every token and the second factor (the recovery path).

    The ``auth.totp_secret`` file is left behind on purpose: nothing reads it while ``admin_totp``
    is gone, and the next enrolment overwrites it.
    """
    with db.transaction() as conn:
        for table in ("admin", "sessions", "setup_tokens", "admin_totp", "admin_recovery_codes",
                      "login_challenges", "login_limit"):  # fmt: skip
            conn.execute(f"DELETE FROM {table}")  # nosec B608 - fixed names


# --- login rate limit ---------------------------------------------------------------

WINDOW, FIRST_LOCK, MAX_LOCK = 900.0, 60.0, 3600.0
PER_IP, GLOBAL = 5, 20
# The global record is a slow-down shared by every address, so its locks never outlast this
# ceiling — far below the per-address one — and a successful sign-in clears it outright.
GLOBAL_MAX_LOCK = 300.0


class _Record:
    """Failures in the window, and the strikes (doubling locks) they earned."""

    def __init__(self, threshold: int, max_lock: float = MAX_LOCK) -> None:
        self.threshold, self.max_lock = threshold, max_lock
        # The first strike count whose doubling reaches ``max_lock``; from there the cap applies,
        # so a sustained spray never grows ``2 ** (strikes - 1)`` without bound.
        self.cap_strike = max(1, math.ceil(math.log2(max_lock / FIRST_LOCK)) + 1)
        self.fails, self.strikes, self.until = [], 0, 0.0

    def fail(self, now: float) -> None:
        self.fails = [t for t in self.fails if now - t < WINDOW]
        if not self.fails and now - self.until > WINDOW:
            self.strikes = 0  # quiet for a whole window after the last lock
        self.fails.append(now)
        if len(self.fails) >= self.threshold or self.strikes:
            self.strikes += 1
            lock = self.max_lock if self.strikes >= self.cap_strike else FIRST_LOCK * 2 ** (self.strikes - 1)
            self.until = now + min(lock, self.max_lock)


class LoginLimiter:
    """Per-IP lockout with a capped global slow-down for non-loopback addresses.

    Memory is the fast path; a bound ``db`` makes the records survive a restart (``login_limit``,
    migration 2063): a key is read back on its first use in this process and written after every
    change, and rows quiet for a whole window are pruned on failure. A database error degrades to
    memory-only — the lock still holds for this process, it just will not outlive it.

    The global record after ``GLOBAL`` failures slows every non-loopback address down, but never
    for longer than ``GLOBAL_MAX_LOCK``, and a successful sign-in clears it for everyone.
    """

    GLOBAL_KEY = "global"

    def __init__(self, db: Database | None = None) -> None:
        self._lock = threading.Lock()
        self._ips: dict[str, _Record] = {}
        self._all = _Record(GLOBAL, GLOBAL_MAX_LOCK)
        self._all_loaded = False
        self._db = db

    def bind(self, db: Database | None) -> None:
        """Attach the database (after migrations); memory stays the fast path."""
        self._db = db

    @staticmethod
    def _loopback(ip: str) -> bool:
        return ip in ("127.0.0.1", "::1")

    def _execute(self, sql: str, args: tuple[object, ...]) -> sqlite3.Row | None:
        """Run one statement on the bound database, or answer None (memory-only) if it fails."""
        if self._db is None:
            return None
        try:
            return self._db.connection().execute(sql, args).fetchone()
        except sqlite3.Error:
            log.warning("login limiter: SQLite unavailable, keeping memory-only state", exc_info=True)
            return None

    def _persist(self, key: str, rec: _Record) -> None:
        last = rec.fails[-1] if rec.fails else 0.0
        self._execute(
            "INSERT INTO login_limit(key, fails, strikes, until, last_fail) VALUES (?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET fails=excluded.fails, strikes=excluded.strikes, "
            "until=excluded.until, last_fail=excluded.last_fail",
            (key, json.dumps(rec.fails), rec.strikes, rec.until, last),
        )

    def _forget(self, key: str) -> None:
        self._execute("DELETE FROM login_limit WHERE key=?", (key,))

    def _restore(self, key: str, threshold: int, max_lock: float = MAX_LOCK) -> _Record | None:
        """Read a key back into a fresh record; None when absent, stale or the database is unbound."""
        row = self._execute("SELECT fails, strikes, until FROM login_limit WHERE key=?", (key,))
        if row is None:
            return None
        now = utcnow().timestamp()
        rec = _Record(threshold, max_lock)
        try:
            rec.fails = [float(t) for t in json.loads(row["fails"])]
        except (TypeError, ValueError):
            rec.fails = []
        rec.strikes, rec.until = int(row["strikes"]), float(row["until"])
        rec.until = min(rec.until, now + max_lock)  # a persisted record never carries more than its ceiling
        rec.fails = [t for t in rec.fails if now - t < WINDOW]
        if not rec.fails and rec.until <= now and rec.strikes == 0:
            return None  # nothing left to carry: a quiet, unlocked, strike-free row
        return rec

    def _ensure_all(self) -> None:
        """Hydrate the global record once per process (caller holds the lock)."""
        if self._all_loaded:
            return
        self._all_loaded = True
        rec = self._restore(self.GLOBAL_KEY, GLOBAL, GLOBAL_MAX_LOCK)
        if rec is not None:
            self._all = rec

    def check(self, ip: str) -> int:
        """Return the seconds left on a lock covering ``ip``, or 0."""
        now = utcnow().timestamp()
        with self._lock:
            rec = self._ips.get(ip)
            if rec is None:
                rec = self._restore(ip, PER_IP)
                if rec is not None:
                    self._ips[ip] = rec
            until = rec.until if rec is not None else 0.0
            if not self._loopback(ip):
                self._ensure_all()
                until = max(until, self._all.until)
        return max(0, int(until - now) + 1) if until > now else 0

    def fail(self, ip: str) -> None:
        """Count a failed attempt from ``ip``."""
        now = utcnow().timestamp()
        with self._lock:
            if len(self._ips) > 10_000:  # drop idle records
                self._ips = {k: r for k, r in self._ips.items() if r.until > now or (r.fails and now - r.fails[-1] < WINDOW)}
            rec = self._ips.get(ip)
            if rec is None:
                rec = self._restore(ip, PER_IP) or _Record(PER_IP)
                self._ips[ip] = rec
            rec.fail(now)
            self._persist(ip, rec)
            if not self._loopback(ip):
                self._ensure_all()
                self._all.fail(now)
                self._persist(self.GLOBAL_KEY, self._all)
            self._execute("DELETE FROM login_limit WHERE last_fail < ? AND until <= ?", (now - WINDOW, now))

    def success(self, ip: str) -> None:
        """Clear ``ip``'s record and the global one: one valid credential recovers the panel."""
        with self._lock:
            self._ips.pop(ip, None)
            self._forget(ip)
            self._ensure_all()
            # Forget the persisted row before resetting memory: if the delete fails, this process
            # still unlocks and a restart can only re-read a row clamped to GLOBAL_MAX_LOCK.
            self._forget(self.GLOBAL_KEY)
            self._all = _Record(GLOBAL, GLOBAL_MAX_LOCK)
