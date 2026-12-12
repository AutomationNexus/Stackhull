"""Typed helpers over the DNS tables (migration 1960): manual rows, backups, state and the review queue."""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from stackhull.core.db import Database, now_iso

KINDS = ("host", "cname", "txt", "mx", "srv", "caa")
V4_MODES = ("nat", "none", "fixed")
# The legacy ``update_foreign`` action is never queued (its handler was removed); the SQL CHECKs still allow it.
PENDING_ACTIONS = ("create", "update", "delete", "adopt")  # create/update: migration 1980
BACKUP_KEEP = 20

_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
_NAME = re.compile(rf"^(@|{_LABEL}(\.{_LABEL})*)$")
_HOSTNAME = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_CAA = re.compile(r'(\d{1,3})\s+(issue|issuewild|iodef)\s+"?([^"\s][^"]*)"?', re.IGNORECASE)
_MANUAL_FIELDS = (
    "name", "kind", "v6_suffix", "v4_mode", "v4_fixed", "lan_addr", "value", "priority", "enabled",
)


class DnsStoreError(ValueError):
    """A manual row or queue entry that failed validation; ``field`` names the offending field (API 422)."""

    def __init__(self, message: str, field: str | None = None) -> None:
        super().__init__(message)
        self.field = field


class DnsDuplicate(DnsStoreError):
    """A manual row that already exists with the same name, kind and value (API 409)."""


@dataclass(frozen=True)
class ManualRow:
    """One operator-declared record row."""

    id: int
    name: str
    kind: str
    v6_suffix: str | None
    v4_mode: str
    v4_fixed: str | None
    lan_addr: str | None
    value: str | None
    priority: int | None
    enabled: bool
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class Backup:
    """A pre-apply zone snapshot."""

    id: int
    taken_at: str
    reason: str
    record_count: int
    payload: str


@dataclass(frozen=True)
class Pending:
    """A review-queue item."""

    id: int
    action: str
    record_json: str
    live_id: str | None
    reason: str
    created_at: str


def _validate(row: dict[str, Any]) -> dict[str, Any]:
    name = str(row.get("name") or "").strip().lower()
    if not _NAME.fullmatch(name) or len(name) > 190:
        raise DnsStoreError("name must be a label (or dotted labels) relative to the zone, or @ for the apex", "name")
    kind = row.get("kind")
    if kind not in KINDS:
        raise DnsStoreError(f"kind must be one of {', '.join(KINDS)}", "kind")
    v4_mode = row.get("v4_mode") or "none"
    if v4_mode not in V4_MODES:
        raise DnsStoreError(f"v4_mode must be one of {', '.join(V4_MODES)}", "v4_mode")
    suffix = row.get("v6_suffix") or None
    if suffix is not None:
        try:
            ipaddress.IPv6Address(suffix)
        except ValueError:
            raise DnsStoreError("v6_suffix must be an IPv6 interface id such as ::1", "v6_suffix") from None
        if not str(suffix).startswith("::"):
            raise DnsStoreError("v6_suffix must be an interface id starting with ::", "v6_suffix")
    fixed = row.get("v4_fixed") or None
    if v4_mode == "fixed":
        try:
            ipaddress.IPv4Address(fixed)
        except ValueError:
            raise DnsStoreError("v4_fixed must be an IPv4 address when v4_mode is fixed", "v4_fixed") from None
    elif fixed is not None:
        raise DnsStoreError("v4_fixed applies only when v4_mode is fixed", "v4_fixed")
    lan = row.get("lan_addr") or None
    if lan is not None:
        try:
            ipaddress.ip_address(lan)
        except ValueError:
            raise DnsStoreError("lan_addr must be an IP address", "lan_addr") from None
    value = row.get("value") or None
    if kind != "host" and not value:
        raise DnsStoreError(f"a {kind} row needs a value", "value")
    if kind == "host" and suffix is None and v4_mode == "none" and not lan:
        raise DnsStoreError("a host row needs a v6_suffix, a v4 mode or a lan_addr", "v6_suffix")
    priority = row.get("priority")
    if priority is not None and not 0 <= int(priority) <= 65535:
        raise DnsStoreError("priority must be 0..65535", "priority")
    if kind in ("mx", "srv") and priority is None:
        raise DnsStoreError(f"an {kind} row needs a priority", "priority")
    if kind == "srv" and (name == "@" or not all(p.startswith("_") for p in name.split(".")[:2])
                          or name.count(".") < 1):  # fmt: skip
        raise DnsStoreError("an srv name starts with _service._proto", "name")
    if kind in ("srv", "caa"):
        value, _data = structured(kind, value, priority)
    return {
        "name": name, "kind": kind, "v6_suffix": suffix, "v4_mode": v4_mode, "v4_fixed": fixed,
        "lan_addr": lan, "value": value, "priority": None if priority is None else int(priority),
        "enabled": 1 if row.get("enabled", True) else 0,
    }


def structured(kind: str, value: str | None, priority: int | None) -> tuple[str, dict[str, Any]]:
    """Return ``(content, data)`` for an srv or caa row; Cloudflare needs the structured ``data`` form.

    srv: ``"<weight> <port> <target>"`` (the priority is the row's own); caa: ``<flags> <tag> "<value>"``.
    """
    text = str(value or "").strip()
    if kind == "srv":
        parts = text.split()
        try:
            weight, port = int(parts[0]), int(parts[1])
        except (IndexError, ValueError):
            raise DnsStoreError("an srv value is '<weight> <port> <target>'", "value") from None
        target = parts[2].lower().rstrip(".") if len(parts) == 3 else ""
        if not (0 <= weight <= 65535 and 0 <= port <= 65535) or not _HOSTNAME.fullmatch(target):
            raise DnsStoreError("an srv value is '<weight> <port> <target>' (0..65535, a host name)", "value")
        prio = int(priority or 0)
        return f"{weight} {port} {target}", {"priority": prio, "weight": weight, "port": port, "target": target}
    if kind == "caa":
        m = _CAA.fullmatch(text)
        if m is None or int(m[1]) > 255:
            raise DnsStoreError('a caa value is <flags> issue|issuewild|iodef "<value>"', "value")
        flags, tag, val = int(m[1]), m[2].lower(), m[3]
        return f'{flags} {tag} "{val}"', {"flags": flags, "tag": tag, "value": val}
    raise DnsStoreError(f"a {kind} row has no structured form", "kind")


def _manual(r: sqlite3.Row) -> ManualRow:
    d = dict(r)
    d["enabled"] = bool(d["enabled"])
    return ManualRow(**d)


def list_manual(db: Database) -> list[ManualRow]:
    """Return all manual rows."""
    rows = db.connection().execute("SELECT * FROM dns_manual ORDER BY name, kind, id").fetchall()
    return [_manual(r) for r in rows]


def _clash(conn: sqlite3.Connection, v: dict[str, Any], skip: int | None) -> None:
    # SQLite UNIQUE treats NULL values as distinct, so a host row's (name, kind) is checked here
    row = conn.execute(
        "SELECT id FROM dns_manual WHERE name = ? AND kind = ? AND value IS ? AND id IS NOT ?",
        (v["name"], v["kind"], v["value"], skip),
    ).fetchone()
    if row:
        raise _duplicate(v)


def _duplicate(v: dict[str, Any]) -> DnsDuplicate:
    return DnsDuplicate(f"a {v['kind']} row for {v['name']} with that value already exists", "name")


def add_manual(db: Database, **row: Any) -> ManualRow:
    """Validate and insert a manual row."""
    v = _validate(row)
    now = now_iso()
    with db.transaction() as conn:
        _clash(conn, v, None)
        try:  # the unique index (migration 2010) closes the race between the check and the insert
            cur = conn.execute(
                f"INSERT INTO dns_manual({', '.join(_MANUAL_FIELDS)}, created_at, updated_at) "  # nosec B608 - fixed columns
                f"VALUES ({', '.join('?' * len(_MANUAL_FIELDS))}, ?, ?)",
                (*(v[f] for f in _MANUAL_FIELDS), now, now),
            )
        except sqlite3.IntegrityError:
            raise _duplicate(v) from None
        got = conn.execute("SELECT * FROM dns_manual WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _manual(got)


def update_manual(db: Database, row_id: int, **patch: Any) -> ManualRow:
    """Merge a patch into a manual row and re-validate it."""
    with db.transaction() as conn:
        cur = conn.execute("SELECT * FROM dns_manual WHERE id = ?", (row_id,)).fetchone()
        if cur is None:
            raise KeyError(row_id)
        merged = {**{f: cur[f] for f in _MANUAL_FIELDS}, **patch}
        v = _validate(merged)
        _clash(conn, v, row_id)
        try:
            conn.execute(
                f"UPDATE dns_manual SET {', '.join(f'{f} = ?' for f in _MANUAL_FIELDS)}, updated_at = ? "  # nosec B608 - fixed columns
                "WHERE id = ?",
                (*(v[f] for f in _MANUAL_FIELDS), now_iso(), row_id),
            )
        except sqlite3.IntegrityError:
            raise _duplicate(v) from None
        got = conn.execute("SELECT * FROM dns_manual WHERE id = ?", (row_id,)).fetchone()
    return _manual(got)


def remove_manual(db: Database, row_id: int) -> bool:
    """Delete a manual row; ``False`` when absent."""
    with db.transaction() as conn:
        return conn.execute("DELETE FROM dns_manual WHERE id = ?", (row_id,)).rowcount > 0


def add_backup(db: Database, *, reason: str, record_count: int, payload: str) -> int:
    """Store a pre-apply snapshot (JSON text) and prune to the newest ``BACKUP_KEEP``."""
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO dns_backups(taken_at, reason, record_count, payload) VALUES (?,?,?,?)",
            (now_iso(), reason, record_count, payload),
        )
        conn.execute(
            "DELETE FROM dns_backups WHERE id NOT IN "
            "(SELECT id FROM dns_backups ORDER BY id DESC LIMIT ?)",
            (BACKUP_KEEP,),
        )
        return int(cur.lastrowid or 0)


def list_backups(db: Database) -> list[Backup]:
    """Newest first, without the payload (use ``get_backup`` for that)."""
    rows = db.connection().execute(
        "SELECT id, taken_at, reason, record_count FROM dns_backups ORDER BY id DESC"
    ).fetchall()
    return [Backup(payload="", **dict(r)) for r in rows]


def get_backup(db: Database, backup_id: int) -> Backup | None:
    """Return one backup with its payload, or ``None``."""
    r = db.connection().execute("SELECT * FROM dns_backups WHERE id = ?", (backup_id,)).fetchone()
    return Backup(**dict(r)) if r else None


def get_state(db: Database, key: str) -> str | None:
    """Return a state value, or ``None``."""
    r = db.connection().execute("SELECT value FROM dns_state WHERE key = ?", (key,)).fetchone()
    return r["value"] if r else None


def has_state(db: Database, key: str) -> bool:
    """Say whether a state key was ever recorded (a row whose value is ``NULL`` counts: it was cleared)."""
    return db.connection().execute("SELECT 1 FROM dns_state WHERE key = ?", (key,)).fetchone() is not None


def set_state(db: Database, key: str, value: str | None) -> None:
    """Upsert a state value."""
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO dns_state(key, value, updated_at) VALUES (?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, value, now_iso()),
        )


def set_states(db: Database, values: dict[str, str | None]) -> None:
    """Upsert several state values in one transaction (all or none)."""
    with db.transaction() as conn:
        for key, value in values.items():
            conn.execute(
                "INSERT INTO dns_state(key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, now_iso()),
            )


def queue_pending(
    db: Database, *, action: str, record_json: str, reason: str, live_id: str | None = None
) -> bool:
    """Queue a review item; ``False`` when the same (action, record) is already queued."""
    if action not in PENDING_ACTIONS:
        raise DnsStoreError(f"action must be one of {', '.join(PENDING_ACTIONS)}")
    with db.transaction() as conn:
        return conn.execute(
            "INSERT OR IGNORE INTO dns_pending(action, record_json, live_id, reason, created_at) "
            "VALUES (?,?,?,?,?)",
            (action, record_json, live_id, reason, now_iso()),
        ).rowcount > 0


def list_pending(db: Database) -> list[Pending]:
    """Return the review queue, oldest first."""
    rows = db.connection().execute("SELECT * FROM dns_pending ORDER BY id").fetchall()
    return [Pending(**dict(r)) for r in rows]


def drop_pending(db: Database, pending_id: int) -> bool:
    """Remove a queue item; ``False`` when absent."""
    with db.transaction() as conn:
        return conn.execute("DELETE FROM dns_pending WHERE id = ?", (pending_id,)).rowcount > 0
