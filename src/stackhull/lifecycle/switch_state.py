"""Durable state of an app switch: the ``switches`` and ``switch_aliases`` tables (migration 2040).

Typed row access only; the jobs that drive a switch and its rollback live elsewhere. A parked
app's data is never deleted from here: ``set_state`` changes a label, it removes nothing.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from stackhull.core.db import now_iso

STATES = ("running", "parked", "rolling_back", "rolled_back", "finalized", "failed", "interrupted")
# the states that still hold their group; ``interrupted`` (a dead job, or a switch whose restore failed)
# holds it until an operator rolls it back: ``from`` may be neither installed nor parked
ACTIVE = ("running", "parked", "rolling_back", "interrupted")
NON_TERMINAL = ("running", "rolling_back")  # a live job must own these
_COLUMNS = frozenset({"to_snapshot_id", "snapshot_id", "retained_path", "window_end", "job_id", "phase"})


def window_expired(window_end: str | None, now: datetime | None = None) -> bool:
    """Whether a parked window has passed (an unreadable or missing end is never expired)."""
    if not window_end:
        return False
    try:
        return datetime.fromisoformat(window_end.replace("Z", "+00:00")) < (now or datetime.now(UTC))
    except ValueError:
        return False


@dataclass(frozen=True)
class Switch:
    """One ``switches`` row."""

    id: int
    group_id: str
    from_app: str
    to_app: str
    job_id: int | None
    state: str
    phase: str
    snapshot_id: str | None
    to_snapshot_id: str | None
    retained_path: str | None
    window_end: str | None
    report: dict[str, Any]
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class Alias:
    """One ``switch_aliases`` row."""

    group_id: str
    host_label: str
    from_app: str
    switch_id: int | None
    created_at: str


def _row(r: sqlite3.Row) -> Switch:
    return Switch(r["id"], r["group_id"], r["from_app"], r["to_app"], r["job_id"], r["state"], r["phase"],
                  r["snapshot_id"], r["to_snapshot_id"], r["retained_path"], r["window_end"],
                  json.loads(r["report_json"] or "{}"), r["created_at"], r["updated_at"])  # fmt: skip


def create(db: Any, *, group: str, from_app: str, to_app: str, job_id: int | None = None,
           phase: str = "preflight", report: dict[str, Any] | None = None) -> int:  # fmt: skip
    """Insert a ``running`` row and return its id."""
    now = now_iso()
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO switches(group_id, from_app, to_app, job_id, state, phase, report_json, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?)",
            (group, from_app, to_app, job_id, phase, json.dumps(report or {}, sort_keys=True), now, now))
        return int(cur.lastrowid)


def get(db: Any, switch_id: int) -> Switch | None:
    """Return the row, or ``None``."""
    r = db.connection().execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
    return _row(r) if r else None


def list_(db: Any, *, state: str | None = None, group: str | None = None) -> list[Switch]:
    """Return rows newest first, optionally of one ``state`` and/or ``group``."""
    rows = db.connection().execute(
        "SELECT * FROM switches WHERE (? IS NULL OR state = ?) AND (? IS NULL OR group_id = ?) ORDER BY id DESC",
        (state, state, group, group)).fetchall()  # fmt: skip
    return [_row(r) for r in rows]


def _update(db: Any, switch_id: int, cols: dict[str, Any]) -> None:
    sets = ", ".join(f"{k} = ?" for k in cols)  # keys are checked against fixed names by the callers
    with db.transaction() as conn:
        cur = conn.execute(f"UPDATE switches SET {sets}, updated_at = ? WHERE id = ?",  # nosec B608
                           (*cols.values(), now_iso(), switch_id))  # fmt: skip
        if cur.rowcount != 1:
            raise KeyError(switch_id)


def _check(cols: dict[str, Any]) -> None:
    bad = set(cols) - _COLUMNS
    if bad:
        raise ValueError(f"not a switch column: {sorted(bad)}")


def advance(db: Any, switch_id: int, phase: str, **cols: Any) -> None:
    """Record the phase just entered, with optional ``snapshot_id``, ``retained_path``, ``window_end`` and so on."""
    _check(cols)
    _update(db, switch_id, {**cols, "phase": phase})


def set_state(db: Any, switch_id: int, state: str, **cols: Any) -> None:
    """Set the state (and optional columns); it never touches the parked data."""
    if state not in STATES:
        raise ValueError(f"unknown switch state {state!r}")
    _check(cols)
    _update(db, switch_id, {**cols, "state": state})


def set_report(db: Any, switch_id: int, report: dict[str, Any]) -> None:
    """Replace the JSON report."""
    _update(db, switch_id, {"report_json": json.dumps(report, sort_keys=True)})


def clear_degraded(db: Any, apps: set[str] | None, *, keep: set[str] | frozenset[str] = frozenset()) -> None:
    """Drop apps from the ``degraded_apps`` of every parked switch; clear ``degraded`` when none is left.

    ``apps`` names the apps to drop; ``None`` drops every degraded app not in ``keep`` (the apps a full sync found
    still failing). One ``BEGIN IMMEDIATE`` covers the read and the writes, so a concurrent clear or park cannot
    be overwritten by a stale report.
    """
    with db.transaction():
        for s in list_(db, state="parked"):
            r = s.report if isinstance(s.report, dict) else {}
            had = list(r.get("degraded_apps") or [])
            left = [a for a in had if (a in keep if apps is None else a not in apps)]
            if r.get("degraded") and len(left) != len(had):
                set_report(db, s.id, {**r, "degraded": bool(left), "degraded_apps": left})


def active_for_group(db: Any, group: str) -> Switch | None:
    """Return the newest switch of ``group`` that still holds it (running, parked, rolling back or interrupted)."""
    r = db.connection().execute(
        "SELECT * FROM switches WHERE group_id = ? AND state IN ('running', 'parked', 'rolling_back', 'interrupted')"
        " ORDER BY id DESC LIMIT 1", (group,)).fetchone()  # fmt: skip
    return _row(r) if r else None


def interrupted_members(db: Any, group: str) -> tuple[str, ...]:
    """Return the ``from`` apps of ``group``'s interrupted switches, oldest first (they need a rollback)."""
    rows = db.connection().execute(
        "SELECT from_app FROM switches WHERE group_id = ? AND state = 'interrupted' ORDER BY id", (group,)).fetchall()
    return tuple(r["from_app"] for r in rows)


def parked_members(db: Any, group: str) -> tuple[str, ...]:
    """Apps a switch parked in ``group`` (state ``parked``), oldest switch first."""
    rows = db.connection().execute(
        "SELECT from_app FROM switches WHERE group_id = ? AND state = 'parked' ORDER BY id", (group,)).fetchall()
    return tuple(r["from_app"] for r in rows)


def sweep_interrupted(rt: Any) -> list[int]:
    """Startup: a ``running`` or ``rolling_back`` switch whose job is not live becomes ``interrupted``.

    Returns the swept ids. Nothing is resumed and no data is touched; the doctor raises the check.
    """
    rows = rt.db.connection().execute(
        "SELECT s.id FROM switches s LEFT JOIN jobs j ON j.id = s.job_id"
        " WHERE s.state IN ('running', 'rolling_back') AND (j.id IS NULL OR j.status NOT IN ('queued', 'running'))"
        " ORDER BY s.id").fetchall()  # fmt: skip
    ids = [int(r["id"]) for r in rows]
    for i in ids:
        set_state(rt.db, i, "interrupted")
    return ids


def add_alias(db: Any, group: str, host_label: str, from_app: str, switch_id: int | None = None) -> None:
    """Add an alias; a label that is already taken raises ``sqlite3.IntegrityError``."""
    with db.transaction() as conn:
        conn.execute("INSERT INTO switch_aliases(group_id, host_label, from_app, switch_id, created_at)"
                     " VALUES (?, ?, ?, ?, ?)", (group, host_label, from_app, switch_id, now_iso()))  # fmt: skip


def remove_alias(db: Any, host_label: str) -> bool:
    """Remove an alias; return whether there was one."""
    with db.transaction() as conn:
        return conn.execute("DELETE FROM switch_aliases WHERE host_label = ?", (host_label,)).rowcount > 0


def aliases(db: Any, group: str) -> list[Alias]:
    """Return the aliases of ``group``, oldest first."""
    rows = db.connection().execute(
        "SELECT * FROM switch_aliases WHERE group_id = ? ORDER BY created_at, host_label", (group,)).fetchall()
    return [Alias(r["group_id"], r["host_label"], r["from_app"], r["switch_id"], r["created_at"]) for r in rows]
