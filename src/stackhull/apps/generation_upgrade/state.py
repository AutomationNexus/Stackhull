"""The ``app_generation_upgrades`` rows (migration 2061) and the 7-day rollback window.

One row per run: the hop (``app_id``, ``from_generation``, ``to_generation``), phase, state, the pinned snapshot,
the recorded images, counts (numbers only) and the operator's verdict line (redacted). No secret reaches a row.

The window (operator decision, as the app switch): a ``done`` row can be rolled back for ``WINDOW_DAYS``
after ``finished_at``, and after that too, until it is finalized; past the window the doctor asks for a finalize
or a rollback (``needs_finalize``). Nothing is ever deleted automatically: a finalize only unpins the snapshot.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from stackhull.core.db import Database, now_iso

STATES = ("running", "done", "failed", "rolled_back", "restore_needed")
TERMINAL = ("done", "failed", "rolled_back", "restore_needed")
FINALIZE_FROM = ("done", "rolled_back")  # never restore_needed: its snapshot is still wanted
WINDOW_DAYS = 7


def create(db: Database, app_id: str, from_generation: int, to_generation: int, job_id: int | None) -> int:
    """Insert a ``running`` row for the hop and return its id."""
    now = now_iso()
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO app_generation_upgrades(app_id, from_generation, to_generation, job_id, phase, state, "
            "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
            (app_id, from_generation, to_generation, job_id, "preflight", "running", now, now),
        )
        return int(cur.lastrowid or 0)


def update(db: Database, row_id: int, *, phase: str | None = None, state: str | None = None,
           snapshot_id: str | None = None, counts: dict[str, Any] | None = None,
           images: dict[str, Any] | None = None, verdict: str | None = None) -> None:  # fmt: skip
    """Change the given columns of one row (``None`` keeps a column); the verdict is redacted.

    Entering a terminal state stamps ``finished_at`` (the start of the rollback window).
    """
    from stackhull.core import redaction

    if verdict is not None:
        verdict = redaction.redact(verdict)
    if state is not None and state not in STATES:
        raise ValueError(f"unknown generation upgrade state {state!r}")
    cur = get(db, row_id)
    if cur is None:
        raise KeyError(row_id)
    now = now_iso()
    finished = now if state in TERMINAL else (None if state == "running" else cur["finished_at"])
    with db.transaction() as conn:
        conn.execute(
            "UPDATE app_generation_upgrades SET phase=?, state=?, snapshot_id=?, counts_json=?, images_json=?, "
            "verdict=?, updated_at=?, finished_at=? WHERE id=?",
            (phase if phase is not None else cur["phase"], state if state is not None else cur["state"],
             snapshot_id if snapshot_id is not None else cur["snapshot_id"],
             json.dumps(counts if counts is not None else cur["counts"], sort_keys=True),
             json.dumps(images if images is not None else cur["images"], sort_keys=True),
             verdict if verdict is not None else cur["verdict"], now, finished, row_id),
        )  # fmt: skip


def mark_finalized(db: Database, row_id: int) -> bool:
    """Stamp ``finalized_at`` once; return False when the row was finalized already (or is gone)."""
    now = now_iso()
    with db.transaction() as conn:
        return conn.execute(
            "UPDATE app_generation_upgrades SET finalized_at=?, updated_at=? WHERE id=? AND finalized_at IS NULL",
            (now, now, row_id),
        ).rowcount > 0


def finalize(db: Database, row_id: int, snapshot_id: str | None) -> tuple[bool, bool]:
    """Stamp ``finalized_at``, then release the snapshot, in ONE transaction; return (stamped, unpinned).

    Either both happen or neither: a failing unpin rolls the stamp back, so the row stays rollback-able with its
    snapshot still pinned and a retry runs the whole step again. Called inside an outer ``db.transaction()`` the
    work joins it. A row finalized already stamps nothing and unpins nothing.
    """
    now = now_iso()
    with db.transaction() as conn:
        stamped = conn.execute(
            "UPDATE app_generation_upgrades SET finalized_at=?, updated_at=? WHERE id=? AND finalized_at IS NULL",
            (now, now, row_id),
        ).rowcount > 0
        unpinned = bool(stamped and snapshot_id) and conn.execute(
            "UPDATE backups SET pinned = 0 WHERE id = ? AND pinned != 0", (snapshot_id,)
        ).rowcount > 0
    return stamped, unpinned


def unpin_snapshot(db: Database, set_id: str) -> bool:
    """Release a pinned backup set; return True when this call unpinned it.

    The switch finalize's rule: the retention may prune the set later; nothing is deleted here.
    """
    with db.transaction() as conn:
        return conn.execute("UPDATE backups SET pinned = 0 WHERE id = ? AND pinned != 0", (set_id,)).rowcount > 0


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["counts"] = json.loads(d.pop("counts_json") or "{}")
    d["images"] = json.loads(d.pop("images_json", None) or "{}")
    return d


def get(db: Database, row_id: int, app_id: str | None = None) -> dict[str, Any] | None:
    """Return one row as a dict (``counts`` and ``images`` decoded), or ``None`` (also for another app's row)."""
    r = db.connection().execute("SELECT * FROM app_generation_upgrades WHERE id = ?", (row_id,)).fetchone()
    if r is None or (app_id is not None and r["app_id"] != app_id):
        return None
    return _row(r)


def latest(db: Database, app_id: str, to_generation: int | None = None) -> dict[str, Any] | None:
    """Return the newest row of ``app_id`` (of the hop to ``to_generation`` when given), or ``None``."""
    if to_generation is None:
        r = db.connection().execute(
            "SELECT * FROM app_generation_upgrades WHERE app_id = ? ORDER BY id DESC LIMIT 1", (app_id,)
        ).fetchone()
    else:
        r = db.connection().execute(
            "SELECT * FROM app_generation_upgrades WHERE app_id = ? AND to_generation = ? ORDER BY id DESC LIMIT 1",
            (app_id, to_generation),
        ).fetchone()
    return _row(r) if r else None


def list_(db: Database, app_id: str | None = None) -> list[dict[str, Any]]:
    """Return every row (of ``app_id``), newest first."""
    if app_id is None:
        rows = db.connection().execute("SELECT * FROM app_generation_upgrades ORDER BY id DESC").fetchall()
    else:
        rows = db.connection().execute(
            "SELECT * FROM app_generation_upgrades WHERE app_id = ? ORDER BY id DESC", (app_id,)
        ).fetchall()
    return [_row(r) for r in rows]


# -- the rollback window --------------------------------------------------------------------------------------


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)  # a naive stamp is UTC (``now_iso``)


def finished(row: dict[str, Any]) -> datetime | None:
    """Return when the row finished (``finished_at``, else its last update for a terminal row), or ``None``."""
    if row.get("state") not in TERMINAL:
        return None
    return _parse(row.get("finished_at")) or _parse(row.get("updated_at"))


def window_end(row: dict[str, Any]) -> datetime | None:
    """Return the end of a ``done`` row's rollback window, or ``None`` (not done, or finalized)."""
    end = finished(row)
    if row.get("state") != "done" or row.get("finalized_at") or end is None:
        return None
    return end + timedelta(days=WINDOW_DAYS)


def window_remaining(row: dict[str, Any] | None, now: datetime | None = None) -> timedelta | None:
    """Return the time left in the window (never negative), or ``None`` when no window applies."""
    end = window_end(row) if row else None
    if end is None:
        return None
    return max(end - (now or datetime.now(UTC)), timedelta(0))


def needs_finalize(row: dict[str, Any] | None, now: datetime | None = None) -> bool:
    """Tell a ``done``, unfinalized row past its window: the doctor asks for a finalize or a rollback."""
    end = window_end(row) if row else None
    return end is not None and end <= (now or datetime.now(UTC))


def finalizable(row: dict[str, Any] | None) -> bool:
    """Tell whether a finalize applies: a ``done`` or ``rolled_back`` row not finalized yet."""
    return bool(row) and row["state"] in FINALIZE_FROM and not row.get("finalized_at")


def window(row: dict[str, Any] | None, now: datetime | None = None) -> dict[str, Any]:
    """Return the window facts of a row for the API, the CLI and the doctor (JSON-ready)."""
    end = window_end(row) if row else None
    left = window_remaining(row, now)
    return {"window_end": end.isoformat().replace("+00:00", "Z") if end else None,
            "window_remaining_seconds": int(left.total_seconds()) if left is not None else None,
            "needs_finalize": needs_finalize(row, now), "finalizable": finalizable(row),
            "finalized_at": (row or {}).get("finalized_at")}  # fmt: skip
