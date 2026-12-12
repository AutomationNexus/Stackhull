"""The stored dry-run reports: the newest 20, read by the API and by the cutover (``latest_report``)."""

from __future__ import annotations

import json
from typing import Any

from stackhull.core.db import Database
from stackhull.core.redaction import redact

KEEP = 20


def redact_leaves(obj: Any) -> Any:
    """Redact every string leaf; redacting the encoded JSON would mask the plan's "secrets" key."""
    if isinstance(obj, dict):
        return {k: redact_leaves(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [redact_leaves(v) for v in obj]
    return redact(obj) if isinstance(obj, str) else obj


def store_report(db: Database, report: dict[str, Any], source: str) -> dict[str, Any]:
    """Store the report (marked ``stored``), keep the newest 20 and return what was stored."""
    doc = redact_leaves({**report, "stored": True})
    doc.pop("stored_hint", None)  # a CLI-only key
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO migrate_reports(id, generated_at, v1_version, plan_hash, blocker_count,"
            " source, report_json) VALUES (?,?,?,?,?,?,?)",
            (doc["id"], doc["generated_at"], doc["v1_version"], doc["plan_hash"],
             len(doc["blockers"]), source, json.dumps(doc, default=str)),
        )  # fmt: skip
        conn.execute(
            "DELETE FROM migrate_reports WHERE rowid NOT IN"
            " (SELECT rowid FROM migrate_reports ORDER BY rowid DESC LIMIT ?)", (KEEP,))
    return doc


def latest_report(db: Database) -> dict[str, Any] | None:
    """Return the newest stored report, or ``None``."""
    row = db.connection().execute(
        "SELECT report_json FROM migrate_reports ORDER BY rowid DESC LIMIT 1").fetchone()
    return json.loads(row["report_json"]) if row else None


def get_report(db: Database, report_id: str) -> dict[str, Any] | None:
    """Return one stored report, or ``None``."""
    row = db.connection().execute(
        "SELECT report_json FROM migrate_reports WHERE id = ?", (report_id,)).fetchone()
    return json.loads(row["report_json"]) if row else None
