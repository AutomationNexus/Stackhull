"""Append-only activity log (triggers in 0020_core.sql forbid update/delete)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from stackhull.core.db import Database, now_iso
from stackhull.core.redaction import MASK, redact

_SECRET_KEY = re.compile(r"(?i)api[_-]?key|token|password|secret|passwd")


@dataclass(frozen=True)
class ActivityRow:
    """One activity entry."""

    id: int
    ts: str
    actor: str
    action: str
    target: str | None
    detail: dict[str, Any]


def _clean(obj: Any, key: str = "") -> Any:
    """Redact string leaves and mask secret-named keys, keeping the JSON valid.

    Redacting the encoded text instead can strip the quotes around a masked value.
    """
    if isinstance(obj, dict):
        return {k: _clean(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_clean(v, key) for v in obj]
    if isinstance(obj, str):
        return MASK if _SECRET_KEY.search(key) else redact(obj)
    return obj


def record(
    db: Database,
    *,
    actor: str,
    action: str,
    target: str | None = None,
    detail: dict[str, Any] | None = None,
) -> int:
    """Append a row and return its id; ``detail`` is JSON-encoded, then redacted.

    A non-JSON value (such as a ``Secret``) raises ``TypeError``.
    """
    detail_json = json.dumps(_clean(detail or {}), sort_keys=True)
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO activity(ts, actor, action, target, detail_json) VALUES (?,?,?,?,?)",
            (now_iso(), actor, action, target, detail_json),
        )
        return int(cur.lastrowid)


def list_recent(
    db: Database, limit: int = 50, *, actor: str | None = None, action: str | None = None,
    target: str | None = None, since: str | None = None, until: str | None = None,
    before: int | None = None, exclude_actor: Sequence[str] = (),
) -> list[ActivityRow]:  # fmt: skip
    """Return the newest rows first, filtered; ``action`` is exact or ``prefix.*``.

    ``since`` is inclusive and ``until`` exclusive (stored timestamps); ``before`` is a row id; ``exclude_actor``
    hides every row of the listed actors (by default only the ``scheduler`` actor is hidden).
    """
    where, args = [], []
    for col, val in (("actor", actor), ("target", target)):
        if val is not None:
            where.append(f"{col} = ?")
            args.append(val)
    if exclude_actor:
        where.append(f"actor NOT IN ({','.join('?' * len(exclude_actor))})")
        args.extend(exclude_actor)
    if action is not None and action.endswith(".*"):
        where.append("action LIKE ? ESCAPE '\\'")
        args.append(re.sub(r"([\\%_])", r"\\\1", action[:-1]) + "%")
    elif action is not None:
        where.append("action = ?")
        args.append(action)
    for clause, val in (("ts >= ?", since), ("ts < ?", until), ("id < ?", before)):
        if val is not None:
            where.append(clause)
            args.append(val)
    sql = "SELECT id, ts, actor, action, target, detail_json FROM activity"  # nosec B608 - fixed clauses only
    if where:
        sql += " WHERE " + " AND ".join(where)
    rows = db.connection().execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))
    return [
        ActivityRow(r["id"], r["ts"], r["actor"], r["action"], r["target"],
                    json.loads(r["detail_json"]))
        for r in rows
    ]
