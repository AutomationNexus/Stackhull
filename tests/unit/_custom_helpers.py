"""Helpers: a custom definition, and a stored row for it (what the custom-app API writes)."""

from __future__ import annotations

import json

from stackhull.apps import custom
from stackhull.core.db import now_iso


def definition(**over) -> custom.CustomAppDefinition:
    """Return a valid definition; ``over`` replaces fields."""
    data = {"slug": "demo", "image": "example/demo", "web_port": 8080, **over}
    return custom.CustomAppDefinition.model_validate(data)


def add_row(rt, d: custom.CustomAppDefinition, ack: list[str] | None = None) -> None:
    """Store ``d`` as the API would (no secret values), acknowledging ``ack``; then refresh the registry."""
    stored, _ = custom.split_secrets(d)
    now = now_iso()
    acked = json.dumps({"ids": ack or [], "definition_hash": custom.definition_hash(stored)})
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO custom_apps VALUES (?,?,?,?,?,?,?)",
            (d.id, d.id, custom.dump(stored), acked, custom.definition_hash(stored), now, now),
        )
    custom.refresh(rt)


def drop_row(rt, app_id: str) -> None:
    """Delete the row and refresh the registry."""
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM custom_apps WHERE id=?", (app_id,))
    custom.refresh(rt)
