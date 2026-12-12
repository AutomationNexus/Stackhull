"""Manual checklist steps of an app (LINKS section 8): what is shown and which are done (WP-34a2).

The done state is the activity log: the newest ``checklist.done``/``checklist.undone`` row for
``<app>:<item>`` written since the app's current install. Removing the app ends that install, so a
reinstall starts with every step open. There is no table of its own.
"""

from __future__ import annotations

from typing import Any

DONE, UNDONE = "checklist.done", "checklist.undone"


def target(app_id: str, item_id: str) -> str:
    """Return the activity ``target`` of one item."""
    return f"{app_id}:{item_id}"


def _since(rt: Any, app_id: str) -> str:
    """Return when the app's current install began: when its last remove was recorded (activity is never pruned)."""
    row = rt.db.connection().execute(
        "SELECT MAX(ts) AS t FROM activity WHERE action = 'app.removed' AND target = ?", (app_id,)
    ).fetchone()  # fmt: skip
    return row["t"] or ""


def is_done(rt: Any, app_id: str, item_id: str, since: str | None = None) -> bool:
    """Say whether the operator marked the item done and has not undone it."""
    since = _since(rt, app_id) if since is None else since
    row = rt.db.connection().execute(
        "SELECT action FROM activity WHERE target = ? AND action IN (?, ?) AND ts > ? ORDER BY id DESC LIMIT 1",
        (target(app_id, item_id), DONE, UNDONE, since),
    ).fetchone()  # fmt: skip
    return bool(row and row["action"] == DONE)


LOGIN_UNCONFIRMED = "own-login-unconfirmed"  # WP-261i: shown while the app waits for its own login to be confirmed


def items(rt: Any, manifest: Any) -> list[dict[str, Any]]:
    """Return the open and done steps of ``manifest``; one hidden once its ``unless_secret`` exists."""
    since = _since(rt, manifest.id)
    out = [
        {"id": c.id, "title": c.title, "url": c.url, "done": is_done(rt, manifest.id, c.id, since)}
        for c in manifest.checklist
        if not (c.unless_secret and rt.secrets.exists(f"{manifest.id}.{c.unless_secret}"))
    ]  # fmt: skip
    if login_unconfirmed(rt, manifest.id):
        out.insert(0, {"id": LOGIN_UNCONFIRMED, "url": None, "done": is_done(rt, manifest.id, LOGIN_UNCONFIRMED, since),
                       "title": f"Stackhull could not confirm {manifest.name}'s own login; Stackhull sign-in stays on"})  # fmt: skip
    return out


def login_unconfirmed(rt: Any, app_id: str) -> bool:
    """Report whether the app waits for its own login to be confirmed (WP-261i); a database without the table says no."""
    try:
        row = rt.db.connection().execute(
            "SELECT state FROM login_policy WHERE app_id = ?", (app_id,)
        ).fetchone()  # fmt: skip
    except Exception:  # a pre-2100 database (or a unit fake) has no policy rows
        return False
    return bool(row and row["state"] == "unconfirmed")
