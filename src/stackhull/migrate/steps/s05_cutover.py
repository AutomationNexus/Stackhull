"""Step 5, cut every app over in dependency order (the work is in ``migrate.cutover``).

The edge app is step 6's. An app that v1 had stopped, or that has no manifest, is left alone and put on the
checklist. An interrupted cutover is undone by restoring v1 for the app it stopped in (``undo``).
"""

from __future__ import annotations

from stackhull.migrate import cutover
from stackhull.migrate.apply import Env, Step

EDGE = "traefik"


def _apps(env: Env) -> list[dict]:
    by_id = {a["app_id"]: a for a in env.plan.get("apps", [])}
    return [by_id[i] for i in env.plan.get("order", []) if i in by_id and i != EDGE]


def do(env: Env) -> None:
    """Cut each app over; the first failure stops the run (apps cut over earlier stay cut over)."""
    done = 0
    for app in _apps(env):
        aid = app["app_id"]
        if env.ledger.data["apps"].get(aid, {}).get("state") == "configured":
            continue
        if app.get("manifest") != "present" or not app.get("was_running"):
            env.ledger.add_checklist(f"{aid}: not migrated ({'no manifest' if app.get('manifest') != 'present' else 'stopped in v1'}); install it from the catalog if wanted")
            env.ledger.set_app(aid, "skipped")
            continue
        env.ctx.check_cancel()
        env.ctx.log(f"cutover: {aid}")
        cutover.cutover(env, app)
        done += 1
    env.ledger.note("cutover", {"apps": done})


def undo(env: Env) -> None:
    """Restore v1 for every app an interruption left between its first stop and the health gate."""
    for app in _apps(env):
        cutover.undo_open(env, app)


STEP = Step("s5", "cut over each app", do, undo)
