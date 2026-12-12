"""Step 7b, the final ownership pass.

After the edge cutover everything v1 wrote as root is caught: ``data_root`` and every configured app's
config dir, ``mount_sources`` paths and config top dir (itself) are chowned to 911:911 again, and each entry that changed is
appended to the same change list as 7a. There is no undo: 911:911 files work under v1's root containers.
"""

from __future__ import annotations

from stackhull.migrate.apply import Env, Step
from stackhull.migrate.steps.s07a_ownership import run_pass


def do(env: Env) -> None:
    """Run the pass over the data root and the configured apps' roots."""
    from stackhull.migrate.cutover import pass_roots_of  # lazy: cutover imports s07a, and apply's steps import both
    roots, tops = [(env.plan.get("settings") or {}).get("data_root") or ""], []
    for app in env.plan.get("apps", []):
        if env.ledger.data["apps"].get(app["app_id"], {}).get("state") == "configured":
            trees, more = pass_roots_of(env, app)
            roots, tops = roots + trees, tops + more
    run_pass(env, "7b", [r for r in roots if r], tops)


STEP = Step("s7b", "final ownership pass", do)
