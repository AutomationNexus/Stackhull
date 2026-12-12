"""Doctor check ``apps.stalwart_exchange``: Stalwart's role permissions are current on a 1.2 host (WP-348b).

Notes
-----
A Stalwart 1.2 host whose role-permission step never ran (no ``cs-role-permissions`` marker in its config mount), ran
only for an older release than the one now running (the marker names the release it ran for, see
``links/stalwart_roles.py``) or failed recently (``cs-role-permissions-failed``) has roles that deny Exchange, the 1.2
mail-rule objects or the permissions a later 1.2.x release added. The check reads the two marker files and the running
container's tag label only (no Stalwart login, nothing sent), so it never tells the operator to turn Exchange on: it
names the retry (`cs redeploy stalwart`) and the manual fix.
"""

from __future__ import annotations

from pathlib import Path

from stackhull.apps.generations import installed_generation
from stackhull.apps.registry import RegistryError
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records
from stackhull.links import stalwart_roles as roles
from stackhull.render.compose import config_dir

CHECK = "apps.stalwart_exchange"
APP = "stalwart"
MARK, FAIL = "cs-role-permissions", "cs-role-permissions-failed"
LABEL = "io.stackhull.tag"
FIX = ("run `cs redeploy stalwart` to retry the automatic step; if it keeps failing, add the permissions by hand "
       "(Stalwart admin UI, Roles: see docs/operator/mail-exchange.md)")


def _read(root: Path, name: str) -> str | None:
    try:
        return (root / name).read_text(encoding="ascii")
    except (OSError, ValueError):
        return None


def check_stalwart_exchange(ctx: CheckContext) -> CheckResult | None:
    """Warn on a 1.2 Stalwart whose role-permission step is missing or failed; skip anything else."""
    if ctx.db is None or ctx.settings is None or ctx.registry is None:
        return None
    app = records.get_app(ctx.db, APP)
    gen = installed_generation(ctx.db, APP)
    if app is None or not app.installed or gen < 1:
        return None
    try:
        root = Path(config_dir(ctx.registry.get_generation(APP, gen), ctx.settings.paths.config_root, app.options))
    except (RegistryError, KeyError, TypeError):
        return None
    failed = _read(root, FAIL)
    if failed and failed.split():
        n = failed.split()[-1]
        return CheckResult(CHECK, "warn", f"Stalwart's role-permission step failed ({n} attempt(s)): Exchange and the "
                           "new mail-rule objects stay unavailable", FIX, {"attempts": n})
    tag = None
    try:
        info = ctx.docker.inspect_container("cs-stalwart") if ctx.docker is not None else None
        tag = (((info or {}).get("Config") or {}).get("Labels") or {}).get(LABEL)
    except Exception:  # a daemon that cannot answer is not a stale-roles problem
        return None
    running = roles.parse(tag)
    if running is not None and running < roles.FIRST:
        return CheckResult(CHECK, "ok", "Stalwart runs a release before 1.2: no role-permission step is due")
    marker = _read(root, MARK)
    have = roles.parse(marker)
    if have is None:
        return CheckResult(CHECK, "warn", "Stalwart 1.2 runs with stale role permissions (the migration step never "
                           "ran): Exchange and the new mail-rule objects are unavailable", FIX, {"marker": False})
    marked = roles.text(have)
    if running is None and not roles.is_current(marker, None):  # below the newest step: the release decides
        return CheckResult(CHECK, "warn", f"Stalwart's running release cannot be read (no {LABEL} label), so whether "
                           f"its role permissions are current is unknown; they were last migrated for {marked}",
                           f"run `cs redeploy stalwart` so the container reports its release; {FIX}",
                           {"marker": marked, "needs": "unknown"})  # fmt: skip
    if not roles.is_current(marker, running):
        needs = roles.text(roles.required(running) or roles.FIRST)
        return CheckResult(CHECK, "warn", f"Stalwart's role permissions were last migrated for {marked}, but this "
                           f"release needs the {needs} step, so the permissions a later release added may be missing "
                           "(an older StackHull wrote 1.2 for every 1.2.x; the nightly reconcile does not rerun it)",
                           FIX, {"marker": marked, "needs": needs})  # fmt: skip
    return CheckResult(CHECK, "ok", "Stalwart's role permissions are current")


register_check(CHECK, check_stalwart_exchange, order=69, phases=["doctor"])
