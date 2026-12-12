"""Doctor check ``apps.workspace_configs``: the config root is safe to mount whole into code-server.

Notes
-----
The render refuses ``workspace_configs`` when ``config_root`` is ``/`` or holds the StackHull state, the install dir,
the secrets dir or the data root. This check reports the same reasons (one shared function) while the option is
on, so the operator sees them in ``cs doctor`` and not only as a failed redeploy. Read-only.
"""

from __future__ import annotations

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records
from stackhull.render.compose import config_root_problems

CHECK = "apps.workspace_configs"
APP = "code-server"


def check_workspace_configs(ctx: CheckContext) -> CheckResult | None:
    """Warn when ``workspace_configs`` is on and ``config_root`` may not be mounted."""
    if ctx.db is None or ctx.settings is None or ctx.paths is None:
        return None
    app = records.get_app(ctx.db, APP)
    if app is None or app.options.get("workspace_configs") is not True:
        return None
    from stackhull.updates.selfupdate import install_root

    state = ctx.paths.root.as_posix()
    paths = ctx.settings.paths
    bad = config_root_problems(state_root=state, install_root=install_root().as_posix(), secrets_dir=f"{state}/secrets",
                               config_root=paths.config_root, data_root=paths.data_root)  # fmt: skip
    if not bad:
        return CheckResult(CHECK, "ok", "code-server may mount the config root (workspace_configs is on)")
    return CheckResult(
        CHECK, "warn", "code-server's workspace_configs is on but " + "; ".join(bad),
        "turn workspace_configs off, or move the state, install, secrets or data directory out of config_root; "
        "the redeploy refuses until then", {"problems": bad},
    )  # fmt: skip


register_check(CHECK, check_workspace_configs, order=63, phases=["doctor"])
