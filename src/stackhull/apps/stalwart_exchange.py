"""The Stalwart Exchange (ActiveSync) toggle (WP-348b): the ``stalwart.exchange`` job and its helpers.

The job runs the Stalwart hook phase ``exchange`` under ``app:stalwart``; the role-permission step, the flag, the restart
and the idempotence live in that hook (``apps/stalwart/hooks.py``). Nothing here keeps its own state: the flag is in
Stalwart's store and the role marker in its config mount, so a database restore forgets only the activity rows.
"""

from __future__ import annotations

from typing import Any

from stackhull.core import redaction
from stackhull.core.jobs import JobContext, register_kind
from stackhull.lifecycle import records
from stackhull.lifecycle.health import PROJECT_LABEL, container_name
from stackhull.lifecycle.hookctx import run_phase

KIND = "stalwart.exchange"
APP = "stalwart"


def _check_present(rt: Any) -> None:
    """Raise the operator text when Stalwart is not installed or its main container is gone.

    The API refuses a toggle while Stalwart is not installed, but a queued job can run after an ``app.remove`` (they
    share the lock), and a container can be removed outside StackHull. The hook would then touch a container that is
    not there, so the job stops here with the fix instead.
    """
    main = container_name(APP, "main")
    if APP not in records.installed_apps(rt.db):
        raise RuntimeError(f"Stalwart is not installed: install it first (`cs install {APP}`)")
    names = {c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{APP}"})}
    if main not in names:
        raise RuntimeError(f"Stalwart's main container {main} is missing: run `cs redeploy {APP}`")


def _exchange(ctx: JobContext, params: dict[str, Any]) -> None:
    enable = bool(params.get("enable"))
    ctx.step(f"Exchange {'on' if enable else 'off'}")
    _check_present(ctx.runtime)
    res = run_phase(ctx, APP, "exchange", enable, mode="reconcile")
    if not res.ok:
        raise RuntimeError(redaction.redact(res.message) or f"the Exchange step {res.status}")
    ctx.log(f"Exchange is {'on' if enable else 'off'}")


def submit(rt: Any, enable: bool) -> int:
    """Queue the toggle and return the job id."""
    return int(rt.runner.submit(KIND, {"enable": bool(enable)}, app_id=APP, actor="operator"))


def status(rt: Any) -> dict[str, Any]:
    """Return the ``exchange_status`` hook's dict (read-only, check mode), or ``{}`` when it cannot run."""
    from types import SimpleNamespace

    res = run_phase(SimpleNamespace(runtime=rt, log=lambda _m: None), APP, "exchange_status", mode="check")
    return res.value if res.ok and isinstance(res.value, dict) else {}


register_kind(KIND, _exchange, locks=lambda params, rt: [f"app:{APP}"])
