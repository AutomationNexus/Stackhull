"""Finish an interrupted adoption, and stop a half-adopted host from booting empty (WP-3).

``refuse_if_incomplete`` is the boot guard ``open_runtime`` calls: while a run is ``running``
and its ``start`` step has not begun, the state tree is not in place yet, so starting the
service would create a fresh, empty database beside the real one. Refusing loudly is safer than
guessing — ``cs adopt --resume`` finishes the move, ``--rollback`` undoes it.

Once ``start`` is running or done, the tree is in place and the service may boot normally;
``--resume`` then completes verification and finalization.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from stackhull.adopt.apply import (
    AdoptError,
    LinkCheck,
    check_links,
    install_from_ledger,
    make_context,
    report_dns,
    report_redeploys,
    run_steps,
)
from stackhull.adopt.detect import Layout
from stackhull.adopt.ledger import ROOT, Ledger
from stackhull.core.runtime import BootstrapError
from stackhull.core.systemd import Systemd

GUARD_MESSAGE = (
    "an adoption of this host is unfinished, so the service must not start now: "
    "its state tree has not been moved into place and an empty database would be created. "
    "Run `sudo cs adopt --resume` to finish the adoption, or `sudo cs adopt --rollback` to undo it."
)


def refuse_if_incomplete(root: Path | str = ROOT) -> None:
    """Raise ``BootstrapError`` when the host is mid-adoption and the tree is not in place."""
    led = Ledger.newest(root)
    if led is None or led.state != "running":
        return
    if led.step("start")["state"] in ("running", "done"):
        return
    raise BootstrapError(GUARD_MESSAGE)


def resume(
    *, layout: Layout = Layout(), root: Path | str = ROOT, systemd: Systemd | None = None,
    docker: Any = None, health: Callable[[int], bool] | None = None,
    out: Callable[[str], None] | None = None, links: LinkCheck | None = None,
) -> Ledger:  # fmt: skip
    """Continue the newest ``running`` run from the first step that is not done; ``links`` as in ``apply``."""
    led = Ledger.newest(root)
    if led is None:
        raise AdoptError("no adoption run found on this host; start one with `cs adopt --apply`")
    if led.state != "running":
        raise AdoptError(f"the newest adoption run is {led.state}; there is nothing to resume")
    ctx = make_context(layout=layout, install=install_from_ledger(led), ledger=led,
                       systemd=systemd, docker=docker, health=health, out=out)  # fmt: skip
    ctx.out(f"resuming adoption run {led.data['run_id']}")
    verified_before = led.step("verify")["state"] == "done"
    run_steps(ctx, only_pending=True)
    if links is not None and verified_before and not ctx.health(ctx.install.port):
        # verify waited for the service in the first run; with only finalize left nothing has here, and the
        # link check talks to the service, so give it the same wait (it warns, never fails, if it still is down)
        ctx.out(f"warning: the service is not answering on port {ctx.install.port} yet")
    led.set_state("applied")
    report_dns(ctx.out)
    ctx.out("adoption complete")
    report_redeploys(led, ctx.out)
    check_links(led, links, ctx.out)
    return led
