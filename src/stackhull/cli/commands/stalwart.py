"""``cs stalwart upgrade``: an alias of ``cs app upgrade stalwart``: same flags and output.

``--dry-run`` runs the preflight only (nothing changes). The upgrade and the rollback need the typed phrase
(``--confirm`` or the TTY); ``--yes`` never counts; ``--finalize`` releases the snapshot. A rollback goes through
``backup.restore`` of the upgrade's snapshot: mail received on Stalwart 1.x since the cutover is lost. The alias
keeps the deprecated ``/api/stalwart/upgrade*`` paths and, as it always did, a bare ``upgrade`` runs the upgrade
(it still needs the phrase); ``cs app upgrade stalwart`` without a flag prints the state instead.
"""

from __future__ import annotations

import argparse
from typing import Any

from stackhull.apps.stalwart_upgrade import ROLLBACK_PHRASE
from stackhull.cli.client import LocalClient
from stackhull.cli.commands import app_upgrade
from stackhull.cli.commands._common import _show_job
from stackhull.cli.output import say
from stackhull.core import naming

LOST = "mail received on Stalwart 1.x since the cutover is lost (the 0.15 snapshot is restored)"
PATHS = app_upgrade.Paths("/api/stalwart/upgrade/preflight", "/api/stalwart/upgrade", "/api/stalwart/upgrade/rollback")


def stalwart(client: LocalClient, a: Any) -> int:
    """Run the ``cs stalwart`` action."""
    if a.action == "exchange":
        return _exchange(client, a)
    return app_upgrade.run(client, "stalwart", a, paths=PATHS, rollback=(ROLLBACK_PHRASE, LOST), bare_runs=True)


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs stalwart`` parser."""
    s = sub.add_parser("stalwart", help="the Stalwart mail server: upgrade 0.15.5 to 1.2.x (alias of `app upgrade`); Exchange on/off")
    act = s.add_subparsers(dest="action", required=True)
    up = act.add_parser("upgrade", help="upgrade Stalwart 0.15.5 to 1.2.x (snapshot first; rollback by restore)")
    app_upgrade.add_flags(up)
    ex = act.add_parser("exchange", help="Stalwart's Exchange (ActiveSync) service: status, enable or disable")
    ex.add_argument("exchange_action", choices=("status", "enable", "disable"))
    ex.add_argument("--no-wait", action="store_true", help="print the job id and return")
    ex.set_defaults(app="stalwart")


CLIENT_HANDLERS = {"stalwart": stalwart}


def _exchange(client: LocalClient, a: Any) -> int:
    """``cs stalwart exchange status|enable|disable``: read the toggle, or queue ``stalwart.exchange``."""
    if a.exchange_action == "status":
        d = client.get("/api/stalwart/exchange")
        if not d["installed"]:
            say("stalwart: not installed")
            return 1
        if not d.get("applicable", True):
            say(f"exchange: needs Stalwart 1.2 (run `{naming.cmd('update', 'stalwart')}` first)")
            return 0
        on = {True: "on", False: "off", None: "unknown"}[d["enabled"]]
        say(f"exchange: {on}")
        say(f"role permissions: {'current' if d['roles_current'] else f'NOT current (run `{naming.cmd('redeploy', 'stalwart')}`)'}")
        return 0
    job = client.post("/api/stalwart/exchange", {"enabled": a.exchange_action == "enable"})
    return _show_job(client, job, "stalwart.exchange", a)
