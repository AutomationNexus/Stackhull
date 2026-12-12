"""``cs auth``: the admin login's second factor (status, and the host-side disable).

Notes
-----
Enrolling a factor is a panel
action (it needs the pending secret's code); these two verbs are what a host shell has when the
authenticator is lost: read the state, or turn the factor off. Both go through the local API and
so need no admin session, exactly like ``cs backup``.
"""

from __future__ import annotations

import argparse
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common
from stackhull.core import naming

TOTP = "/api/auth/totp"


def auth(client: LocalClient, a: Any) -> int:
    """``cs auth totp status|disable``."""
    if a.totp_action == "status":
        return _status(client, a)
    return _disable(client, a)


def _status(client: LocalClient, a: Any) -> int:
    """Print whether a second factor is enrolled, since when, and the recovery codes left."""
    state = client.get(TOTP)
    if a.json:
        say_json(state)
        return 0
    if not state["enabled"]:
        say(f"TOTP: off; {naming.CLI} doctor warns while the panel is published")
        return 0
    say(f"TOTP: on since {state['enrolled_at']}; recovery codes left: {state['recovery_codes_left']}")
    return 0


def _disable(client: LocalClient, a: Any) -> int:
    """Turn the factor off, confirming first exactly as ``cs setup --reset-admin`` does."""
    if not a.yes:
        if not _common.interactive():
            warn(f"{naming.cmd('auth', 'totp', 'disable')} needs --yes when not run from a terminal")
            return 2
        if not ask("Turn off the second factor and delete its recovery codes? [y/N] "):
            say("aborted; nothing was changed")
            return _common.DECLINED
    client.call("DELETE", TOTP)
    say("TOTP: off; its recovery codes are gone. Enrol again from the panel (Settings, Auth)")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs auth`` parser and its ``totp`` actions."""
    s = sub.add_parser("auth", help="the admin login's second factor")
    act = s.add_subparsers(dest="action", required=True)
    t = act.add_parser("totp", help="the authenticator-app second factor")
    totp_act = t.add_subparsers(dest="totp_action", required=True)
    st = totp_act.add_parser("status", help="whether a factor is enrolled and how many codes are left")
    st.add_argument("--json", action="store_true", help="print the API answer as JSON")
    d = totp_act.add_parser("disable", help="turn the factor off from the host (the recovery path)")
    d.add_argument("--yes", action="store_true", help="do not ask for confirmation")


CLIENT_HANDLERS = {"auth": auth}
