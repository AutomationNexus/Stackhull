"""``cs adopt``: move a cognitivesystems 1.x install to Stackhull in place (WP-3).

In-process and pre-runtime, like ``cs uninstall``: it works with both services stopped, and the
boot guard in ``open_runtime`` must not fire for the command that clears it.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from stackhull.adopt import plan as plan_mod
from stackhull.adopt.apply import AdoptError, apply
from stackhull.adopt.detect import Layout, probe
from stackhull.adopt.ledger import Ledger
from stackhull.adopt.purge import purge
from stackhull.adopt.resume import resume
from stackhull.adopt.rollback import rollback
from stackhull.cli import adopt_links
from stackhull.cli.client import LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.output import say, warn

PHRASES = {
    "apply": "adopt cognitivesystems",
    "rollback": "roll back adoption",
    "purge": "purge the old install",
}


def _typed(a: Any, key: str, tty: bool, prompt: Callable[[str], str]) -> bool:
    """Return True when the phrase came by ``--confirm`` or was typed on a TTY; ``--yes`` never counts."""
    phrase = PHRASES[key]
    if phrase in (a.confirm or []):
        return True
    if not tty:
        return False
    try:
        return prompt(f'Type "{phrase}" to continue: ').strip() == phrase
    except EOFError:
        return False


def _links(out: Callable[[str], None], held: list[str] | None) -> bool:
    """Sync and check the app links through the running service after an apply or a resume.

    ``held`` (apps, else containers, still on the old state dir, ``None`` when unknown) turns it into a read-only report.
    """
    return adopt_links.check(LocalClient.from_state, out, held=held)


def adopt(a: Any) -> int:
    """``cs adopt``: plan by default; apply/resume/rollback/purge behind their gates."""
    layout = Layout()
    if a.dry_run or not (a.apply or a.resume or a.rollback or a.purge_old):
        unfinished = Ledger.newest()
        if unfinished is not None and unfinished.state == "running":
            warn(f"an unfinished adoption exists ({unfinished.run_dir}); finish it with --resume "
                 "or undo it with --rollback before planning anything new")
        result = probe(layout)
        plan = plan_mod.build(result)
        if a.json:
            say(json.dumps(plan, indent=2, sort_keys=True))
        else:
            for line in plan_mod.render(plan):
                say(line)
        return 0 if result.ok else 2

    mode = "apply" if a.apply else "resume" if a.resume else "rollback" if a.rollback else "purge"
    if mode == "resume":
        if a.yes:
            warn("--yes does not apply to --resume; pass the typed phrase when a step asks for one")
        try:
            resume(layout=layout, docker=_common.make_docker(), out=say, links=_links)
        except AdoptError as exc:
            warn(str(exc))
            return 1
        return 0
    if a.yes:
        warn(f'--yes does not satisfy the phrase; type "{PHRASES[mode]}" (or pass --confirm "{PHRASES[mode]}")')
        return 2
    if not _typed(a, mode, _common.interactive(), input):
        warn(f'refusing: type "{PHRASES[mode]}" (or pass --confirm "{PHRASES[mode]}") to continue')
        return 2
    try:
        if mode == "apply":
            apply(layout=layout, docker=_common.make_docker(), out=say, links=_links)
        elif mode == "rollback":
            rollback(layout=layout, out=say, docker=_common.make_docker())
        else:
            purge(layout=layout, docker=_common.make_docker(), out=say)
    except AdoptError as exc:
        warn(str(exc))
        return 1
    return 0


def register(sub: Any) -> None:
    """Add the ``adopt`` parser."""
    s = sub.add_parser(
        "adopt", help="take over a cognitivesystems 1.x install in place (state, config and unit)"
    )
    group = s.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="show the plan and blockers; change nothing (default)")
    group.add_argument("--apply", action="store_true", help="run the adoption (typed phrase)")
    group.add_argument("--resume", action="store_true", help="finish an interrupted adoption")
    group.add_argument("--rollback", action="store_true", help="undo the newest adoption (typed phrase)")
    group.add_argument("--purge-old", action="store_true",
                       help="remove the predecessor unit and /opt tree after a verified adoption (typed phrase)")
    s.add_argument("--json", action="store_true", help="print the plan as JSON (with --dry-run)")
    s.add_argument("--confirm", action="append", default=[], metavar="PHRASE", help="the typed phrase (repeatable)")
    s.add_argument("--yes", action="store_true", help="refused for apply/rollback/purge: they need the phrase")


HANDLERS: dict[str, Callable[[Any, Any], int]] = {}  # dispatched pre-runtime in cli/__init__

__all__ = ["HANDLERS", "PHRASES", "adopt", "register"]
