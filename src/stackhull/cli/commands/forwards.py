"""``cs forwards``: list the port-forward notices and confirm them by hand."""

from __future__ import annotations

import argparse
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import say, say_json, warn
from stackhull.core import naming

_PATH = "/api/system/forwards"


def _doc(row: dict[str, Any]) -> dict[str, Any]:
    """One forward in the ``--json`` contract: ids, states and reasons only, never an address."""
    cells = [{k: c.get(k) for k in ("cell", "state", "reason", "proof")} for c in row.get("cells") or []]
    return {"id": row["id"], "state": row["state"], "reason": row.get("reason"), "need": row["need"], "cells": cells,
            "proven": list(row.get("proven") or [])}


def _matrix(cells: list[dict[str, Any]]) -> list[str]:
    """Render the compact human matrix, one line per family, ``tunnel: <state> (<proof or reason>)  hairpin: ...``."""
    lines = []
    for fam in ("v4", "v6"):
        parts = []
        for vantage in ("tunnel", "hairpin"):
            c = next((x for x in cells if x["cell"] == f"{fam}_{vantage}"), None)
            if c is not None:
                note = c.get("proof") or c.get("reason")
                parts.append(f"{vantage}: {c['state']}" + (f" ({note})" if note else ""))
        if parts:
            lines.append(f"  {fam}  " + "   ".join(parts))
    return lines


def forwards(client: LocalClient, a: Any) -> int:
    """``cs forwards list|confirm``; ``confirm`` exits 1 when an id is unknown."""
    rows = client.get(_PATH)["forwards"]
    if a.action == "confirm":
        done = not a.undo
        known = {r["id"]: r for r in rows}
        if a.all:
            chosen = [r["id"] for r in rows if (r["state"] == "done" if a.undo else r["open"])]
        else:
            chosen = list(a.ids)
        if not a.all and not chosen:
            warn(f"name at least one forward id (see `{naming.cmd('forwards', 'list')}`) or pass --all")
            return 2
        missing = [i for i in chosen if i not in known]
        for i in missing:
            warn(f"no forward notice {i}")
        for i in (c for c in chosen if c in known):
            app, rest = i.split(":", 1)
            port, proto = rest.split("/", 1)
            rows = client.put(f"{_PATH}/{app}/{port}/{proto}", {"done": done})["forwards"]
            say(f"{i}: {'confirmed' if done else 'unconfirmed'}")
        if missing:
            return 1
    docs = [_doc(r) for r in rows]
    if a.action == "list":
        if a.json:
            say_json(docs)
            return 0
        for d in docs:
            say(f"{d['id']}  {d['state']}" + (f"  {d['reason']}" if d["reason"] else ""))
            for line in _matrix(d["cells"]):
                say(line)
        if not docs:
            say("no forwards")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs forwards`` parser and its actions."""
    s = sub.add_parser("forwards", help="port forwards StackHull cannot confirm on its own")
    act = s.add_subparsers(dest="action", required=True)
    lst = act.add_parser("list", help="every forward with its state and reason")
    lst.add_argument("--json", action="store_true")
    cf = act.add_parser("confirm", help="mark forwards confirmed (you checked them at your router)")
    cf.add_argument("ids", nargs="*", metavar="ID", help="<app>:<port>/<proto>")
    cf.add_argument("--all", action="store_true", help="every open forward (with --undo: every confirmed one)")
    cf.add_argument("--undo", action="store_true", help="remove the confirmation")


CLIENT_HANDLERS = {"forwards": forwards}
