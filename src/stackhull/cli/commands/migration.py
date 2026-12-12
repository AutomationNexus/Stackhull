"""``cs migrate``: the dry run in this process; apply, rollback, finalize and status through the API."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.apps.registry import Registry
from stackhull.core import naming
from stackhull.core.db import Database
from stackhull.core.paths import StatePaths
from stackhull.lifecycle import external_routes
from stackhull.migrate.dryrun import (
    OPERATOR_PRECONDITION,
    STORED_HINT,
    DryRunReport,
    render_text,
    run_dry_run,
)
from stackhull.migrate import mount_policy, reports
from stackhull.migrate.v1_reader import discover_state


def store_report(report: DryRunReport, state_dir: Any) -> dict[str, Any]:
    """Store the report when the manager is set up (the state dir exists); else return it with a hint.

    The state dir is never created: a missing one means ``stored: false`` and nothing is written.
    """
    data = report.to_dict()
    if os.path.isdir(state_dir):
        try:
            db = Database(StatePaths(Path(state_dir)).db)
            try:
                db.migrate()
                return reports.store_report(db, data, "cli")
            finally:
                db.close()
        except (OSError, sqlite3.Error, RuntimeError):
            warn("the report could not be stored in the manager database")
    return {**data, "stored_hint": STORED_HINT}


_redact_leaves = reports.redact_leaves


def _cs_hosts(state_dir: Any, registry: Any) -> dict[str, str]:
    """Return the hosts the apps StackHull already runs serve, from ``cs.db`` when it exists; never created."""
    path = StatePaths(Path(state_dir)).db
    if not path.is_file():
        return {}
    try:
        db = Database(path)
        try:
            return external_routes.app_owners(db, registry)
        finally:
            db.close()
    except (OSError, sqlite3.Error, RuntimeError):
        return {}


def migrate(a: Any) -> int:
    """``cs migrate --dry-run``: in-process and read-only against v1; never opens the runtime.

    The report is stored in ``cs.db`` only when the manager's state dir already exists.

    Exit codes: 0 no blockers, 2 blockers, 1 no report.
    """
    env = _common.make_host_env()
    state = discover_state(a.v1_state, env)
    if state is None:
        warn("no v1 install found" + (" at that --v1-state path" if a.v1_state else ""))
        return 1
    # An explicit --v1-state is deliberate and stays allowed: the apply guard still refuses a second migration.
    found = None if a.v1_state else _common.detect_v1(_common.ReadOnlyDocker(_common.make_docker()), env)
    if found is not None and _common.retired_v1(found, env) is not None:
        warn(f"the v1 install was already migrated; only its leftover state directory remains ({naming.cmd('doctor', '--preflight')} names it)")
        return 1
    try:  # the operator's confirmed mount declarations and named foreign guards
        answers = mount_policy.load_answers(a.mounts) if getattr(a, "mounts", None) else None
    except mount_policy.AnswersError as exc:
        warn(str(exc))
        return 1
    state_dir = _common.load_bootstrap_config().state_dir
    registry = Registry.load()
    try:
        report = run_dry_run(state, _common.ReadOnlyDocker(_common.make_docker()), env, registry,
                             state_dir=state_dir, mount_answers=answers,
                             cs_hosts=_cs_hosts(state_dir, registry))  # fmt: skip
    except ValueError:
        warn("the v1 state could not be read")
        return 1
    data = store_report(report, state_dir)
    if a.json:  # not say_json: redacting the encoded text turns the plan's "secrets" list into ****
        print(json.dumps(_redact_leaves(data), indent=2, default=str), flush=True)
    else:
        for line in render_text(data):
            say(line)
    return 2 if data["blockers"] else 0


MIGRATE_PHRASES = {"apply": "migrate cognitivesystems", "rollback": "roll back migration",
                   "finalize": "finalize migration"}  # fmt: skip


def _show_migration(st: dict[str, Any]) -> None:
    say(f"migration: {st['state']}" + (f" (run {st['run_id']})" if st.get("run_id") else ""))
    for s in st.get("steps", []):
        say(f"  {s['id']:<4} {s['state']:<9} {s['title']}" + (f" ({s['error']})" if s.get("error") else ""))
    for app in st.get("apps", []):
        say(f"  app {app['app_id']}: {app['state']}")
    if w := st.get("window"):
        say(f"rollback window: day {w['days_since'] + 1} of {w['recommended_days']}"
            + ("; OVERDUE: finalize, or roll back, soon" if w["overdue"] else ""))  # fmt: skip
    for item in st.get("checklist", []):
        say(f"  todo: {item}")


def migrate_client(client: LocalClient, a: Any) -> int:
    """``cs migrate --apply | --rollback | --finalize | --status``: through the local API with the local token.

    The three that change the host print the operator preconditions (apply), then need the typed phrase
    (``--confirm`` or the TTY); ``--yes`` never counts.
    """
    if a.status:
        st = client.get("/api/migrate/status")
        _show_migration(st) if not a.json else say_json(st)
        return 0
    verb = "apply" if a.apply else "rollback" if a.rollback else "finalize"
    if a.yes:
        warn("--yes is refused: type the confirmation phrase")
        return 2
    phrase = MIGRATE_PHRASES[verb]
    if verb == "apply":
        say("Before you apply, make sure you have:")
        for item in OPERATOR_PRECONDITION:
            say(f"  - {item}")
    typed = a.confirm
    if typed is None and _common.interactive():
        typed = input(f'Type "{phrase}" to continue: ')
    if (typed or "").strip() != phrase:
        warn(f'not confirmed: pass --confirm "{phrase}"')
        return 2
    body: dict[str, Any] = {"confirm": typed}
    if verb == "apply" and a.report_id:
        body["report_id"] = a.report_id
    if verb == "finalize":
        body["move_panel_port"] = a.move_panel_port or (_common.interactive() and ask("Move the panel to port 8800? [y/N] "))
    job = client.post(f"/api/migrate/{verb}", body)
    return _show_job(client, job, f"migrate.{verb}", SimpleNamespace(app=None, no_wait=False))


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs migrate`` parser."""
    s = sub.add_parser("migrate", help="plan, apply, roll back or finalize the move from a v1 install")
    verb = s.add_mutually_exclusive_group(required=True)
    verb.add_argument("--dry-run", action="store_true", help="report only; change nothing")
    verb.add_argument("--apply", action="store_true", help="migrate (needs --confirm or the typed phrase)")
    verb.add_argument("--rollback", action="store_true", help="bring v1 back until finalize")
    verb.add_argument("--finalize", action="store_true", help="remove v1 for good; rollback ends")
    verb.add_argument("--status", action="store_true", help="show the migration run")
    s.add_argument("--json", action="store_true")
    s.add_argument("--v1-state", help="the v1 state.json (default: discover it)")
    s.add_argument("--confirm", metavar="PHRASE", help="the typed phrase of apply, rollback or finalize")
    s.add_argument("--yes", action="store_true", help="refused: the phrase is always typed")
    s.add_argument("--report-id", help="apply this stored dry-run report (default: the newest)")
    s.add_argument("--move-panel-port", action="store_true", help="finalize: write port = 8800 to cs.toml")
    s.add_argument("--mounts", metavar="FILE", help="dry-run: the confirmed mount declarations and foreign guards (YAML)")


CLIENT_HANDLERS = {"migrate": migrate_client}
