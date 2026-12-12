"""``cs app upgrade <app>``: the manual, one-way generation upgrade of any app with a shipped provider.

Without a flag it prints the cheap state (the generation, the offered hop, the newest run and its rollback window).
``--dry-run`` runs the full preflight. The upgrade (``--confirm``) and the rollback (``--rollback``) need the typed
phrase (``--confirm`` or the TTY); ``--yes`` never counts. ``--finalize`` releases the pre-upgrade snapshot: no
rollback after it, so it asks y/N on a terminal and needs ``--confirm "finalize <app>"`` off one. ``cs stalwart upgrade`` is an alias that calls ``run`` with the legacy API paths.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from stackhull.apps.generation_upgrade import KIND
from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.core import naming


@dataclass(frozen=True)
class Paths:
    """The API paths a run talks to (the Stalwart alias keeps the deprecated ones for the three that moved)."""

    preflight: str
    start: str
    rollback: str


def paths_for(app: str) -> Paths:
    """Return the generic ``/api/apps/<app>/generation-upgrade`` paths."""
    base = f"/api/apps/{app}/generation-upgrade"
    return Paths(f"{base}/preflight", base, f"{base}/rollback")


def add_flags(p: argparse.ArgumentParser) -> None:
    """Add the flags ``cs app upgrade`` and ``cs stalwart upgrade`` share."""
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="run the full preflight only; change nothing")
    mode.add_argument("--rollback", action="store_true", help="roll the newest upgrade back (while it is possible)")
    mode.add_argument("--finalize", action="store_true",
                      help="release the pre-upgrade snapshot: no rollback after this")  # fmt: skip
    p.add_argument("--confirm", metavar="PHRASE", help='the typed phrase ("upgrade <app>", "roll back <app>" or "finalize <app>")')
    p.add_argument("--yes", action="store_true", help="refused: the phrase is always typed")
    p.add_argument("--json", action="store_true")


def _days(seconds: int) -> str:
    d, rest = divmod(max(seconds, 0), 86400)
    h = rest // 3600
    return f"{d}d {h}h" if d else f"{h}h"


def show_preflight(app: str, pre: dict[str, Any]) -> None:
    """Print a preflight: the verdict, every refusal with its fix, the sizes and the newest run when given."""
    say(f"{app} upgrade preflight: " + ("ok" if pre["ok"] else "REFUSED"))
    for r in pre["refusals"]:
        say(f"  {r['code']}: {r['message']}")
        say(f"    fix: {r['fix']}")
    if pre.get("data_bytes"):
        say(f"  data: {pre['data_bytes']} bytes, {pre['free_bytes']} free under the config root")
    if last := pre.get("last"):
        say(f"  last run: {last['state']} at {last['phase']}" + (f" ({last['verdict']})" if last.get("verdict") else ""))


def show_state(app: str, st: dict[str, Any]) -> None:
    """Print the cheap state: the generation, the offered hop (keeps, loses, notes) and the newest run."""
    say(f"{app}: generation {st['generation']}")
    hop = st.get("hop")
    if hop:
        say(f"  offered: {hop['from_label']} -> {hop['to_label']} (one-way, manual, never automatic)")
        say(f"    keeps: {', '.join(st['keeps'])}")
        say(f"    loses: {', '.join(st['loses'])}")
        for note in st.get("notes") or []:
            say(f"    note: {note}")
        if st.get("notes_url"):
            say(f"    release notes: {st['notes_url']}")
        say(f'    run it: {naming.cmd("app", "upgrade", app, "--dry-run")}, then --confirm "{st["phrase"]}"')
    else:
        say("  no upgrade is offered (the newest shipped generation, or no path shipped yet)")
    if st.get("running_job_id"):
        say(f"  running: job {st['running_job_id']}")
    last = st.get("last_run")
    if not last:
        say("  last run: none")
        return
    say(f"  last run: {last['from_label']} -> {last['to_label']}: {last['state']} at {last['phase']}"
        + (f", finished {last['finished_at']}" if last.get("finished_at") else ""))  # fmt: skip
    if last.get("window_remaining_seconds") is not None:
        left = _days(last["window_remaining_seconds"])
        say("  rollback window: " + (f"{left} left" if not last["needs_finalize"] else "over, finalize or roll back"))
    if last["rollback_available"]:
        say(f'  rollback: {naming.cmd("app", "upgrade", app, "--rollback")} --confirm "{last["rollback_phrase"]}"')
        say(f"    {last['rollback_warning']}")
    if last["finalize_available"]:
        say(f"  finalize: {naming.cmd('app', 'upgrade', app, '--finalize')}")


def _typed(a: Any, phrase: str) -> str | None:
    """Return the confirmed phrase, or ``None`` after warning (``--yes`` never counts)."""
    typed = a.confirm
    if typed is None and _common.interactive():
        typed = input(f'Type "{phrase}" to continue: ')
    if (typed or "").strip() != phrase:
        warn(f'not confirmed: pass --confirm "{phrase}"')
        return None
    return typed


def _no_offer(exc: ApiFailure) -> bool:
    """Say whether the API answered "installed, but no hop is offered" (not an unknown app)."""
    return exc.status == 409 and isinstance(exc.detail, dict) and exc.detail.get("code") == "no_upgrade_offered"


def run(client: LocalClient, app: str, a: Any, *, paths: Paths | None = None,
        rollback: tuple[str, str] | None = None, bare_runs: bool = False) -> int:  # fmt: skip
    """Run the action ``a`` asks for on ``app``.

    ``paths`` are the API paths (the generic ones by default). ``rollback`` is the (phrase, warning) of a rollback
    (default: the ones the state's newest run carries, since a rollback belongs to the run, not the offered hop).
    ``bare_runs`` keeps the legacy ``cs stalwart upgrade``: no flag means the upgrade, which still needs the
    phrase, instead of printing the state.
    """
    p = paths or paths_for(app)
    base = f"/api/apps/{app}/generation-upgrade"
    if a.finalize:
        phrase = f"finalize {app}"
        if a.yes:
            warn(f'--yes is refused: answer the prompt on a terminal or pass --confirm "{phrase}"')
            return 2
        if a.confirm is not None:
            if a.confirm.strip() != phrase:
                warn(f'not confirmed: pass --confirm "{phrase}"')
                return 2
        elif not _common.interactive():
            warn(f'not confirmed: off a terminal, pass --confirm "{phrase}"')
            return 2
        elif not ask(f"Finalize the {app} upgrade (no rollback after this)? [y/N] "):
            warn("cancelled")
            return 2
        return _show_job(client, client.post(f"{base}/finalize"), KIND, SimpleNamespace(app=app, no_wait=False))
    if a.dry_run:
        try:
            pre = client.get(p.preflight)
        except ApiFailure as exc:
            if not _no_offer(exc):
                raise
            say_json({"app": app, "offered": False, "message": exc.message}) if a.json else say(exc.message)
            return 0
        say_json(pre) if a.json else show_preflight(app, pre)
        return 0 if pre["ok"] else 2
    if not (a.rollback or a.confirm is not None or a.yes or bare_runs):
        st = client.get(base)
        say_json(st) if a.json else show_state(app, st)
        return 0
    phrase = ""
    if not a.rollback:
        pre = client.get(p.preflight)
        if not pre["ok"]:
            show_preflight(app, pre)
            return 2
        phrase = pre["phrase"]
    if a.yes:
        warn("--yes is refused: type the confirmation phrase")
        return 2
    if a.rollback:
        if rollback is None:
            last = client.get(base).get("last_run") or {}
            rollback = (last.get("rollback_phrase") or f"roll back {app}", last.get("rollback_warning") or "")
        phrase = rollback[0]
        if rollback[1]:
            warn(f"a rollback restores the upgrade's snapshot: {rollback[1]}")
    typed = _typed(a, phrase)
    if typed is None:
        return 2
    job = client.post(p.rollback if a.rollback else p.start, {"confirm": typed})
    return _show_job(client, job, KIND, SimpleNamespace(app=app, no_wait=False))


def app_upgrade(client: LocalClient, a: Any) -> int:
    """``cs app upgrade <app>``."""
    return run(client, a.app, a)
