"""``cs update``: check for, apply and roll back image updates."""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import JobPrinter, ask, say, say_json, warn
from stackhull.cli.commands import _common, updates
from stackhull.cli.commands._common import _show_job, follow
from stackhull.core import naming


UPDATE_USAGE = (f"usage: {naming.cmd('update')} --check [<app>] [--json] | <app> [--yes] | --all [--safe] [--yes]"
                " | <app> --rollback [--dry-run] [--yes]")


def _usage() -> int:
    warn(UPDATE_USAGE)
    return 2


def _confirm(a: Any, question: str) -> bool:
    if a.yes or (_common.interactive() and ask(question)):
        return True
    warn("not done; confirm with --yes")
    return False


def _skip(r: dict[str, Any]) -> str | None:
    if not r["auto_update_effective"]:
        return "skip (toggle off)"
    if r["available_digest"] and r["available_digest"] == r.get("held_digest") and not _version_due(r):
        return "skip (rolled back)"
    return None


AUTO_BUMPS = ("patch", "minor", "track")  # what a scheduled run (and ``--all``) applies; the rest is by hand


def gated(r: dict[str, Any]) -> tuple[str, str] | None:
    """Return ``(tag, reason)`` for a version offer ``--all`` never applies, else ``None``.

    A major, a move of an unidentified running version (``track_manual``) and a held offer wait for
    ``cs updates apply``; a skipped offer is no offer.
    """
    offer = r.get("available_tag")
    if not offer or offer == r.get("skipped_tag"):
        return None
    if r.get("bump") == "major":
        return "skip (major)", f"{offer} is a major update; read the release notes"
    if r.get("bump") == "track_manual":
        return "skip (unverified)", f"the running version could not be identified, so {offer} may be older"
    if offer == r.get("held_tag"):
        return "skip (held)", f"{offer} is held; only a manual apply takes it"
    return None


def _hint(app: str, rows: list[dict[str, Any]]) -> str:
    major, unverified, untested = updates.gates(rows, app)
    return (naming.cmd("updates", "apply", app) + (" --allow-major" if major or unverified else "")
            + (" --allow-untested" if untested else ""))


def _untested_rows(listed: list[dict[str, Any]], app: str | None) -> list[dict[str, Any]]:
    """Return the rows with a newer version above the tested ceiling; ``--all`` never applies them."""
    return [r for r in listed if r.get("untested_tag") and (not app or r["app"] == app)]


def _show_untested(listed: list[dict[str, Any]], app: str | None, all_apps: bool) -> None:
    """Say how many newer versions StackHull has not validated; ``--all`` also names each one's command."""
    rows = _untested_rows(listed, app)
    if not rows:
        return
    if all_apps:
        for r in rows:
            say(f"{'skip (untested)':<18} {r['app']:<16} {r['container']:<12} {r['tag']:<12} {r['untested_tag']}")
            say(f"{'':<18} not yet validated: run {_hint(r['app'], listed)}")
    n = len(rows)
    say(f"{n} newer version{'s' if n != 1 else ''} not yet validated by StackHull (see {naming.cmd('updates', 'ls')})")


def _version_due(r: dict[str, Any]) -> bool:
    return bool(r.get("available_tag") and r.get("bump") in AUTO_BUMPS and gated(r) is None)


def _update_plan(listed: list[dict[str, Any]], app: str | None) -> tuple[list[dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    """Return the rows to update and the (reason, row) pairs skipped; a named app skips nothing.

    ``--all`` skips a container whose toggle is off or whose digest was rolled back by hand. A patch, minor or
    track version offer counts as an update like a digest move; a gated offer is listed by ``_gated_plan``.
    """
    rows = [r for r in listed if (r["available_digest"] or _version_due(r)) and (not app or r["app"] == app)]
    if app:
        return rows, []
    return [r for r in rows if not _skip(r)], [(s, r) for r in rows if (s := _skip(r))]


def _gated_plan(listed: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return ``(tag, reason, row)`` for every gated version offer (``--all`` only)."""
    return [(g[0], g[1], r) for r in listed if (g := gated(r))]


def _tag_move(r: dict[str, Any]) -> str:
    return f"{r.get('current_tag') or r['tag']} -> {r['available_tag']}"


def _move(r: dict[str, Any]) -> str:
    """Say what the job moves: the version for a due version offer, else the digest (a gated row's digest move)."""
    if _version_due(r):
        return _tag_move(r)
    return (f"{(r['current_digest'] or '-').removeprefix('sha256:')[:12]} -> "
            f"{r['available_digest'].removeprefix('sha256:')[:12]}")  # fmt: skip


def _show_update_plan(todo: list[dict[str, Any]], skipped: list[tuple[str, dict[str, Any]]]) -> None:
    for tag, r in [("update", r) for r in todo] + skipped:
        say(f"{tag:<18} {r['app']:<16} {r['container']:<12} {r['tag']:<12} {_move(r)}")


def _show_gated(listed: list[dict[str, Any]], gated_rows: list[tuple[str, str, dict[str, Any]]],
                shown: list[dict[str, Any]]) -> None:  # fmt: skip
    """Name the command for each gated version offer; a row already listed (its digest move) gets the hint only.

    a gated row with a digest move is queued for the digest alone, so it is listed once, as an
    update without a version arrow, and the version offer is the hint under it.
    """
    for tag, reason, r in gated_rows:
        if not any(r is s for s in shown):
            say(f"{tag:<18} {r['app']:<16} {r['container']:<12} {r['tag']:<12} {_tag_move(r)}")
        say(f"{'':<18} {reason}: run {_hint(r['app'], listed)}")


def _rollback(client: LocalClient, a: Any) -> int:
    """``cs update APP --rollback [--dry-run] [--yes]``: preview, confirm, queue and follow the rollback."""
    p = client.post(f"/api/updates/rollback/{a.app}/preview")
    say(f"roll back {a.app} to the snapshot of update job {p['snapshot_job']} (rev {p['source_rev']}, "
        f"{p['age_seconds'] // 60} min old)")  # fmt: skip
    for key, digest in p["restored"].items():
        say(f"  {key}: {(p['current'].get(key) or '-').removeprefix('sha256:')[:12]} -> {digest.removeprefix('sha256:')[:12]}")
    for w in p["warnings"]:
        warn(w)
    if a.dry_run:
        say("dry run: nothing was changed")
        return 0
    if not _confirm(a, f"Roll {a.app} back? [y/N] "):
        return _common.DECLINED
    job = client.post(f"/api/updates/rollback/{a.app}")
    return _show_job(client, job, "update.rollback", a)


def _safe_all(client: LocalClient, a: Any) -> int:
    """``cs update --all --safe``: preview the safe version offers, confirm, then queue just those."""
    plan = client.get("/api/updates/plan")
    for e in plan["entries"]:
        say(f"{'update':<18} {e['app']:<16} {e['container']:<12} {e['current']} -> {e['target']} ({e['bump']})")
    for g in plan["gated"]:
        warn(f"left for a manual apply: {g['app']}/{g['container']} {g['tag']} ({g['reason']})")
    if not plan["entries"]:
        say("nothing safe to update")
        return 0
    if a.dry_run:
        say("dry run: nothing was changed")
        return 0
    if not _confirm(a, "Update these apps? [y/N] "):
        return _common.DECLINED
    out = client.post("/api/updates/apply", {"all": True, "safe": True})
    if not out["job_ids"]:
        say("nothing queued")
        return 0
    worst = 0
    for job_id in out["job_ids"]:
        worst |= _show_job(client, {"job_id": job_id}, "update.apply", SimpleNamespace(app=None, no_wait=a.no_wait))
    return worst


def _update_apps(client: LocalClient, a: Any) -> int:
    """``cs update APP`` and ``--all``: list what would change, confirm, queue and follow each job in turn."""
    if getattr(a, "safe", False):
        return _safe_all(client, a) if a.all and not a.app else _usage()
    listed = client.get("/api/updates")
    if a.app and not a.all and (why := updates.refusal(a.app, *updates.gates(listed, a.app))):
        warn(why)  # the job would refuse it; name the command that applies it
        return 1
    todo, skipped = _update_plan(listed, None if a.all else a.app)
    _show_update_plan(todo, skipped)
    if a.all:  # a gated offer is never queued; say why and name the command that applies it
        _show_gated(listed, _gated_plan(listed), todo + [r for _, r in skipped])
    _show_untested(listed, a.app, a.all)
    if not todo and not a.app:
        say("nothing to update")
        return 0
    if a.dry_run:
        say("dry run: nothing was changed")
        return 0
    if not _confirm(a, "Update " + (a.app or "these apps") + "? [y/N] "):
        return _common.DECLINED
    out = client.post("/api/updates/apply", {"all": True} if a.all else {"app": a.app})
    if not out["job_ids"]:
        say("nothing queued")  # the server found nothing to apply (it moved since the list)
        return 0
    worst = 0
    for job_id in out["job_ids"]:
        worst |= _show_job(client, {"job_id": job_id}, "update.apply", SimpleNamespace(app=a.app, no_wait=a.no_wait))
    return worst


def update(client: LocalClient, a: Any) -> int:
    """``cs update``: ``--check`` runs the digest check; ``APP`` or ``--all`` applies; ``--rollback`` undoes.

    ``--json`` is offered with ``--check`` only: an apply or a rollback prints text, so it is refused there (exit 2)
    rather than printing text to a caller that asked for JSON.
    """
    if a.json and not a.check:
        warn("--json is offered with --check only")
        return _usage()
    if a.rollback:
        return _rollback(client, a) if a.app and not (a.all or a.check) else _usage()
    if a.all or (a.app and not a.check):
        return _update_apps(client, a) if not (a.all and (a.app or a.check)) else _usage()
    if not a.check:
        return _usage()
    job = client.post("/api/updates/check", {"app": a.app} if a.app else {})
    job_id = job["job_id"]
    if not a.json:
        JobPrinter("update.check", a.app).header(job_id)
    status = follow(client, job_id, quiet=a.json)
    if status is None:  # a second Ctrl-C
        return 1
    rows = [r for r in client.get("/api/updates") if not a.app or r["app"] == a.app]
    if a.json:
        say_json(rows)
    else:
        for r in rows:
            short = (r["available_digest"] or "-").removeprefix("sha256:")[:12]
            say(f"{r['app']:<16} {r['container']:<12} {r['tag']:<12} {r['last_result'] or '-':<18} "
                f"available={short}")  # fmt: skip
        if not rows:
            say("no update results")
    if status != "succeeded":
        warn(f"job {job_id} {status}")
    return 0 if status == "succeeded" else 1


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs update`` parser."""
    s = sub.add_parser("update", help="check for newer images, update an app or every app, or roll one back")
    s.add_argument("--check", action="store_true", help="HEAD every container's image and list the results")
    s.add_argument("app", nargs="?", help="the app to update or roll back (with --check: only this app)")
    s.add_argument("--all", action="store_true", help="update every app that has one, respecting the toggles")
    s.add_argument("--safe", action="store_true", help="with --all: only safe version offers (patch/minor at or below the tested ceiling)")
    s.add_argument("--rollback", action="store_true", help="restore the app's stack, config and images from before its last update")
    s.add_argument("--dry-run", action="store_true", help="show what would happen; change nothing")
    s.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    s.add_argument("--no-wait", action="store_true", help="print the job id(s) and return")
    s.add_argument("--json", action="store_true", help="with --check: print the results as JSON (refused otherwise)")


CLIENT_HANDLERS = {"update": update}
