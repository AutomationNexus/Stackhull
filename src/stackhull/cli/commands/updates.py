"""``cs updates``: the version offers: list them, skip or hold one, apply it (a major needs ``--allow-major``)."""

from __future__ import annotations

import argparse
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.core import naming

FIX_HINT = "Update StackHull; a release that handles this raises the tested version."
BUMP_NOTES = {"track": "joins the catalog's version track", "track_manual": "running version unknown; apply by hand"}


def _line(r: dict[str, Any]) -> str:
    """One row: ``app container  1.2.3 -> 1.3.0 (minor)`` plus its blocked reason, skip, hold, notice and error."""
    cur, new = r["current_tag"], r["available_tag"]
    head = f"{r['app']:<16} {r['container']:<12} "
    if new:
        bump = r["bump"] or "?"
        head += f"{cur} -> {new} ({bump})"
        if bump in BUMP_NOTES:
            head += f" [{BUMP_NOTES[bump]}]"
    else:
        head += f"{cur} (no version offer)"
    extra = []
    if r["blocked_reason"]:
        extra.append(f"blocked: {r['blocked_reason']}. {FIX_HINT}")
    if r.get("untested_tag"):  # above the tested ceiling; offered, never applied automatically
        tested = f"StackHull has tested up to {r['ceiling']}" if r.get("ceiling") else "not tested"
        extra.append(f"untested: {r['untested_tag']} ({r.get('untested_bump') or '?'}) is not yet validated by "
                     f"StackHull ({tested})")  # fmt: skip
    if r.get("above_ceiling"):
        extra.append(f"running {cur}; StackHull has validated up to {r.get('ceiling')}")
    if r["skipped_tag"]:
        extra.append(f"skipped {r['skipped_tag']}")
    if r["held_tag"]:
        extra.append(f"held {r['held_tag']}")
    if r["tags_error"]:
        extra.append(f"version check: {r['tags_error']}")
    if r.get("risk"):
        extra.append(f"{r['risk']['kind'].upper()}: {r['risk']['note']}")
    if r.get("notice"):
        extra.append(f"{r['notice']['kind']}: {r['notice']['message']}")
    return head + "".join(f"  | {e}" for e in extra)


def _pending(r: dict[str, Any]) -> bool:
    """Return True for a stored move that was not rolled back (the panel's pending rule, matching ``hasPending``)."""
    return ((r.get("available_digest") is not None and r.get("available_digest") != r.get("held_digest"))
            or (r.get("available_tag") is not None and r.get("available_tag") != r.get("held_tag")))


def _ls(client: LocalClient, a: Any) -> int:
    from stackhull.updates.policy import ANNOUNCING  # keeps the parser import light

    rows = [r for r in client.get("/api/updates") if not a.app or r["app"] == a.app]
    if a.json:
        say_json(rows)
    else:
        for r in rows:
            say(_line(r))
        if not rows:
            say("no update results")
        elif pending := sorted({r["app"] for r in rows if r.get("profile") in ANNOUNCING and _pending(r)}):
            n = len(pending)
            say(f"{n} app{' has' if n == 1 else 's have'} an update")
    return 0


def gates(rows: list[dict[str, Any]], app: str) -> tuple[bool, bool, bool]:
    """Return ``(major, unverified, untested)`` for ``app``'s rows.

    ``major`` and ``unverified`` need ``--allow-major``. ``untested``: nothing validated is on offer but a release
    above the tested ceiling is (or the last apply was refused for it), so only ``--allow-untested`` moves it.
    """
    mine = [r for r in rows if r["app"] == app]
    cls = lambda r: (r.get("notice") or {}).get("error_class")  # noqa: E731
    major = any(r.get("bump") == "major" or cls(r) == "major_requires_allow" for r in mine)
    unverified = any(r.get("bump") == "track_manual" or cls(r) == "unverified_version" for r in mine)
    refused = any(cls(r) == "untested_requires_allow" for r in mine)
    only_untested = any(r.get("untested_tag") for r in mine) and not any(r.get("available_tag") for r in mine)
    return major, unverified, refused or only_untested


def refusal(app: str, major: bool, unverified: bool, untested: bool = False) -> str | None:
    """Return the warning for an apply without its flags, naming the exact command; ``None`` if none is due.

    A move that is both untested and major names both flags, so running the hint verbatim asks for nothing more.
    """
    flags = (" --allow-major" if major or unverified else "") + (" --allow-untested" if untested else "")
    cmd = naming.cmd("updates", "apply", app) + flags
    if untested:
        return (f"{app}: the newest version is not yet validated by StackHull; to apply it anyway, run "
                f"{cmd} (or update StackHull first: a newer release may already validate it)")  # fmt: skip
    if major:
        return f"{app} has a major update on offer: read the release notes, then run {cmd}"
    if unverified:
        return (f"{app}: the running version could not be identified, so the offer may be older than what runs now; "
                f"run {cmd} to apply it anyway")  # fmt: skip
    return None


def _apply(client: LocalClient, a: Any) -> int:
    major, unverified, untested = gates(client.get("/api/updates"), a.app)
    needs_major = (major or unverified) and not a.allow_major
    needs_untested = untested and not a.allow_untested
    if needs_untested or needs_major:  # the hint names every flag the move needs, not only the missing one
        warn(refusal(a.app, major, unverified, untested))
        return 1
    what = "a major update" if major or not unverified else "a version that may be older than what runs now"
    if a.allow_untested:
        what = "a version StackHull has not validated" + (f" and {what}" if a.allow_major else "")
    if (a.allow_major or a.allow_untested) and not (
            a.yes or (_common.interactive() and ask(f"Apply {a.app} including {what}? [y/N] "))):
        warn("not done; confirm with --yes")
        return _common.DECLINED
    body = {"app": a.app, "allow_major": bool(a.allow_major), **({"allow_untested": True} if a.allow_untested else {})}
    out = client.post("/api/updates/apply", body)
    worst = 0
    for job_id in out["job_ids"]:
        worst |= _show_job(client, {"job_id": job_id}, "update.apply", a)
    return worst


def _notes(client: LocalClient, a: Any) -> int:
    """Read the app's own release notes for the offered move: the bodies, oldest first, then the warning."""
    q = f"/api/updates/{a.app}/notes?container={a.container}" + ("&refresh=true" if a.refresh else "")
    out = client.get(q)
    if a.json:
        say_json(out)
        return 0 if out["state"] in ("ready", "none", "no_offer") else 1
    if out.get("stale"):  # older notes kept over a failed re-read, in ready and none alike
        warn(f"{a.app}: the newer read from GitHub failed ({out['stale']}); "
             f"this is from the notes read {out.get('read_at') or 'earlier'}")  # fmt: skip
    if out["state"] == "none":
        say(out["reason"] or "no notes for this move")
        return 0
    if out["state"] == "no_offer":
        say(f"{a.app}: no version offer, so there is nothing to read notes for")
        return 0
    if out["state"] == "unavailable":
        warn(f"{a.app}: the notes are unavailable ({out['reason']})")
        return 1
    if out.get("risk"):
        warn(f"{out['risk']['kind']}: {out['risk']['note']} (back up before updating)")
    say(f"{a.app} {out['from_version']} -> {out['to_version']} (notes from {out['source']}):")
    for n in reversed(out["notes"]):
        say(f"  {n['version']}:")
        for line in (n["text"] or "").splitlines():
            say(f"    {line}")
    return 0


def updates(client: LocalClient, a: Any) -> int:
    """Dispatch ``cs updates ls | notes | skip | hold | unhold | apply``."""
    if a.action == "ls":
        return _ls(client, a)
    if a.action == "notes":
        return _notes(client, a)
    if a.action == "apply":
        return _apply(client, a)
    if a.action == "unhold":
        client.delete(f"/api/updates/{a.app}/hold")
        say(f"{a.app}: hold cleared")
        return 0
    client.post(f"/api/updates/{a.app}/{a.action}", {"tag": a.tag})
    say(f"{a.app}: {a.tag} {'skipped' if a.action == 'skip' else 'held'}")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs updates`` parser and its actions."""
    s = sub.add_parser("updates", help="version offers: list, skip, hold, unhold or apply one")
    act = s.add_subparsers(dest="action", required=True)
    ls = act.add_parser("ls", help="show each container's running version, the offer and why it is blocked")
    ls.add_argument("app", nargs="?", help="only this app")
    ls.add_argument("--json", action="store_true", help="print the API answer as JSON")
    for name, text in (("skip", "stop offering this version"), ("hold", "never apply this version on a schedule")):
        p = act.add_parser(name, help=text)
        p.add_argument("app")
        p.add_argument("tag", help="the offered version tag")
    act.add_parser("unhold", help="clear the app's hold").add_argument("app")
    no = act.add_parser("notes", help="read the app's own release notes for the offered update")
    no.add_argument("app")
    no.add_argument("--container", default="main", help="the container (default main)")
    no.add_argument("--refresh", action="store_true", help="ask GitHub again instead of the six-hour cache")
    no.add_argument("--json", action="store_true", help="print the API answer as JSON")
    ap = act.add_parser("apply", help="update one app to its offered version now")
    ap.add_argument("app")
    ap.add_argument("--allow-major", action="store_true", help="allow a major version (read the release notes first)")
    ap.add_argument("--allow-untested", action="store_true",
                    help="allow a version StackHull has not yet validated (never automatic; recorded)")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--no-wait", action="store_true", help="print the job id and return")


CLIENT_HANDLERS = {"updates": updates}
