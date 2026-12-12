"""``cs switch``: switch an installed app for another of its group, and manage the parked old app.

``cs switch <from> <to>`` previews, asks, then confirms with the preview's hash. ``ls``, ``show``, ``rollback``,
``finalize`` and ``alias rm`` use the ``/api/switches`` routes. The local token passes the re-auth check the
API puts on the sensitive routes; a ``reauth_required`` answer is reported as such.
"""

from __future__ import annotations

import argparse
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.cli.output import say, say_json, warn
from stackhull.core import naming

VERBS = ("ls", "show", "rollback", "finalize", "alias")
LOST = "data created on the new app since the switch is lost; the old app is restored exactly as it was parked"
USAGE = f"usage: {naming.cmd('switch')} <from> <to> | ls | show <id> | rollback <id> | finalize <id> | alias rm <group> <label>"


def _list(items: Any) -> str:
    return ", ".join(items) if items else "none"


def _show_preview(p: dict[str, Any]) -> None:
    say(f"switch {p['from_app']} -> {p['to_app']} ({p['title']})")
    say(f"  carries: {_list(p['carries'])}")
    say(f"  does not carry: {_list(p['drops'])}")
    ports = p["ports"]
    say(f"  ports: released {_list(ports['released'])}; new {_list(ports['new'])}; shared {_list(ports['shared'])}")
    dns = p["dns"]
    say(f"  dns: added {_list(dns.get('names_added'))}; dropped {_list(dns.get('names_dropped'))}; "
        f"aliases kept {_list(dns.get('aliases_kept'))}")  # fmt: skip
    for r in p["relinks"]:
        say(f"  relink: {r['consumer']} ({r['capability']}) -> {r['to_provides']}")
    say(f"  {p['from_app']} is parked for {p['keep_days']} days, then kept until you finalize (never auto-deleted)")
    say(f"  rollback: {p['rollback_note']}")
    for w in p["warnings"]:
        warn(f"  warning: {w}")


def _row(s: dict[str, Any]) -> str:
    end = s["window_end"] or "-"
    if s["window_expired"]:
        end += " (expired)"
    return f"{s['id']}  {s['group']}  {s['from_app']} -> {s['to_app']}  {s['state']}  window end {end}"


def _detail(s: dict[str, Any]) -> None:
    say(_row(s))
    say(f"  phase: {s['phase']}; job: {s['job_id']}; snapshot: {s['snapshot_id'] or '-'}")
    for key, label in (("carried", "carried"), ("not_carried", "not carried"), ("aliases", "aliases"),
                       ("warnings", "warnings"), ("rollback_warnings", "rollback warnings")):  # fmt: skip
        if s[key]:
            say(f"  {label}: {_list(s[key])}")
    if s["error"]:
        say(f"  error: {s['error']} (phase {s['failed_phase'] or '-'})")
    if s["rollback_error"]:
        say(f"  last rollback failed: {s['rollback_error']}")


def _typed(a: Any, phrase: str) -> bool:
    typed = a.confirm
    if typed is None and _common.interactive():
        typed = input(f'Type "{phrase}" to continue: ')
    if (typed or "").strip() != phrase:
        warn(f'not confirmed: pass --confirm "{phrase}"')
        return False
    return True


def _ask(a: Any, question: str) -> bool:
    if a.yes:
        return True
    if not _common.interactive():
        warn("not confirmed: pass --yes")
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def _follow(client: LocalClient, job: dict[str, Any], kind: str, a: Any) -> int:
    return _show_job(client, job, kind, SimpleNamespace(app=None, no_wait=a.no_wait))


def _do_switch(client: LocalClient, a: Any, src: str, dst: str) -> int:
    p = client.get(f"/api/apps/{quote(dst, safe='')}/switch/preview?from={quote(src, safe='')}&keep_days={a.keep_days}")
    if a.json and a.preview:
        say_json(p)
        return 0
    _show_preview(p)
    if a.preview:
        return 0
    if not _ask(a, f"Switch {src} to {dst}?"):
        return _common.DECLINED
    try:
        job = client.post(f"/api/apps/{quote(dst, safe='')}/switch",
                          {"from": src, "preview_hash": p["preview_hash"], "keep_days": p["keep_days"]})  # fmt: skip
    except ApiFailure as exc:
        if exc.code == "preview_stale":
            warn("the switch preview changed since it was shown: run the command again to see the new preview")
            return 2
        raise
    return _follow(client, job, "app.switch", a)


def _need_id(a: Any, args: list[str]) -> int | None:
    if len(args) != 1 or not args[0].isdigit():
        warn(USAGE)
        return None
    return int(args[0])


def switch(client: LocalClient, a: Any) -> int:
    """Run ``cs switch``: the verb is the first word when it is one of ``VERBS``, else ``<from> <to>``."""
    args: list[str] = list(a.args)
    verb = args[0] if args and args[0] in VERBS else None
    if a.json and (verb in ("rollback", "finalize") or (verb is None and not a.preview)):
        warn("--json is offered with --preview, ls, show and alias rm only: a switch, rollback or finalize prints text")
        warn(USAGE)
        return 2
    if verb is None:
        if len(args) != 2:
            warn(USAGE)
            return 2
        return _do_switch(client, a, args[0], args[1])
    rest = args[1:]
    if verb == "ls":
        rows = client.get("/api/switches")["switches"]
        if a.json:
            say_json(rows)
            return 0
        for s in rows:
            say(_row(s))
        if not rows:
            say("no switches")
        return 0
    if verb == "alias":
        if len(rest) != 3 or rest[0] != "rm":
            warn(USAGE)
            return 2
        r = client.call("DELETE", f"/api/switch-groups/{quote(rest[1], safe='')}/aliases/{quote(rest[2], safe='')}")
        if a.json:
            say_json(r)
        else:
            say(r["dns_note"])
        return 0
    if (sid := _need_id(a, rest)) is None:
        return 2
    s = client.get(f"/api/switches/{sid}")
    if verb == "show":
        say_json(s) if a.json else _detail(s)
        return 0
    if verb == "rollback":
        warn(f"a rollback of switch {sid}: {LOST}")
        if not _ask(a, f"Roll switch {sid} back?"):
            return _common.DECLINED
        return _follow(client, client.post(f"/api/switches/{sid}/rollback"), "app.switch.rollback", a)
    parked = s["to_app"] if s["state"] == "rolled_back" else s["from_app"]
    phrase = f"FINALIZE {parked}"
    warn(f"finalize deletes {parked}'s retained config, unpins its snapshot and retires its secrets; it cannot be undone")
    if not _typed(a, phrase):
        return 2
    return _follow(client, client.post(f"/api/switches/{sid}/finalize", {"confirm": phrase}), "app.switch.finalize", a)


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs switch`` parser."""
    s = sub.add_parser("switch", help="switch an app for another of its group; list, roll back or finalize switches",
                       usage="cs switch <from> <to> [--preview] [--keep-days N] [--yes] | ls | show <id> | "
                             "rollback <id> | finalize <id> | alias rm <group> <label>")  # fmt: skip
    s.add_argument("args", nargs="*", metavar="ARG", help="<from> <to>, or ls, show <id>, rollback <id>, "
                   "finalize <id>, alias rm <group> <label>")  # fmt: skip
    s.add_argument("--preview", action="store_true", help="show what the switch does and change nothing")
    s.add_argument("--keep-days", type=int, default=7, metavar="N", help="days the old app stays parked (default 7)")
    s.add_argument("--yes", action="store_true", help="do not ask (never accepted for finalize)")
    s.add_argument("--confirm", metavar="PHRASE", help="the typed phrase for finalize: FINALIZE <parked app>")
    s.add_argument("--no-wait", action="store_true", help="print the job id and return")
    s.add_argument("--json", action="store_true",
                   help="with --preview, ls, show or alias rm: print the answer as JSON (refused otherwise)")


CLIENT_HANDLERS = {"switch": switch}
