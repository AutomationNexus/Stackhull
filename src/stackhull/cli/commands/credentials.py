"""``cs credentials``: an app's secrets over the credential routes (WP-55c, ADR-068).

``list`` shows facts only. ``reveal`` prints the one value alone on stdout (the server writes the ``secret.reveal``
activity row). ``verify`` checks the stored values with one login each against the running apps and prints the
verdicts (WP-192). ``rotate`` and ``set`` are destructive: ``[y/N]`` on a terminal, ``--yes`` off one. ``set`` reads
the value from stdin off a terminal, or from an echo-off prompt asked twice on one, never from an argument (S1).
``set --current`` then follows the check the server queues and prints the app's verdict on the stored value (#31).
The API words every refusal; the CLI prints it as it comes.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job, follow
from stackhull.cli.commands.notify import _Usage, print_json, prompt_secret, stdin_line
from stackhull.cli.output import ask, say, warn


def _path(a: Any, verb: str) -> str:
    return f"/api/apps/{a.app}/credentials/{a.name}/{verb}"


def _confirm(a: Any, what: str, question: str) -> int | None:
    """Rule 2: ``None`` to go on, or the exit code of a refusal (nothing was sent)."""
    if a.yes:
        return None
    if not _common.interactive():
        warn(f"{what} is destructive: pass --yes to confirm")
        return 2
    if not ask(question):
        warn("cancelled")
        return _common.DECLINED
    return None


def _list(client: LocalClient, a: Any) -> int:
    doc = client.get(f"/api/apps/{a.app}/credentials")
    if a.json:
        print_json(doc)
        return 0
    say(f"{'NAME':<24} {'KIND':<10} {'HARVEST':<10} {'ROTATABLE':<10} {'SET':<6} {'STATE':<11} ROTATED_AT")
    for c in doc["credentials"]:
        say(f"{c['name']:<24} {c['kind']:<10} {c['harvest']:<10} {str(c['rotatable']).lower():<10} "
            f"{'set' if c['set'] else 'unset':<6} {state(c):<11} {c['rotated_at'] or '-'}")  # fmt: skip
    return 0


def state(c: dict[str, Any]) -> str:
    """Return the STATE column (WP-190): whether the stored value is the app's live one."""
    if not c.get("set"):
        return "-"
    return {True: "in use", False: "not in use"}.get(c.get("in_use"), "unknown")  # type: ignore[arg-type]


def _reveal(client: LocalClient, a: Any) -> int:
    value = client.post(_path(a, "reveal"))["value"]
    sys.stdout.write(value + "\n")  # the value alone, unredacted, so it pipes; nothing else on stdout
    sys.stdout.flush()
    return 0


def _rotate(client: LocalClient, a: Any) -> int:
    question = f"Rotate {a.app} {a.name}? The app restarts with a new value. [y/N] "
    if (refused := _confirm(a, f"rotate {a.app} {a.name}", question)) is not None:
        return refused
    return _show_job(client, client.post(_path(a, "rotate")), "secret.rotate", a)


def _reharvest(client: LocalClient, a: Any) -> int:
    return _show_job(client, client.post(_path(a, "reharvest")), "secret.reharvest", a)


def _set(client: LocalClient, a: Any) -> int:
    if a.value is not None:  # caught here, not by argparse, which would repeat it as "unrecognized"
        raise _Usage("a value is never taken from an argument: pipe it on stdin with --yes, or run on a terminal")
    action = "current" if a.current else "reset"
    question = (f"Store a new value for {a.app} {a.name} "
                + ("as the one the app already uses? [y/N] " if a.current else "and make the app use it? [y/N] "))  # fmt: skip
    if (refused := _confirm(a, f"set {a.app} {a.name}", question)) is not None:
        return refused
    on_tty = _common.interactive() or sys.stdin.isatty()  # a terminal on stdin is never read with echo on
    value = prompt_secret(f"{a.app} {a.name}", twice=True) if on_tty else stdin_line()
    out = client.put(f"/api/apps/{a.app}/secrets/{a.name}", {"value": value, "action": action})
    if a.current:
        return _stored(client, a, out.get("job_id"))
    return _show_job(client, {"job_id": out["job_id"]}, "secret.rotate", a)


def _stored(client: LocalClient, a: Any, job_id: int | None) -> int:
    """#31: after ``--current``, follow the check the server queued and say whether the app accepts the value.

    Exit 1 only when the app refused it (the value stays stored); an app without a check prints the plain line.
    """
    line = f"{a.app} {a.name} stored as the current value"
    if job_id is None:
        say(line)
        return 0
    if a.no_wait:
        say(f"{line}; checking it against the app")
        say(job_id)
        return 0
    status = follow(client, job_id, quiet=True)
    if status != "succeeded":
        say(f"{line}; the check did not finish ({status or 'interrupted'}): cs credentials verify {a.app}")
        return 0
    doc = client.get(f"/api/apps/{a.app}/credentials")
    last = next((c.get("last_check") for c in doc["credentials"] if c["name"] == a.name), None) or {}
    if last.get("job_id") != job_id:
        # #31: a skipped check writes no row (a log line only, never an error on a job that succeeded), and a row
        # from an earlier check is not this job's answer.
        say(f"{line}; not checked; run cs credentials verify {a.app}")
        return 0
    verdict, reason = last.get("verdict"), last.get("reason") or "-"
    if verdict == "accepted":
        say(f"{a.app} {a.name} stored and verified: the app accepts it")
        return 0
    if verdict == "rejected":
        say(f"{a.app} {a.name} stored, but the app rejects it ({reason})")
        return 1
    if verdict == "unknown":
        say(f"{line}; not confirmed ({reason})")
        return 0
    say(f"{line}; not checked")
    return 0


def _checked_apps(client: LocalClient, app: str | None) -> list[dict[str, Any]]:
    if app:
        return [client.get(f"/api/apps/{app}/credentials")]
    docs = []
    for i in (x["id"] for x in client.get("/api/apps?installed=true")["apps"]):
        try:
            docs.append(client.get(f"/api/apps/{i}/credentials"))
        except ApiFailure as exc:
            if exc.status != 404:
                raise
            # an installed app whose definition is gone has no credential route; it is named elsewhere
    return [doc for doc in docs if doc.get("verifiable")]


def check_rows(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per stored, non-derived secret: APP, CREDENTIAL (its label), STATE and the last check's REASON."""
    out = []
    for doc in docs:
        for c in doc["credentials"]:
            if c.get("derived_from") or not c.get("set"):
                continue
            last = c.get("last_check") or {}
            out.append({"app": doc["app"], "name": c["name"], "credential": c.get("label") or c["name"],
                        "state": state(c), "verdict": last.get("verdict"), "reason": last.get("reason"),
                        "checked_at": last.get("at"), "verified_at": c.get("verified_at")})  # fmt: skip
    return out


def _verify(client: LocalClient, a: Any) -> int:
    path = f"/api/apps/{a.app}/credentials/verify" if a.app else "/api/credentials/verify"
    job = client.post(path)
    if a.no_wait:
        if a.json:
            print_json(job)
        else:
            say(job["job_id"])
        return 0
    if a.json:
        status = follow(client, job["job_id"], quiet=True)
        rows = check_rows(_checked_apps(client, a.app))
        print_json({"job_id": job["job_id"], "status": status, "credentials": rows})
        return 0 if status == "succeeded" else 1
    code = _show_job(client, job, "credentials.verify", argparse.Namespace(app=a.app, no_wait=False))
    rows = check_rows(_checked_apps(client, a.app))
    if not rows:
        say("no stored credential to check")
        return code
    w = max(len(r["app"]) for r in rows) + 2
    cw = max(len(r["credential"]) for r in rows) + 2
    say(f"{'APP':<{w}} {'CREDENTIAL':<{cw}} {'STATE':<11} REASON")
    for r in rows:
        say(f"{r['app']:<{w}} {r['credential']:<{cw}} {r['state']:<11} {r['reason'] or '-'}")
    return code


VERBS = {"list": _list, "reveal": _reveal, "rotate": _rotate, "reharvest": _reharvest, "set": _set, "verify": _verify}


def credentials_cmd(client: LocalClient, a: Any) -> int:
    """``cs credentials <verb>``; a refused input is a usage error (exit 2)."""
    try:
        return VERBS[a.action](client, a)
    except _Usage as exc:
        warn(exc)
        return 2
    except ApiFailure as exc:
        if exc.status != 404:
            raise
        warn(exc.message)  # the server names what is unknown: the app, or the secret
        return 2


def register(sub: argparse._SubParsersAction) -> None:
    """Add ``cs credentials`` and its verbs."""
    s = sub.add_parser("credentials", help="an app's secrets: list, reveal, rotate, re-harvest, set and verify")
    act = s.add_subparsers(dest="action", required=True)
    ls = act.add_parser("list", help="list an app's secrets (facts only, never a value)")
    ls.add_argument("app")
    ls.add_argument("--json", action="store_true")
    vf = act.add_parser("verify", help="check the stored values with one login each against the running app(s)")
    vf.add_argument("app", nargs="?", help="one app; every installed app with a check when left out")
    vf.add_argument("--no-wait", action="store_true", help="print the job id and return")
    vf.add_argument("--json", action="store_true")
    verbs = (("reveal", "print one value alone on stdout; the server records it"),
             ("rotate", "generate a new value and restart the app with it"),
             ("reharvest", "read a value the app made back from the running app"),
             ("set", "store a value read from stdin (or asked twice, echo off, on a terminal)"))  # fmt: skip
    for verb, text in verbs:
        p = act.add_parser(verb, help=text)
        p.add_argument("app")
        p.add_argument("name", help="the secret's name, as list shows it")
        if verb in ("rotate", "set"):
            p.add_argument("--yes", action="store_true", help=f"confirm the {verb}; required when not on a terminal")
        if verb == "set":
            p.add_argument("value", nargs="?", help=argparse.SUPPRESS)  # refused, unechoed (S1)
            mode = p.add_mutually_exclusive_group(required=True)
            mode.add_argument("--current", action="store_true", help="the value the app already uses")
            mode.add_argument("--reset", action="store_true", help="make the app use this value (a rotate job)")
        if verb != "reveal":
            p.add_argument("--no-wait", action="store_true", help="print the job id and return")


CLIENT_HANDLERS = {"credentials": credentials_cmd}
