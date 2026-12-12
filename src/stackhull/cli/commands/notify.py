"""``cs notify``: notification channels and the event catalogue over ``/api/notifications``.

A channel's secret fields (``KINDS[kind][0]``) are write-only. A value is read from stdin (``--secret NAME=-``, one
line per occurrence, in the order given) or an echo-off prompt on a terminal, never from an argument, and it never
reaches stdout, stderr, an error or a log record. ``edit`` is ``GET``, a local merge and a full
``PUT``; a secret it does not name keeps its stored value (the API's rule).
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Any

from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.output import ask, say, warn
from stackhull.core.redaction import register_secret_value
from stackhull.notify.channels import KINDS

BASE = "/api/notifications"
SECRET_FIELDS = frozenset(f for secrets, _, _ in KINDS.values() for f in secrets)
INT_FIELDS = ("port",)  # the only integer config field (channels._check_config); every other value is a string


def pipe(name: str) -> str:
    """Return the hint for a secret; never ``<name>=-``, which the output redactor masks as ``token=****``."""
    return f"pass --secret NAME=- and the value on stdin, or --secret NAME on a terminal (NAME {name})"


def print_json(obj: Any) -> None:
    """Print an API body unchanged.

    ``say_json``'s redactor would rewrite ``"token": {"set": true}``. The bodies printed here carry facts only,
    never a value (the API's contract).
    """
    sys.stdout.write(json.dumps(obj, indent=2) + "\n")
    sys.stdout.flush()


class _Usage(Exception):
    """A refused argument (exit 2); the message never holds a value."""


def stdin_line() -> str:
    """Read one line from stdin, stripping only its line ending; an empty value is refused."""
    line = sys.stdin.readline()
    value = line[:-2] if line.endswith("\r\n") else line[:-1] if line.endswith("\n") else line
    if not value:
        raise _Usage("an empty value on stdin is refused")
    register_secret_value(value)
    return value


def prompt_secret(label: str, *, twice: bool = False) -> str:
    """Ask for a value with echo off (asked twice when ``twice``, and the answers must match)."""
    value = getpass.getpass(f"{label}: ")
    if not value:
        raise _Usage("an empty value is refused")
    register_secret_value(value)
    if twice and getpass.getpass(f"{label} (again): ") != value:
        raise _Usage("the two values do not match; nothing was sent")
    return value


def secret_sources(items: list[str]) -> list[tuple[str, bool]]:
    """Check each ``--secret`` before any request: ``(name, from stdin)``; an argument value is refused."""
    out: list[tuple[str, bool]] = []
    for item in items:
        name, eq, rest = item.partition("=")
        if not name:
            raise _Usage("--secret needs a NAME")
        if eq and rest != "-":  # never repeat ``rest``: it is a secret value given as an argument
            raise _Usage(f"the secret {name} was given as an argument and is refused; {pipe(name)}")
        if not eq and not _common.interactive():
            raise _Usage(f"the secret {name} can be asked for only on a terminal; {pipe(name)}")
        if name in (n for n, _ in out):
            raise _Usage(f"the secret {name} is given twice")
        out.append((name, bool(eq)))
    return out


def read_secrets(sources: list[tuple[str, bool]], fields: tuple[str, ...], label: str) -> dict[str, str]:
    """Read every named secret, in the order given (stdin lines or echo-off prompts)."""
    unknown = [n for n, _ in sources if n not in fields]
    if unknown:
        raise _Usage(f"unknown secret field(s) {', '.join(unknown)}; this kind has: {', '.join(fields) or 'none'}")
    return {n: stdin_line() if piped else prompt_secret(f"{label} {n}") for n, piped in sources}


def parse_config(items: list[str]) -> dict[str, Any]:
    """``k=v`` pairs (``k=`` maps to ``None``: remove); a secret field or a non-integer port is refused."""
    out: dict[str, Any] = {}
    for item in items:
        key, eq, value = item.partition("=")
        if key in SECRET_FIELDS:  # never repeat ``value``
            raise _Usage(f"the config key {key} is a secret field; {pipe(key)}")
        if not key or not eq:  # never repeat ``item`` either: it may be a mistyped value
            raise _Usage("--config takes KEY=VALUE")
        if value and key in INT_FIELDS:
            try:
                out[key] = int(value)
            except ValueError:
                raise _Usage(f"--config {key} must be an integer") from None
        else:
            out[key] = value or None
    return out


def _result(last: dict[str, Any] | None) -> str:
    if not last:
        return "-"
    return "ok" if last["ok"] else f"error {last['error_class'] or 'unknown'}"


def _secrets(doc: dict[str, Any]) -> str:
    """``topic set, token unset``: never ``token=...``, which the output redactor would mask as a value."""
    return ", ".join(f"{k} {'set' if v['set'] else 'unset'}" for k, v in doc["secrets"].items()) or "-"


def _list(client: LocalClient, a: Any) -> int:
    rows = client.get(f"{BASE}/channels")
    if a.json:
        print_json(rows)
        return 0
    for r in rows:
        say(f"{r['id']:<32} {r['kind']:<9} {'enabled' if r['enabled'] else 'disabled':<9} "
            f"events={len(r['events'])} last={_result(r['last_result'])} [{_secrets(r)}]")  # fmt: skip
    return 0


def _show(client: LocalClient, a: Any) -> int:
    doc = client.get(f"{BASE}/channels/{a.channel}")
    if a.json:
        print_json(doc)
        return 0
    say(f"id: {doc['id']}\nkind: {doc['kind']}\nenabled: {str(doc['enabled']).lower()}")
    for k, v in sorted(doc["config"].items()):
        say(f"config: {k}={v}")
    say(f"events: {', '.join(doc['events']) or '-'}")
    say(f"secret fields: {_secrets(doc)}")
    last = doc["last_result"]
    say(f"last result: {_result(last)}" + (f" at {last['ts']}" if last else ""))
    return 0


def _add(client: LocalClient, a: Any) -> int:
    sources = secret_sources(a.secret)
    config = {k: v for k, v in parse_config(a.config).items() if v is not None}
    fields, required, _ = KINDS[a.kind]
    secrets = read_secrets(sources, fields, a.channel)
    for name in (r for r in required if r not in secrets):
        if not _common.interactive():
            raise _Usage(f"{a.kind} needs the secret {name}; {pipe(name)}")
        secrets[name] = prompt_secret(f"{a.channel} {name}")
    body = {"id": a.channel, "kind": a.kind, "config": config, "events": a.event or [],
            "enabled": not a.disabled, "secrets": secrets}  # fmt: skip
    doc = client.post(f"{BASE}/channels", body)
    say(f"channel {doc['id']} added ({doc['kind']}; {_secrets(doc)})")
    return 0


def _edit(client: LocalClient, a: Any) -> int:
    sources = secret_sources(a.secret)
    changes = parse_config(a.config)
    doc = client.get(f"{BASE}/channels/{a.channel}")
    config = {k: v for k, v in {**doc["config"], **changes}.items() if v is not None}
    body = {"kind": doc["kind"], "config": config,
            "events": doc["events"] if a.event is None else a.event,
            "enabled": doc["enabled"] if a.enabled is None else a.enabled,
            "secrets": read_secrets(sources, KINDS[doc["kind"]][0], a.channel)}  # fmt: skip
    out = client.put(f"{BASE}/channels/{a.channel}", body)
    say(f"channel {out['id']} updated ({_secrets(out)})")
    return 0


def _rm(client: LocalClient, a: Any) -> int:
    if not a.yes:
        if not _common.interactive():
            warn(f"rm {a.channel} is destructive: pass --yes to confirm")
            return 2
        if not ask(f"Delete the channel {a.channel} and its secrets? [y/N] "):
            warn("cancelled")
            return _common.DECLINED
    client.call("DELETE", f"{BASE}/channels/{a.channel}")
    say(f"channel {a.channel} removed")
    return 0


def _test(client: LocalClient, a: Any) -> int:
    out = client.post(f"{BASE}/channels/{a.channel}/test")
    if a.json:
        print_json(out)
    else:
        say(f"ok: {str(out['ok']).lower()}\nerror_class: {out['error_class'] or '-'}\nstatus: {out['status'] or '-'}")
    return 0 if out["ok"] else 1


def _events(client: LocalClient, a: Any) -> int:
    rows = client.get(f"{BASE}/events")
    if a.json:
        print_json(rows)
        return 0
    for r in rows:
        say(f"{r['name']:<32} {r['severity']:<8} default_on={str(r['default_on']).lower()}")
    return 0


VERBS = {"list": _list, "show": _show, "add": _add, "edit": _edit, "rm": _rm, "test": _test}


def notify_cmd(client: LocalClient, a: Any) -> int:
    """``cs notify channels <verb>`` and ``cs notify events``; a refused argument is a usage error (exit 2)."""
    try:
        return _events(client, a) if a.group == "events" else VERBS[a.action](client, a)
    except _Usage as exc:
        warn(exc)
        return 2
    except ApiFailure as exc:
        if exc.status != 404 or not getattr(a, "channel", None):
            raise
        warn(f"unknown channel {a.channel!r}")
        return 2


SECRET_HELP = "a secret field; NAME=- reads one stdin line (per flag, in order), NAME alone asks on a terminal"


def register(sub: argparse._SubParsersAction) -> None:
    """Add ``cs notify`` and its verbs."""
    s = sub.add_parser("notify", help="notification channels and events")
    grp = s.add_subparsers(dest="group", required=True)
    grp.add_parser("events", help="list the events a channel can subscribe to").add_argument("--json", action="store_true")
    ch = grp.add_parser("channels", help="list, show, add, edit, remove and test channels")
    act = ch.add_subparsers(dest="action", required=True)
    act.add_parser("list", help="list the channels (secret values are never shown)").add_argument("--json", action="store_true")
    show = act.add_parser("show", help="show one channel (secret values are never shown)")
    add = act.add_parser("add", help="add a channel")
    edit = act.add_parser("edit", help="change a channel; an option not given keeps its stored value")
    rm = act.add_parser("rm", help="delete a channel and its secrets")
    test = act.add_parser("test", help="send one test message; exits 1 when it fails")
    for p in (show, add, edit, rm, test):
        p.add_argument("channel", metavar="id")
    for p in (show, test):
        p.add_argument("--json", action="store_true")
    add.add_argument("--kind", required=True, choices=list(KINDS))
    for p, cfg, ev in ((add, "a config field", "an event to send; repeat for each"),
                       (edit, "set a config field (KEY= removes it)", "replace the event list; repeat for each")):  # fmt: skip
        p.add_argument("--config", action="append", default=[], metavar="KEY=VALUE", help=cfg)
        p.add_argument("--event", action="append", default=None, metavar="EVENT", help=ev)
        p.add_argument("--secret", action="append", default=[], metavar="NAME=-|NAME", help=SECRET_HELP)
    add.add_argument("--disabled", action="store_true", help="add it disabled")
    on_off = edit.add_mutually_exclusive_group()
    on_off.add_argument("--enable", dest="enabled", action="store_const", const=True, default=None)
    on_off.add_argument("--disable", dest="enabled", action="store_const", const=False)
    rm.add_argument("--yes", action="store_true", help="confirm the delete; required when not on a terminal")


CLIENT_HANDLERS = {"notify": notify_cmd}
