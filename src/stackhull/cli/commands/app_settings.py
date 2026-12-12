"""``cs app settings <app>``: list and change an app's manifest settings and extra environment.

Changes go through ``PUT /api/apps/<app>/options``; when the app then needs a redeploy the command queues it and
follows the job like the other app verbs. A secret extra value is read from one stdin line with ``NAME=-``; a value
given on the command line is visible to other local users, so prefer ``-`` for a secret.
"""

from __future__ import annotations

import argparse
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.cli.commands.notify import _Usage, stdin_line
from stackhull.cli.output import ask, say, say_json, warn

EXPOSURES = ("internal", "lan", "domain")

_BOOLS = {"true": True, "yes": True, "on": True, "1": True, "false": False, "no": False, "off": False, "0": False}


def add_flags(p: argparse.ArgumentParser) -> None:
    """Add the flags of ``cs app settings``."""
    p.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", dest="set_", help="set a setting")
    p.add_argument("--reset", action="append", default=[], metavar="KEY", help="put a setting back to its default")
    p.add_argument("--env", action="append", default=[], metavar="NAME=VALUE",
                   help="add or change an extra environment variable (NAME=- reads the value from one stdin line)")
    p.add_argument("--secret", action="store_true", help="store the --env values of this call as secrets (write-only)")
    p.add_argument("--unset-env", action="append", default=[], metavar="NAME", help="remove an extra variable")
    p.add_argument("--exposure", choices=EXPOSURES, default=None,
                   help="move the app to internal, a LAN port or its domain (DNS, certificates, ports and the login "
                        "follow; the app restarts once)")
    p.add_argument("--yes-risk", dest="yes_risk", action="store_true",
                   help="accept the warning when the move lands where it is risky (a LAN port, or a domain with no "
                        "StackHull sign-in in front of the app's own login); required when not on a terminal")
    p.add_argument("--no-wait", action="store_true", help="print the job id and return")
    p.add_argument("--json", action="store_true")


def _pair(text: str, flag: str) -> tuple[str, str]:
    key, sep, value = text.partition("=")
    if not sep or not key:
        raise _Usage(f"{flag} takes KEY=VALUE, not {text!r}")
    return key, value


def coerce(spec: dict[str, Any], raw: str) -> Any:
    """Turn the text of ``--set`` into the value of the setting's type."""
    if spec["type"] == "int":
        try:
            return int(raw)
        except ValueError:
            raise _Usage(f"{spec['key']} takes a whole number, not {raw!r}") from None
    if spec["type"] == "bool":
        if raw.lower() not in _BOOLS:
            raise _Usage(f"{spec['key']} takes true or false, not {raw!r}")
        return _BOOLS[raw.lower()]
    return raw


def _show(data: dict[str, Any]) -> None:
    stored = data["options"].get("settings") or {}
    for s in data["settings_schema"]:
        mine = s["key"] in stored
        value = stored[s["key"]] if mine else s["default"]
        text = "(unset)" if value is None else str(value).lower() if isinstance(value, bool) else str(value)
        say(f"{s['key']:<24} {s['env']:<28} {s['type']:<7} {text}{'' if mine else ' (default)'}")
    if data["extra_env_enabled"]:
        for e in data["options"].get("extra_env") or []:
            say(f"extra {e['name']:<30} " + ("(secret, set)" if e["secret"] and e["value"]["set"] else
                                              "(secret, not set)" if e["secret"] else e["value"]))
    if not data["settings_schema"] and not data["extra_env_enabled"]:
        say("this app declares no settings")


def _body(data: dict[str, Any], a: Any) -> dict[str, Any]:
    body: dict[str, Any] = {}
    known = {s["key"]: s for s in data["settings_schema"]}
    changes: dict[str, Any] = {}
    for item in a.set_:
        key, raw = _pair(item, "--set")
        if key not in known:
            raise _Usage(f"unknown setting {key!r}; known: {', '.join(known) or 'none'}")
        changes[key] = coerce(known[key], raw)
    for key in a.reset:
        if key not in known:
            raise _Usage(f"unknown setting {key!r}; known: {', '.join(known) or 'none'}")
        changes[key] = None
    if changes:
        body["settings"] = changes
    if a.env or a.unset_env:
        entries = {e["name"]: {"name": e["name"], "secret": e["secret"],
                               **({} if e["secret"] else {"value": e["value"]})}  # fmt: skip
                   for e in data["options"].get("extra_env") or []}
        for item in a.env:
            name, raw = _pair(item, "--env")
            entries[name] = {"name": name, "secret": a.secret, "value": stdin_line() if raw == "-" else raw}
        for name in a.unset_env:
            entries.pop(name, None)
        body["extra_env"] = list(entries.values())
    return body


def _move_ack(a: Any, option: dict[str, Any]) -> bool | None:
    """Show the risks of the move and return whether it may go ahead (``None``: declined or no ``--yes-risk``).

    The server asks for the same acknowledgement (a 422 without it). A refused exposure stops the command with its
    sentence; the exposure the app is on is no move at all.
    """
    if option["refusal"]:
        warn(option["refusal"])
        return None
    if option["current"]:
        return False
    risks = option.get("risks") or []
    if not risks:
        return True
    for code in risks:
        warn(option["messages"].get(code, f"{a.app}: {code}"))
    where = {"domain": "your domain", "internal": "internal"}.get(option["exposure"], "a LAN port")
    if getattr(a, "yes_risk", False):
        return True
    if not _common.interactive():
        warn(f"moving {a.app} to {where} has the risk above: pass --yes-risk to accept it")
        return None
    if not ask(f"Move {a.app} to {where} anyway? [y/N] "):
        warn("cancelled")
        return None
    return True


def _move(client: LocalClient, a: Any) -> int:
    """``--exposure``: move the app and follow the ``edge.set_app`` job that makes the rest follow."""
    view = client.get(f"/api/apps/{a.app}/exposure")
    option = next((o for o in view["options"] if o["exposure"] == a.exposure), None)
    if option is None:  # the server never offered it: say so here, in the policy's own sentence, and send nothing
        allowed = ", ".join(o["exposure"] for o in view["options"])
        warn(f"{a.app}: exposure {a.exposure!r} is not allowed (allowed: {allowed})")
        return 2
    ok = _move_ack(a, option)
    if ok is None:
        return 2
    if not ok:
        say(f"{a.app} is already on {a.exposure}")
        return 0
    body = {"exposure": a.exposure, "acknowledge": [a.app] if option.get("risks") else []}
    return _show_job(client, client.put(f"/api/apps/{a.app}/exposure", body), "edge.set_app", a)


def app_settings(client: LocalClient, a: Any) -> int:
    """``cs app settings <app> [--set K=V] [--reset K] [--env N=V [--secret]] [--unset-env N] [--exposure E]``."""
    if a.exposure is not None and not (a.set_ or a.reset or a.env or a.unset_env):
        return _move(client, a)
    data = client.get(f"/api/apps/{a.app}/options")
    if not (a.set_ or a.reset or a.env or a.unset_env):
        if a.json:
            say_json({"settings_schema": data["settings_schema"], "settings": data["options"].get("settings") or {},
                      "extra_env": data["options"].get("extra_env") or []})  # fmt: skip
        else:
            _show(data)
        return 0
    try:
        body = _body(data, a)
    except _Usage as exc:
        warn(str(exc))
        return 2
    saved = client.put(f"/api/apps/{a.app}/options", body)
    for w in saved.get("warnings", []):
        warn(w)
    say(f"saved: {', '.join(saved['changed'])}" if saved["changed"] else "nothing changed")
    if saved["pending_redeploy"]:
        code = _show_job(client, client.post(f"/api/apps/{a.app}/redeploy"), "app.redeploy", a)
        if code:
            return code
    return _move(client, a) if a.exposure is not None else 0
