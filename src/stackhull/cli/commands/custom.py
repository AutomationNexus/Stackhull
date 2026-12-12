"""``cs custom``: the custom-app editor over ``/api/custom-apps``.

``list``, ``show`` and ``preview`` read; ``add``, ``edit`` and ``rm`` write. A definition file is YAML or JSON in
the API body's schema, checked locally first so a bad field is a usage error. Every guardrail a write triggers
needs its own ``--acknowledge <id>`` (or its id typed on a terminal); ``--yes`` is not one.
Secret env values are write-only: the stored definition comes back without them, and the ``edit`` diff is built
from previews that render a secret as its ``${CS_SECRET__X}`` name, so no path here can obtain one.
"""

from __future__ import annotations

import argparse
import difflib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from stackhull.apps.custom import PREFIX, CustomAppDefinition
from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.commands import _common
from stackhull.cli.output import ask, clean, say, say_json, warn
from stackhull.core.redaction import register_secret_value

BASE = "/api/custom-apps"
FIELDS = tuple(CustomAppDefinition.model_fields)
MAX_FILE = 256 * 1024
GUARDRAIL_CODE = "guardrail_confirmation_required"
ID_HELP = "the custom app's id, custom-<slug>"


class _Usage(Exception):
    """A definition file that cannot be read or does not validate (exit 2)."""


def _parse(path: str) -> Any:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise _Usage(f"{path}: cannot read it ({exc.strerror or type(exc).__name__})") from None
    if len(raw) > MAX_FILE:
        raise _Usage(f"{path}: larger than {MAX_FILE} bytes")
    try:
        text = raw.decode("utf-8")
        return json.loads(text) if path.lower().endswith(".json") else yaml.safe_load(text)
    except UnicodeDecodeError:
        raise _Usage(f"{path}: not UTF-8 text") from None
    except json.JSONDecodeError as exc:  # its message names the line and column, never the text
        raise _Usage(f"{path}: not valid JSON: line {exc.lineno} column {exc.colno}") from None
    except yaml.YAMLError as exc:  # the problem and its position only: a snippet could hold a secret value
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1} column {mark.column + 1}" if mark else ""
        raise _Usage(f"{path}: not valid YAML{where}: {getattr(exc, 'problem', None) or 'parse error'}") from None


def load_definition(path: str) -> dict[str, Any]:
    """Read ``path`` into the API body (the definition, no ``acknowledge``); ``_Usage`` names the failing field."""
    doc = _parse(path)
    if not isinstance(doc, dict):
        raise _Usage(f"{path}: the definition must be a mapping of fields")
    for entry in doc.get("env") or []:  # redact a secret value from every line printed from here on
        if isinstance(entry, dict) and entry.get("secret") and isinstance(entry.get("value"), str):
            register_secret_value(entry["value"])
    try:
        d = CustomAppDefinition.model_validate(doc)
    except ValidationError as exc:  # loc and msg only: the input may be a secret value
        lines = [f"  {'.'.join(str(x) for x in e['loc']) or '(definition)'}: {e['msg']}" for e in exc.errors()]
        raise _Usage("\n".join([f"{path}: invalid definition", *lines])) from None
    return d.model_dump(mode="json")


def stored_definition(doc: dict[str, Any]) -> dict[str, Any]:
    """Rebuild the definition from ``GET /api/custom-apps/{id}``: its fields only, every secret value left out."""
    out = {k: doc[k] for k in FIELDS if k in doc}
    out["env"] = [{"name": e["name"], "secret": e["secret"], "value": None if e["secret"] else e["value"]}
                  for e in doc.get("env", [])]  # fmt: skip
    return out


def _print_guardrails(guardrails: list[dict[str, Any]], warnings: list[str]) -> list[str]:
    """Print each triggered guardrail (id, detail, risk) in id order; return the ids, sorted."""
    rows = sorted(guardrails, key=lambda g: g["id"])
    for g in rows:
        warn(f"guardrail {g['id']}: {g['detail']} ({g['risk']})")
    for w in warnings:
        warn(f"warning: {w}")
    return [g["id"] for g in rows]


def _acknowledged(app_id: str, ids: list[str], given: list[str]) -> list[str] | None:
    """Return the acknowledged ids (one per triggered guardrail), or ``None`` when one is missing."""
    missing = [i for i in ids if i not in given]
    if missing and not _common.interactive():
        warn(f"{app_id}: acknowledge each guardrail with its own --acknowledge <id>; missing: {', '.join(missing)}")
        return None
    for i in missing:  # on a terminal: type each id; --yes is never one of them
        try:
            typed = input(clean(f"Type {i} to acknowledge this guardrail: ")).strip()
        except EOFError:
            typed = ""
        if typed != i:
            warn(f"{i} was not acknowledged; nothing was changed")
            return None
    return list(ids)


def _write(client: LocalClient, method: str, path: str, body: dict[str, Any], ids: list[str]) -> Any:
    try:
        return client.call(method, path, {**body, "acknowledge": ids})
    except ApiFailure as exc:
        if exc.code != GUARDRAIL_CODE:
            raise
        named = sorted(g["id"] for g in (exc.detail or {}).get("guardrails", []))
        warn(f"{exc.message}; not acknowledged: {', '.join(named)} (pass --acknowledge <id> for each)")
        return None


def _save(client: LocalClient, a: Any, method: str, path: str, body: dict[str, Any], preview: dict[str, Any]) -> int:
    ids = _print_guardrails(preview["guardrails"], preview["warnings"])
    acked = _acknowledged(preview["id"], ids, a.acknowledge)
    if acked is None:
        return 2 if not _common.interactive() else 1
    out = _write(client, method, path, body, acked)
    if out is None:
        return 1
    say(f"{out['id']} {'added' if method == 'POST' else 'updated'}"
        + (f"; acknowledged: {', '.join(out['acknowledged'])}" if out["acknowledged"] else ""))  # fmt: skip
    return 0


def _list(client: LocalClient, a: Any) -> int:
    rows = client.get(BASE)
    if a.json:
        say_json(rows)
        return 0
    for r in rows:
        ids = ",".join(sorted(g["id"] for g in r["guardrails"])) or "-"
        say(f"{r['id']:<32} {r['image']}:{r['tag']:<16} exposure={r['exposure']:<8} "
            f"installed={str(r['installed']).lower()} guardrails={ids}")  # fmt: skip
    return 0


def _show(client: LocalClient, a: Any) -> int:
    doc = client.get(f"{BASE}/{a.app}")
    if a.json:
        say_json(doc)
        return 0
    for k, v in doc.items():
        if k not in ("env", "guardrails", "warnings"):
            say(f"{k}: {json.dumps(v) if isinstance(v, (dict, list)) else v}")
    for e in doc["env"]:
        say(f"env: {e['name']} (secret, {'set' if e['set'] else 'not set'})" if e["secret"]
            else f"env: {e['name']}={e['value']}")  # fmt: skip
    for g in sorted(doc["guardrails"], key=lambda g: g["id"]):
        say(f"guardrail: {g['id']}: {g['detail']} ({g['risk']})")
    for w in doc["warnings"]:
        say(f"warning: {w}")
    return 0


def _preview(client: LocalClient, a: Any) -> int:
    doc = client.post(f"{BASE}/preview", load_definition(a.file))
    if a.json:
        say_json(doc)
        return 0
    _print_guardrails(doc["guardrails"], doc["warnings"])
    say(doc["compose"].rstrip("\n"))
    return 0


def _add(client: LocalClient, a: Any) -> int:
    body = load_definition(a.file)
    return _save(client, a, "POST", BASE, body, client.post(f"{BASE}/preview", body))


def _edit(client: LocalClient, a: Any) -> int:
    body = load_definition(a.file)
    if PREFIX + body["slug"] != a.app:
        raise _Usage(f"{a.file}: slug {body['slug']!r} is not {a.app}'s; the slug of a custom app is fixed")
    old = client.post(f"{BASE}/preview", stored_definition(client.get(f"{BASE}/{a.app}")))
    new = client.post(f"{BASE}/preview", body)
    diff = list(difflib.unified_diff(old["compose"].splitlines(), new["compose"].splitlines(),
                                     f"{a.app} (stored)", f"{a.app} ({a.file})", lineterm=""))  # fmt: skip
    for line in diff or ["the rendered compose is unchanged"]:
        say(line)
    return _save(client, a, "PUT", f"{BASE}/{a.app}", body, new)


def _rm(client: LocalClient, a: Any) -> int:
    if not a.yes:
        if not _common.interactive():
            warn(f"rm {a.app} is destructive: pass --yes to confirm")
            return 2
        if not ask(f"Delete the custom app {a.app} and its secrets? [y/N] "):
            warn("cancelled")
            return _common.DECLINED
    client.call("DELETE", f"{BASE}/{a.app}")
    say(f"{a.app} removed")
    return 0


VERBS = {"list": _list, "show": _show, "preview": _preview, "add": _add, "edit": _edit, "rm": _rm}


def custom_cmd(client: LocalClient, a: Any) -> int:
    """``cs custom <verb>``; a bad definition file is a usage error (exit 2)."""
    try:
        return VERBS[a.action](client, a)
    except _Usage as exc:
        warn(exc)
        return 2


def register(sub: argparse._SubParsersAction) -> None:
    """Add ``cs custom`` and its verbs."""
    s = sub.add_parser("custom", help="custom apps: list, show, preview, add, edit and remove definitions")
    act = s.add_subparsers(dest="action", required=True)
    act.add_parser("list", help="list the custom apps").add_argument("--json", action="store_true")
    show = act.add_parser("show", help="show one custom app (secret values are never shown)")
    show.add_argument("app", metavar="id", help=ID_HELP)
    show.add_argument("--json", action="store_true")
    preview = act.add_parser("preview", help="render a definition file's compose; writes nothing")
    preview.add_argument("--file", required=True, metavar="DEF", help="the definition, YAML or JSON")
    preview.add_argument("--json", action="store_true")
    add = act.add_parser("add", help="add a custom app from a definition file")
    edit = act.add_parser("edit", help="replace a custom app's definition; prints the compose diff first")
    edit.add_argument("app", metavar="id", help=ID_HELP)
    for p in (add, edit):
        p.add_argument("--file", required=True, metavar="DEF", help="the definition, YAML or JSON")
        p.add_argument("--acknowledge", action="append", default=[], metavar="ID",
                       help="acknowledge one triggered guardrail; repeat once per guardrail")  # fmt: skip
    rm = act.add_parser("rm", help="delete a custom app's definition and its secrets")
    rm.add_argument("app", metavar="id", help=ID_HELP)
    rm.add_argument("--yes", action="store_true", help="confirm the delete; required when not on a terminal")


CLIENT_HANDLERS = {"custom": custom_cmd}
