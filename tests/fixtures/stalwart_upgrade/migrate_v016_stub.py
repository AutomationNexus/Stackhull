"""A stand-in for upstream ``migrate_v016.py``: the surface the job calls, no AGPL code.

The real script is downloaded at P1 from the pinned commit; the tests load this file through the same sha256 check
(they patch the pinned hash to this file's). Like upstream it changes the warning filters at import, resolves
``%{...}%`` macros through the module-global ``resolve_macros`` and writes progress to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import warnings

warnings.simplefilter("ignore")  # upstream: urllib3.disable_warnings(...) at import

_MACRO_RE = re.compile(r"%\{(cfg|env|file):([^}]*)\}%")


def resolve_macros(value, settings, _seen=frozenset()):
    if value is None or "%{" not in value:
        return value, []

    def repl(m):
        kind, arg = m.group(1), m.group(2).strip()
        if kind == "env":
            return os.environ.get(arg, "")
        if kind == "file":
            with open(arg, encoding="utf-8") as fh:
                return fh.read()
        return settings.get(arg, "")

    return _MACRO_RE.sub(repl, value), []


def cmd_dump(args):
    print("Fetching settings...", file=sys.stderr)
    with open(args.settings, "w", encoding="utf-8") as f:
        json.dump({}, f)
    with open(args.principals, "w", encoding="utf-8") as f:
        json.dump([], f)
    return 0


def cmd_convert(args):
    with open(args.settings, encoding="utf-8") as f:
        settings = json.load(f)
    resolved = {}
    for key in sorted(settings):
        if key.endswith(("private-key", ".cert")):
            value, errors = resolve_macros(settings[key], settings)
            if errors:
                print(f"warning: skipping {key}: {'; '.join(errors)}", file=sys.stderr)
                continue
            print(f"value {key}={value}", file=sys.stderr)  # the job must redact what it logs
            resolved[key] = value
    print(f"converted {len(resolved)} value(s)", file=sys.stderr)
    with open(args.config, "w", encoding="utf-8") as f:
        json.dump({"@type": "RocksDb", "path": "/var/lib/stalwart/data"}, f)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(resolved, f)
    return 0


def build_parser():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dump")
    for flag in ("--url", "--token", "--username", "--password", "--settings", "--principals"):
        d.add_argument(flag)
    c = sub.add_parser("convert")
    for flag in ("--settings", "--principals", "--config", "--output", "--unmigrated-output"):
        c.add_argument(flag)
    c.add_argument("--patch-paths", action="append")
    return p


def main():
    args = build_parser().parse_args()
    return cmd_dump(args) if args.cmd == "dump" else cmd_convert(args)
