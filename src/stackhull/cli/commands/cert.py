"""``cs cert``: add, remove, assign, issue, renew, verify, status and the Cloudflare token."""

from __future__ import annotations

import argparse
import sys
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import _show_job
from stackhull.core import naming
from stackhull.core.redaction import register_secret_value


def cert(client: LocalClient, a: Any) -> int:
    """``cs cert`` verbs; the token is read from stdin, never an argument."""
    if a.action == "add":
        out = client.post("/api/certs", {"name": a.name, "base_domain": a.domain,
                                         "wildcard": a.wildcard, "challenge": a.challenge})
        say(f"certificate {a.name} added")
        return 0
    if a.action == "rm":
        if not a.yes:
            if not _common.interactive():
                warn(f"{naming.cmd('cert', 'rm')} needs --yes when not run from a terminal")
                return 2
            if not ask(f"Remove certificate {a.name}? [y/N] "):
                say("aborted; nothing was changed")
                return _common.DECLINED
        client.call("DELETE", f"/api/certs/{a.name}")
        say(f"certificate {a.name} removed")
        return 0
    if a.action == "assign":
        client.put(f"/api/certs/assignments/{a.app}", {"name": a.name})
        say(f"{a.app}: certificate {a.name}")
        return 0
    if a.action == "assignments":
        rows = client.get("/api/certs/assignments")
        if a.json:
            say_json(rows)
        for r in [] if a.json else rows:
            say(f"{r['app']:<16} {r['cert']:<10} {r['url']}")
        return 0
    if a.action == "issue":
        job = client.post("/api/certs/issue", {"name": a.name})
        a.no_wait, a.app = not a.wait, None
        return _show_job(client, job, "cert.issue", a)
    if a.action == "renew":
        if a.all:
            queued = 0
            for row in client.get("/api/certs/status")["certs"]:
                if not row["needs_issue"] or row["backoff"]:
                    continue
                out = client.post(f"/api/certs/{row['name']}/renew", {"force": False})
                queued += out["job_id"] is not None
            say(f"queued {queued} certificate(s)")
            return 0
        out = client.post(f"/api/certs/{a.name}/renew", {"force": a.force})
        if out["job_id"] is None:
            say(out["message"])
            return 0
        a.no_wait, a.app = False, None
        return _show_job(client, {"job_id": out["job_id"]}, "cert.issue", a)
    if a.action == "verify":
        rows = client.get(f"/api/certs/{a.name}/verify")
        if a.json:
            say_json(rows)
        for r in [] if a.json else rows:
            say(f"{r['endpoint']:<22} served={r['served']} expected={r['expected']} {r['state']}")
        return 0 if all(r["state"] == "ok" for r in rows) else 1
    if a.action == "cloudflare-token":
        token = sys.stdin.read().strip()
        if not token:
            warn("no token on stdin")
            return 2
        register_secret_value(token)
        suffix = f"?name={a.name}" if a.name else ""
        client.put(f"/api/certs/cloudflare-token{suffix}", {"token": token})
        say("Cloudflare token stored")
        return 0
    due = {c["name"]: c for c in client.get("/api/certs/status")["certs"]}
    rows = [{**r, **{k: due.get(r["name"], {}).get(k) for k in ("needs_issue", "reason")}}
            for r in client.get("/api/certs")]  # fmt: skip
    if a.json:
        say_json(rows)
        return 0
    for r in rows or [{"name": "default", "status": "none", "staging": None, "not_after": None,
                       "issuer": None, "needs_issue": True}]:  # fmt: skip
        say(f"{r['name']:<10} {r['status']:<8} staging={r['staging']} not_after={r['not_after']} "
            f"needs_issue={r['needs_issue']} issuer={r['issuer']}")
        if r.get("last_error"):  # an active certificate can carry the last failed attempt
            say(f"{'':<10} last_error: {r['last_error']}")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs cert`` parser and its actions."""
    s = sub.add_parser("cert", help="certificates: add, remove, assign, issue, renew and verify")
    act = s.add_subparsers(dest="action", required=True)
    add = act.add_parser("add", help="add a pending named certificate")
    add.add_argument("name")
    add.add_argument("--domain", required=True)
    add.add_argument("--wildcard", action="store_true")
    add.add_argument("--challenge", choices=("http01", "dns01_cloudflare"))
    rm = act.add_parser("rm", help="remove an unassigned named certificate")
    rm.add_argument("name")
    rm.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    assign = act.add_parser("assign", help="assign an app to a certificate (default un-assigns)")
    assign.add_argument("app")
    assign.add_argument("name")
    act.add_parser("assignments", help="list app certificate assignments").add_argument("--json", action="store_true")
    issue = act.add_parser("issue", help="queue a certificate issue")
    issue.add_argument("--name", default="default")
    issue.add_argument("--wait", action="store_true", help="follow the job to its end")
    act.add_parser("status", help="show the certificates").add_argument("--json", action="store_true")
    token = act.add_parser("cloudflare-token", help="store the Cloudflare API token read from stdin")
    token.add_argument("--name", help="store a token for this named certificate")
    renew = act.add_parser("renew", help="queue an issue when one is due (--force: always) and wait")
    renew.add_argument("name", nargs="?", default="default")
    renew.add_argument("--all", action="store_true", help="queue every due certificate")
    renew.add_argument("--force", action="store_true", help="issue even when not due")
    verify = act.add_parser("verify", help="handshake the edge and each consumer against the current leaf")
    verify.add_argument("name", nargs="?", default="default")
    verify.add_argument("--json", action="store_true")


CLIENT_HANDLERS = {"cert": cert}
