#!/usr/bin/env python3
"""Hardening gate probe: one OP per call over canned tool output, standalone and stdlib only.

The driver (``hardening_gate.sh``) always runs this file with ``python3 -I`` so a planted module beside the
working directory cannot shadow anything. Every answer is a short line; the exit code is the verdict (0 pass,
1 fail). Hosts, ports and column names are read from what the driver passes in, never from this file:

    hardening_probe.py listen-check --static FILE --cs-toml FILE [--allow tcp/25 ...]   (ss -H -lntup on stdin)
    hardening_probe.py inspect-hardening --default-pids N [--opt-outs FILE]             (docker inspect JSON on stdin)
    hardening_probe.py jobs --db FILE --kind KIND --since TS [--status succeeded ...]
    hardening_probe.py pending                                                          (doctor JSON on stdin;
                                                                                       PENDING <json> + APPS <ids>)
    hardening_probe.py activity --db FILE --action ACTION --since TS
    hardening_probe.py namespace                                                        ({"tunnel", "members"} on stdin;
                                                                                       ok needs StartedAt after the tunnel's)
    hardening_probe.py scan-parse --expect-closed 42069,2222 --expect-open 80,443       (nmap -oG - on stdin)
    hardening_probe.py targets                                                          (Prometheus /api/v1/targets on stdin)

``listen-check`` allows only what the rendered Traefik static config opens, sshd, the manager's own port from
``cs.toml``, and ``--allow`` extras; any other listener on a non-loopback address is ``UNEXPECTED``. The SQLite
connection is opened with a read-only URI (``mode=ro``): the gate never writes the live database.
"""

from __future__ import annotations

import argparse
import calendar
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

PROCESS = re.compile(r'\(\("([^"]+)"')
ADDRESS = re.compile(r"^\s*address:\s*['\"]?:?(\d+)", re.MULTILINE)
TOML_PORT = re.compile(r"^\s*(?:listen_?port|port)\s*=\s*(\d+)\s*$", re.MULTILINE)
STAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?Z?$")
CLOSED_OK = ("closed", "filtered", "unfiltered")


def static_ports(path: Path) -> set[str]:
    """Return the ports of every entrypoint in the rendered Traefik static config (HTTP/HTTPS and TCP)."""
    return set(ADDRESS.findall(path.read_text(encoding="utf-8"))) if path.is_file() else set()


def daemon_port(path: Path) -> str | None:
    """Return the manager's own port from ``cs.toml`` (the settings, never a constant in this file)."""
    if not path.is_file():
        return None
    found = TOML_PORT.findall(path.read_text(encoding="utf-8"))
    return found[0] if found else None


def _allow(value: str) -> tuple[str, str]:
    """Normalise one ``--allow`` entry: ``tcp/25``, ``25`` or ``udp/53`` to ``(proto, port)``."""
    proto, _, rest = value.partition("/")
    if not rest:
        return "tcp", proto
    return proto.lower(), rest


def _public(local: str) -> bool:
    """Say whether a listener's local address is reachable from outside the host (loopback is not)."""
    addr = local.rsplit(":", 1)[0] if not local.endswith("]") else local
    if addr.startswith("["):
        addr = addr[1:].rstrip("]")
    if addr in ("", "*", "0.0.0.0", "::"):
        return True
    return not (addr.startswith("127.") or addr == "::1" or addr.startswith("::ffff:127."))


def listen_check(lines: list[str], *, static_path: Path, config_path: Path,
                 allow: list[str]) -> list[str]:
    """Return one ``UNEXPECTED`` line per public listener outside the allowed set (empty means pass)."""
    allowed = {("tcp", p) for p in static_ports(static_path)}
    port = daemon_port(config_path)
    if port:
        allowed.add(("tcp", port))
    allowed |= {_allow(a) for a in allow}
    out = []
    for line in lines:
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        proto, local = fields[0], fields[4]
        proc = PROCESS.search(line)
        name = proc.group(1) if proc else "-"
        if name == "sshd":  # the operator's SSH access is never the app-port rule's business
            continue
        if not _public(local):
            continue
        port_of = local.rsplit(":", 1)[-1] if not local.endswith(":") else ""
        if (proto, port_of) in allowed:
            continue
        out.append(f"UNEXPECTED {proto} {local} {name}")
    return out


def inspect_hardening(docs: list[dict], *, opt_outs: dict[str, dict], default_pids: int) -> tuple[list[str], bool]:
    """Return ``(bad lines, any bad)`` for the hardening defaults, honouring the per-manifest opt-outs.

    An opt-out is ``{"pids_limit": N | null, "no_new_privileges": bool}`` keyed by container name (the driver
    renders it from the manifests). ``null`` pids means no limit; ``0``/``null`` from Docker mean unlimited.
    A privileged container or one on ``network_mode: host`` renders neither default and is skipped.
    """
    bad: list[str] = []
    for doc in docs:
        name = str(doc.get("Name") or "").lstrip("/") or "?"
        host = doc.get("HostConfig") or {}
        if host.get("Privileged") or host.get("NetworkMode") == "host":
            continue
        choice = opt_outs.get(name) or {}
        want_pids = choice.get("pids_limit", default_pids)
        actual = host.get("PidsLimit")
        unlimited = actual in (None, 0)
        if want_pids is None:
            if not unlimited:
                bad.append(f"BAD {name} pids_limit {actual} (opt-out is unlimited)")
        elif unlimited or actual != want_pids:
            bad.append(f"BAD {name} pids_limit {actual if actual is not None else 'none'} (want {want_pids})")
        opts = [str(o).lower() for o in host.get("SecurityOpt") or []]
        if choice.get("no_new_privileges", True) and not any("no-new-privileges" in o for o in opts):
            bad.append(f"BAD {name} no-new-privileges missing")
        state = doc.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        if state.get("Running") is False:
            bad.append(f"BAD {name} not running")
        elif health == "unhealthy":
            bad.append(f"BAD {name} unhealthy")
    return bad, bool(bad)


def connect_ro(db: Path) -> sqlite3.Connection:
    """Open the live database read-only (URI ``mode=ro``): a gate check never writes it."""
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True)


def jobs(db: Path, *, kind: str, since: str, statuses: tuple[str, ...] | list[str] = ()) -> tuple[list[str], bool]:
    """Return ``(job lines of one kind since a timestamp, whether every one has an allowed status)``."""
    con = connect_ro(db)
    try:
        rows = con.execute("SELECT id, kind, status, created_at FROM jobs "
                           "WHERE kind = ? AND created_at >= ? ORDER BY id", (kind, since)).fetchall()
    finally:
        con.close()
    lines = [f"JOB {r[0]} {r[1]} {r[2]} {r[3]}" for r in rows]
    ok = bool(rows) and (not statuses or all(r[2] in statuses for r in rows))
    return lines, ok


def activity(db: Path, *, action: str, since: str) -> tuple[int, bool]:
    """Return ``(count of activity rows of one action since a timestamp, whether any exists)``."""
    con = connect_ro(db)
    try:
        (count,) = con.execute("SELECT COUNT(*) FROM activity WHERE action = ? AND ts >= ?",
                               (action, since)).fetchone()
    finally:
        con.close()
    return int(count), int(count) > 0


def pending(doc: dict) -> tuple[str, list[str]]:
    """Return ``(the apps.pending_redeploy check as compact JSON, the app ids it names)``.

    The check is absent when nothing is pending (``drift.check_apps_pending_redeploy`` returns None), so the
    JSON is ``{}`` and the list empty: that is the pass state, never a reason to redeploy anything.
    """
    check = next((c for c in doc.get("checks") or [] if c.get("id") == "apps.pending_redeploy"), {})
    apps = [str(a) for a in ((check.get("data") or {}).get("apps") or [])]
    return json.dumps(check), apps


def started_key(doc: dict) -> tuple[int, int] | None:
    """Return ``(epoch seconds, nanoseconds)`` of a running container's ``StartedAt``, else None.

    The same parse as ``lifecycle/health.py:_started_key``: Go trims the fraction's trailing zeros, so the
    strings do not sort.
    """
    state = doc.get("State") or {}
    m = STAMP.match(str(state.get("StartedAt") or ""))
    if state.get("Status") != "running" or m is None:
        return None
    return calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")), int((m[2] or "0").ljust(9, "0")[:9])


def namespace(tunnel: dict, members: dict[str, dict]) -> tuple[list[str], bool]:
    """Return ``(one MEMBER line per member: ok / stale / gone / down, all ok)``.

    ``ok``: the member's ``NetworkMode`` points at the current gluetun (by container id or by name) and it
    started after the tunnel did -- the self-heal definition (``lifecycle/health.py:namespace_stale`` and the
    ``_stuck`` tick in ``lifecycle/shared_vpn.py``). ``stale``: it points at another container id, or it
    started before the tunnel's current start and so still holds the dead namespace. ``gone``: it is not a
    ``container:`` mode at all. ``down``: it is not running while the tunnel is.
    """
    tid = str(tunnel.get("Id") or "")
    tname = str(tunnel.get("Name") or "").lstrip("/") or "cs-vpn-gluetun"
    since = started_key(tunnel)
    lines = []
    for name, doc in sorted(members.items()):
        mode = str(((doc.get("HostConfig") or {}).get("NetworkMode")) or "")
        inner = mode.split(":", 1)[1] if mode.startswith("container:") else ""
        started = started_key(doc)
        if inner not in (tid, tname):
            state = "stale" if inner else "gone"
        elif started is None and since is not None:
            state = "down"
        elif started is not None and since is not None and started < since:
            state = "stale"
        else:
            state = "ok"
        lines.append(f"MEMBER {name} {state}")
    return lines, all(line.endswith(" ok") for line in lines)


def scan_parse(text: str, *, expect_closed: list[str], expect_open: list[str]) -> tuple[list[str], bool]:
    """Return ``(bad lines, whether every expected port has the expected state)`` from ``nmap -oG -``."""
    seen: dict[str, set[str]] = {}
    for line in text.splitlines():
        if "\tPorts:" not in line:
            continue
        field = line.split("\tPorts:", 1)[1].split("\t", 1)[0]
        for token in field.split(","):
            parts = token.strip().split("/")
            if len(parts) >= 2 and parts[0].isdigit():
                seen.setdefault(parts[0], set()).add(parts[1])
    bad = []
    for port in expect_closed:
        states = seen.get(port, set())
        if any(s not in CLOSED_OK for s in states):
            bad.append(f"BAD {port} expected closed, saw {','.join(sorted(states)) or 'none'}")
    for port in expect_open:
        if "open" not in seen.get(port, set()):
            bad.append(f"BAD {port} expected open, saw {','.join(sorted(seen.get(port, set()))) or 'none'}")
    return bad, not bad


def targets(text: str) -> tuple[list[str], bool]:
    """Return ``(one line per Prometheus target, all up)`` from ``/api/v1/targets``."""
    doc = json.loads(text or "{}")
    rows = ((doc.get("data") or {}).get("activeTargets")) or []
    lines = []
    for row in rows:
        job = str(((row.get("labels") or {}).get("job")) or "?")
        health = str(row.get("health") or "?")
        lines.append(f"TARGET {job} {health}")
    return lines, bool(rows) and all(line.endswith(" up") for line in lines)


def _csv(values: list[str]) -> list[str]:
    return [p for value in values for p in value.split(",") if p]


def main(argv: list[str]) -> int:
    """Run one OP; print its answer; return the exit code."""
    ap = argparse.ArgumentParser(description="Hardening gate probe: parse one tool's output, print a verdict")
    sub = ap.add_subparsers(dest="op", required=True)

    lc = sub.add_parser("listen-check", help="flag a public listener outside the allowed set (ss -H -lntup on stdin)")
    lc.add_argument("--static", required=True, type=Path, help="the rendered Traefik static.yml")
    lc.add_argument("--config-path", required=True, type=Path, help="the cs.toml with the manager's own port")
    lc.add_argument("--allow", action="append", default=[], help="an extra allowed listener, e.g. tcp/25")

    ih = sub.add_parser("inspect-hardening", help="check pids_limit, no-new-privileges and health (inspect JSON on stdin)")
    ih.add_argument("--default-pids", required=True, type=int, help="the render default (DEFAULT_PIDS_LIMIT)")
    ih.add_argument("--opt-outs", type=Path, help="JSON: container name -> {pids_limit, no_new_privileges}")

    jb = sub.add_parser("jobs", help="the status of one job kind since a timestamp (read-only)")
    jb.add_argument("--db", required=True, type=Path)
    jb.add_argument("--kind", required=True)
    jb.add_argument("--since", required=True)
    jb.add_argument("--status", action="append", default=[], help="an allowed status (repeatable)")

    sub.add_parser("pending", help="the doctor's pending_redeploy check and the apps it names (doctor JSON on stdin)")

    ac = sub.add_parser("activity", help="count activity rows of one action since a timestamp (read-only)")
    ac.add_argument("--db", required=True, type=Path)
    ac.add_argument("--action", required=True)
    ac.add_argument("--since", required=True)

    sub.add_parser("namespace", help="ok/stale/gone per gluetun member ({tunnel, members} inspect JSON on stdin)")

    sp = sub.add_parser("scan-parse", help="assert a port list closed and another open (nmap -oG - on stdin)")
    sp.add_argument("--expect-closed", action="append", default=[])
    sp.add_argument("--expect-open", action="append", default=[])

    sub.add_parser("targets", help="one line per Prometheus target (/api/v1/targets JSON on stdin)")

    a = ap.parse_args(argv)
    if a.op == "listen-check":
        lines = listen_check(sys.stdin.read().splitlines(), static_path=a.static, config_path=a.config_path,
                             allow=a.allow)
        report(lines, bool(lines))
        return 1 if lines else 0
    if a.op == "inspect-hardening":
        opt_outs = json.loads(a.opt_outs.read_text(encoding="utf-8")) if a.opt_outs else {}
        lines, bad = inspect_hardening(json.load(sys.stdin), opt_outs=opt_outs, default_pids=a.default_pids)
        report(lines, bad)
        return 1 if bad else 0
    if a.op == "jobs":
        lines, ok = jobs(a.db, kind=a.kind, since=a.since, statuses=a.status)
        report(lines, not ok)
        return 0 if ok else 1
    if a.op == "pending":
        try:
            doc = json.load(sys.stdin)
        except ValueError:
            print("VERDICT FAIL")
            return 1
        check, apps = pending(doc)
        print(f"PENDING {check}")
        print("APPS " + " ".join(apps))
        print("VERDICT PASS")
        return 0
    if a.op == "activity":
        count, ok = activity(a.db, action=a.action, since=a.since)
        print(f"ACTIVITY {count}")
        return 0 if ok else 1
    if a.op == "namespace":
        doc = json.load(sys.stdin)
        lines, ok = namespace(doc.get("tunnel") or {}, doc.get("members") or {})
        report(lines, not ok)
        return 0 if ok else 1
    if a.op == "scan-parse":
        lines, ok = scan_parse(sys.stdin.read(), expect_closed=_csv(a.expect_closed),
                               expect_open=_csv(a.expect_open))
        report(lines, not ok)
        return 0 if ok else 1
    lines, ok = targets(sys.stdin.read())
    report(lines, not ok)
    return 0 if ok else 1


def report(lines: list[str], bad: bool) -> None:
    """Print the result lines (never a body, never a secret) and one verdict line."""
    for line in lines:
        print(line)
    print("VERDICT FAIL" if bad else "VERDICT PASS")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
