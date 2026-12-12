"""``cs network``: static IPs, host binds, ports, extra networks and timed grants (through the local API)."""

from __future__ import annotations

import argparse
from datetime import datetime
from typing import Any

from stackhull.cli.client import LocalClient
from stackhull.cli.output import say, say_json, warn
from stackhull.cli.commands._common import _show_job
from stackhull.core import naming
from stackhull.lifecycle import alloc, net_grants


def _port_spec(text: str) -> tuple[int, str]:
    port, _, proto = text.partition("/")
    if not port.isdigit() or not 1 <= int(port) <= 65535 or proto not in ("tcp", "udp"):
        raise SystemExit(f"{text!r}: expected PORT/tcp or PORT/udp")
    return int(port), proto


def _rows_text(rows: list[dict[str, Any]], what: str) -> None:
    for r in rows:
        if what == "binds":
            say(f"{r['app_id']:<16} {r['container']:<10} {r['container_port']}/{r['proto']} -> "
                f"{r['host_ip']}:{r['host_port']} ({r['family']})")
        else:
            say(f"{r['app_id']:<16} {r['container']:<10} {r['family']} {r['address']} on {r['network']}")


def _apply_group(client: LocalClient, a: Any, group: dict[str, Any]) -> int:
    """Print the preview of a ``network`` group; with ``--yes`` store it and follow the redeploy."""
    base = f"/api/apps/{a.app}/options/network"
    for line in client.post(f"{base}/preview", group)["lines"]:
        say(line)
    if not a.yes:
        say("preview only; re-run with --yes to apply")
        return 0
    done = client.put(base, group)
    if done.get("job_id") is None:
        say("stored; the app is not installed, so it applies at install")
        return 0
    return _show_job(client, done, "app.redeploy", a)


def _attach(client: LocalClient, a: Any, group: dict[str, Any]) -> int:
    """``cs network attach|detach``: edit the app's ``attach[]`` and send it through the options routes."""
    kept = [e for e in group.get("attach") or []
            if e.get("network") != a.network or (a.action == "attach" and e.get("container", "main") != a.container)]  # fmt: skip
    if a.action == "detach" and len(kept) == len(group.get("attach") or []):
        warn(f"{a.app} is not attached to {a.network}")
        return 2
    if a.action == "attach":
        entry: dict[str, Any] = {"network": a.network, "container": a.container}
        for key, value in (("gw_priority", a.gw_priority), ("ipv4_address", a.v4), ("ipv6_address", a.v6)):
            if value is not None:
                entry[key] = value
        kept.append(entry)
    group = {**group, "attach": kept}
    if not kept:
        del group["attach"]
    return _apply_group(client, a, group)


def _findings(findings: list[dict[str, Any]]) -> bool:
    """Print the findings; return True when none of them blocks the change."""
    for f in findings:
        (say if f["status"] == "warn" else warn)(f"{f['status']}: {f['message']}")
    return not any(f["status"] == "fail" for f in findings)


def _extra(client: LocalClient, a: Any) -> int:
    """``cs network extra list|add|rm``: preview first, apply (a job) only with ``--yes``."""
    if a.extra_action == "list":
        rows = client.get("/api/network/extra")["extras"]
        if a.json:
            say_json(rows)
            return 0
        for r in rows:
            subnets = " ".join(str(r[k]) for k in ("v4_subnet", "v6_subnet") if r[k])
            say(f"{r['name']:<16} {r['driver']:<8} {r['parent'] or '-':<8} {subnets} "
                f"apps: {', '.join(r['attached_apps']) or '-'}")  # fmt: skip
            for w in r["warnings"]:
                say(f"  warn: {w['message']}")
        return 0
    base = "/api/network/extra"
    if a.extra_action == "rm":
        query = f"?detach={'true' if a.detach else 'false'}"
        call = lambda apply: client.call("DELETE", f"{base}/{a.name}{query}&apply={'true' if apply else 'false'}")  # noqa: E731
    else:
        spec = {"name": a.name, "driver": a.driver, "parent": a.parent, "ipvlan_mode": a.ipvlan_mode}
        for fam in ("v4", "v6"):
            spec.update({f"{fam}_{k}": getattr(a, f"{fam}_{k}") for k in ("subnet", "gateway", "ip_range")})
        spec = {k: v for k, v in spec.items() if v is not None}
        call = lambda apply: client.post(base, {"network": spec, "apply": apply})  # noqa: E731
    out = call(False)
    for line in out["lines"]:
        say(line)
    if not _findings(out["findings"]):
        return 2
    if not a.yes:
        say("preview only; re-run with --yes to apply")
        return 0
    a.app = None
    return _show_job(client, call(True), "network.extra_" + ("delete" if a.extra_action == "rm" else "create"), a)


def _until(expires_at: str) -> str:
    """Render the UTC expiry as the operator's local HH:MM."""
    try:
        return datetime.fromisoformat(expires_at.replace("Z", "+00:00")).astimezone().strftime("%H:%M")
    except ValueError:
        return expires_at


def _left(seconds: int) -> str:
    return f"{seconds // 60} min" if seconds < 3600 else f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"


def _grant_line(r: dict[str, Any]) -> str:
    """``firefox can now reach every app on cs-media (plex, tautulli) until 14:05`` (the whole network, not one app)."""
    apps = ", ".join(r["reachable_apps"]) or "no installed app"
    return f"{r['tool']} can now reach every app on {r['network']} ({apps}) until {_until(r['expires_at'])}"


def grant(client: LocalClient, a: Any) -> int:
    """``cs net grant``: ask for the grant (the server checks every guard) and say what it opened."""
    try:
        minutes = net_grants.parse_minutes(a.duration)
    except net_grants.GrantRefused as exc:
        warn(str(exc))
        return 2
    out = client.post("/api/network/grants", {"tool": a.tool, "app": a.app, "minutes": minutes})
    say_json(out) if a.json else say(_grant_line(out))
    return 0


def grants(client: LocalClient, a: Any) -> int:
    """``cs net grants``: the active timed grants with their countdown."""
    rows = client.get("/api/network/grants")["grants"]
    if a.json:
        say_json(rows)
        return 0
    if not rows:
        say("no active grants")
        return 0
    for r in rows:
        say(f"{r['id']:<4} {r['tool']:<16} -> {r['app']:<16} on {r['network']:<14} {_left(r['seconds_left'])} left")
    return 0


def revoke(client: LocalClient, a: Any) -> int:
    """``cs net revoke <id>`` or ``cs net revoke <tool> <app>``: remove the join now."""
    targets = list(a.targets)
    if len(targets) == 1 and targets[0].isdigit():
        grant_id = int(targets[0])
    elif len(targets) == 2:
        tool, app = targets
        hits = [r for r in client.get("/api/network/grants")["grants"]
                if r["tool"] == tool and r["app"] == app]
        if not hits:
            warn(f"{tool} has no active grant on {app} (see {naming.cmd('net', 'grants')})")
            return 2
        grant_id = int(hits[0]["id"])
    else:
        warn(f"give a grant id, or a tool and an app: {naming.cmd('net', 'revoke', '<id>')} | {naming.cmd('net', 'revoke', '<tool>', '<app>')}")
        return 2
    out = client.call("DELETE", f"/api/network/grants/{grant_id}")
    say_json(out) if a.json else say(f"revoked grant {out['id']}: {out['tool']} left {out['network']}")
    return 0


def network(client: LocalClient, a: Any) -> int:
    """``cs network show|ports|set-ip|bind|attach|detach|extra|grant|grants|revoke``."""
    if a.action == "grant":
        return grant(client, a)
    if a.action == "grants":
        return grants(client, a)
    if a.action == "revoke":
        return revoke(client, a)
    if a.action == "show":
        addrs, ports = client.get("/api/network/addresses"), client.get("/api/network/ports")
        if a.json:
            say_json({**addrs, **ports})
        else:
            _rows_text(ports["ports"], "binds")
            _rows_text(addrs["addresses"], "addresses")
        return 0
    if a.action == "ports":
        if a.check:
            port, proto = _port_spec(a.check)
            body = {"proto": proto, "port": port, "family": a.family, "host_ip": a.host_ip}
            out = client.post("/api/network/ports/check", body)
            if a.json:
                say_json(out)
            else:
                for c in out["conflicts"]:
                    say(c)
                if out["suggestion"]:
                    say(f"next free port: {out['suggestion']}")
                if not out["conflicts"]:
                    say(f"{port}/{proto} is free")
            return 1 if out["conflicts"] else 0
        out = client.get("/api/network/ports")
        say_json(out) if a.json else _rows_text(out["ports"], "binds")
        return 0
    if a.action == "extra":
        return _extra(client, a)
    group = dict(client.get(f"/api/apps/{a.app}/options/network") or {})
    if a.action in ("attach", "detach"):
        return _attach(client, a, group)
    if a.action == "set-ip":
        for fam, value in (("v4", a.v4), ("v6", a.v6)):
            if value is None:
                continue
            cur = group.get(f"static_{fam}")
            per = dict(cur) if isinstance(cur, dict) else ({"main": cur} if cur else {})
            if value == "none":
                per.pop(a.container, None)
            else:
                per[a.container] = value
            group[f"static_{fam}"] = per or None
        if a.v4 is None and a.v6 is None:
            warn("give --v4 and/or --v6")
            return 2
        return _apply_group(client, a, group)
    cport, proto = _port_spec(a.port)  # bind
    if a.remove:
        group = alloc.without_bind({"network": group}, a.container, cport, proto)["network"]
    elif a.host_port is None:
        warn("give --host-port (or --remove)")
        return 2
    else:
        entry = {"container": a.container, "container_port": cport, "proto": proto,
                 "host_port": a.host_port, "family": a.family}  # fmt: skip
        for fam, ip in (("v4", a.host_ip_v4), ("v6", a.host_ip_v6)):
            if ip:
                entry[f"host_ip_{fam}"] = ip
        group = alloc.without_bind({"network": group}, a.container, cport, proto)["network"]
        group["binds"] = [*group["binds"], entry]
    return _apply_group(client, a, group)


def add_grant_actions(act: argparse._SubParsersAction) -> None:
    """Add ``grant`` / ``grants`` / ``revoke`` to a ``net``-style subparser group."""
    g = act.add_parser("grant", help="give an installed tool temporary access to an app's whole stack network")
    g.add_argument("tool", help="the installed app that gets access (a browser, an admin tool)")
    g.add_argument("app", help="an installed app whose network becomes reachable")
    g.add_argument("--for", dest="duration", default="1h", metavar="DUR", help="how long: 15m, 1h, 2h (1m..24h)")
    g.add_argument("--json", action="store_true")
    listing = act.add_parser("grants", help="the active timed grants and their countdown")
    listing.add_argument("--json", action="store_true")
    rev = act.add_parser("revoke", help="revoke a grant by id, or by tool and app")
    rev.add_argument("targets", nargs="+", metavar="ID|TOOL APP")
    rev.add_argument("--json", action="store_true")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs network`` parser and its actions."""
    s = sub.add_parser("network", help="static IPs, host binds and ports (through the local API)")
    act = s.add_subparsers(dest="action", required=True)
    act.add_parser("show", help="static addresses and binds of every app").add_argument("--json", action="store_true")
    ports = act.add_parser("ports", help="host binds; --check tests one port")
    ports.add_argument("--check", metavar="PORT/PROTO")
    ports.add_argument("--family", choices=["v4", "v6", "both"], default="both")
    ports.add_argument("--host-ip")
    ports.add_argument("--json", action="store_true")
    ip = act.add_parser("set-ip", help="set or clear an app container's static address")
    ip.add_argument("app")
    ip.add_argument("--container", default="main")
    ip.add_argument("--v4", metavar="auto|ADDR|none")
    ip.add_argument("--v6", metavar="auto|ADDR|none")
    bind = act.add_parser("bind", help="set or remove an app's host port for a container port")
    bind.add_argument("app")
    bind.add_argument("port", metavar="CONTAINER_PORT/PROTO")
    bind.add_argument("--container", default="main")
    bind.add_argument("--host-port", type=int)
    bind.add_argument("--family", choices=["v4", "v6", "both"], default="both")
    bind.add_argument("--host-ip-v4")
    bind.add_argument("--host-ip-v6")
    bind.add_argument("--remove", action="store_true", help="drop the override (back to the manifest default)")
    att = act.add_parser("attach", help="attach an app container to an extra network (besides the bridge)")
    att.add_argument("app")
    att.add_argument("network")
    att.add_argument("--container", default="main")
    att.add_argument("--gw-priority", type=int, help="highest value carries the default route (bridge = 0)")
    att.add_argument("--v4", metavar="auto|ADDR")
    att.add_argument("--v6", metavar="auto|ADDR")
    det = act.add_parser("detach", help="detach an app from an extra network")
    det.add_argument("app")
    det.add_argument("network")
    extra = act.add_parser("extra", help="extra networks: list, add, rm").add_subparsers(dest="extra_action", required=True)
    extra.add_parser("list", help="the extra networks, their apps and warnings").add_argument("--json", action="store_true")
    add = extra.add_parser("add", help="create an extra network")
    add.add_argument("name")
    add.add_argument("--driver", choices=["macvlan", "ipvlan", "bridge"], required=True)
    add.add_argument("--parent")
    add.add_argument("--ipvlan-mode", choices=["l2", "l3"])
    for fam in ("v4", "v6"):
        for key in ("subnet", "gateway", "ip-range"):
            add.add_argument(f"--{fam}-{key}")
    rm = extra.add_parser("rm", help="delete an extra network")
    rm.add_argument("name")
    rm.add_argument("--detach", action="store_true", help="redeploy the attached apps without it first")
    for sp in (ip, bind, att, det, add, rm):
        sp.add_argument("--yes", action="store_true", help="apply; without it only the preview is printed")
        sp.add_argument("--no-wait", action="store_true", help="print the job id and return")
    add_grant_actions(act)


CLIENT_HANDLERS = {"network": network}
