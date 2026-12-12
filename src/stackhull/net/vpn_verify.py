"""``cs vpn verify``: prove every VPN app is in its tunnel and leaks nothing (WP-152, ARCH section 18).

For each installed VPN app that wants to run, six checks: ``applied`` (the main container joins a
gluetun namespace), ``route`` (the namespace's routes leave through the tunnel device), ``bypass`` (a
connect forced out of the non-tunnel interface is dropped by gluetun's firewall), ``dns`` (the resolver is
gluetun's), ``public-ip`` (the control server reports a tunnel address) and, per sidecar, no default route
plus the same bypass connect.

Everything runs from the host: ``nsenter -t <host pid> -n`` with host tools, never an exec into an app
image. Route probes use documentation addresses; the bypass target is the operator's ``--target`` or the
gluetun's own configured health target, never a hard-coded third-party host. The output carries no IP
address, endpoint, key or hostname: the public IP is reported as present yes/no only, and a final scrub
masks any address that a tool's text could still carry.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import sys
from dataclasses import dataclass
from typing import Any

from stackhull.apps import vpn
from stackhull.core.jobs import JobContext, register_kind
from stackhull.docker.controller import DockerError, DockerUnavailable
from stackhull.lifecycle import records
from stackhull.lifecycle.health import (
    container_name,
    gluetun_of,
    on_old_gluetun,
    tunnel_ok,
    vpn_enabled,
    vpn_group,
)

log = logging.getLogger(__name__)

KIND = "vpn.verify"
# what doctor ``vpn.egress`` runs; the rest takes time. ``sidecar-routes`` is the sidecars check without its
# direct connect: one ``ip route show default`` per family in each sidecar, as cheap as ``route`` (WP-166).
CHEAP = ("applied", "route", "dns", "sidecar-routes")
EVERYTHING = ("applied", "route", "bypass", "dns", "public-ip", "sidecars")
ROUTE_PROBES = (("-4", "192.0.2.1"), ("-6", "2001:db8::1"))  # RFC 5737 / RFC 3849 documentation addresses
TUNNEL_DEVS = ("tun", "wg")
BYPASS_S = 3
TARGET = re.compile(r"^[A-Za-z0-9.\-:\[\]_]{1,253}:[0-9]{1,5}$")
_HEALTH_ENV = ("HEALTH_TARGET_ADDRESS", "HEALTH_TARGET_ADDRESSES")
_V4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_V6 = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![\w:])")

# runs inside the target namespace under the host's python: one TCP connect per interface and address,
# each forced out of that interface; prints which interfaces connected, never an address
_BYPASS_SCRIPT = """
import json, socket, sys, threading
targets, limit, skip = json.loads(sys.argv[1]), float(sys.argv[2]), tuple(x for x in sys.argv[3].split(",") if x)
ifaces = [n for _, n in socket.if_nameindex() if n != "lo" and not n.startswith(skip)]
hit, err = set(), []
def go(dev, fam, addr, port):
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, 25, dev.encode() + b"\\0")
    except OSError:
        err.append(dev)
        s.close()
        return
    try:
        s.settimeout(limit)
        s.connect((addr, port))
        hit.add(dev)
    except OSError:
        pass
    finally:
        s.close()
threads = [threading.Thread(target=go, args=(d, f, a, p)) for d in ifaces for f, a, p in targets]
[t.start() for t in threads]
[t.join() for t in threads]
print(json.dumps({"ifaces": len(ifaces), "hit": len(hit), "err": len(err)}))
"""


@dataclass(frozen=True)
class Row:
    """One app x check outcome; ``reason`` is one fixed line with no address in it."""

    app: str
    check: str
    status: str  # ok / fail / skip
    reason: str


def _scrub(text: str) -> str:
    return _V6.sub("<ip>", _V4.sub("<ip>", text))


def format_rows(rows: list[Row]) -> list[str]:
    """Return the table lines: app, check, status, reason, then a summary line."""
    lines = [f"{'app':<14} {'check':<18} {'result':<6} reason"]
    lines += [_scrub(f"{r.app:<14} {r.check:<18} {r.status:<6} {r.reason}") for r in rows]
    bad = sum(r.status == "fail" for r in rows)
    lines.append(f"{sum(r.status == 'ok' for r in rows)} ok, {bad} fail, {sum(r.status == 'skip' for r in rows)} skipped")
    return lines


def nsenter(host: Any, pid: int, *argv: str) -> tuple[int, str] | None:
    """Run ``argv`` in the network namespace of ``pid`` with host tools (``nsenter -t <pid> -n``); nothing else."""
    return host.run(["nsenter", "-t", str(pid), "-n", *argv])


def running_pid(rt: Any, name: str) -> int | None:
    """Return the host pid of a running container, else ``None``."""
    state = (rt.docker.inspect_container(name) or {}).get("State") or {}
    pid = state.get("Pid")
    return pid if state.get("Running") and isinstance(pid, int) and pid > 0 else None


def gluetun_env(rt: Any, name: str) -> dict[str, str]:
    """Return the gluetun settings this module reads (never the credentials, which share the list)."""
    info = rt.docker.inspect_container(name, include_env=True) or {}
    want = (*_HEALTH_ENV, "HTTP_CONTROL_SERVER_ADDRESS")
    pairs = (e.split("=", 1) for e in (info.get("Config") or {}).get("Env") or [] if isinstance(e, str) and "=" in e)
    return {k: v for k, v in pairs if k in want}


def env_ipv4_only(info: dict[str, Any] | None) -> bool | None:
    """Say from an inspected container's ``WIREGUARD_ADDRESSES`` whether its tunnel is IPv4-only (WP-185).

    ``None`` when the env cannot say (no env, no key, an unparsable or empty list): the caller falls back
    to the stored settings. Only address families are read; the values are never kept or logged.
    """
    env = ((info or {}).get("Config") or {}).get("Env") or []
    raw = next((e.split("=", 1)[1] for e in env if isinstance(e, str) and e.startswith("WIREGUARD_ADDRESSES=")), None)
    if raw is None:
        return None
    try:
        fams = {ipaddress.ip_interface(a.strip()).version for a in raw.split(",") if a.strip()}
    except ValueError:
        return None
    if 6 in fams:
        return False
    return True if 4 in fams else None


def running_ipv4_only(rt: Any, name: str) -> bool | None:
    """Return whether the RUNNING tunnel ``name`` is IPv4-only, or ``None`` when it cannot be read."""
    try:
        info = rt.docker.inspect_container(name, include_env=True)
    except (DockerError, DockerUnavailable):
        return None
    return env_ipv4_only(info) if (info or {}).get("State", {}).get("Running", True) else None


def exit_address(rt: Any, name: str) -> str | None:
    """Return the tunnel's public IP from its control server, or ``None``; callers must never log or show it.

    Raises ``DockerError``/``DockerUnavailable``/``ValueError`` when the control server cannot be asked.
    """
    addr = gluetun_env(rt, name).get("HTTP_CONTROL_SERVER_ADDRESS") or "127.0.0.1:8000"
    res = rt.docker.exec(name, ["wget", "-qO-", "-T", "5", f"http://{addr}/v1/publicip/ip"], timeout=15)
    body = json.loads(res.stdout) if res.exit_code == 0 else None
    ip = body.get("public_ip") if isinstance(body, dict) else None
    return ip if isinstance(ip, str) and ip else None


def _resolve(host: str, port: int) -> list[tuple[int, str, int]]:
    """Return one ``(family, address, port)`` per family for ``host``; seam, tests replace it."""
    seen: dict[int, tuple[int, str, int]] = {}
    for fam, _, _, _, sa in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if fam in (socket.AF_INET, socket.AF_INET6):
            seen.setdefault(int(fam), (int(fam), str(sa[0]), port))
    return list(seen.values())


class Verifier:
    """The checks over one runtime; ``strict``: a check that cannot run fails instead of being skipped."""

    def __init__(self, rt: Any, host: Any, *, strict: bool = True, target: str | None = None,
                 resolve: Any = None) -> None:  # fmt: skip
        self.rt, self.host, self.strict, self.target = rt, host, strict, target
        self.resolve = resolve or _resolve
        self._links: dict[int, list[str] | None] = {}
        self._ip: dict[str, bool | None] = {}
        self._running_v4: tuple[bool | None] | None = None

    # -- helpers ---------------------------------------------------------------------------------
    def _cant(self, app: str, check: str, reason: str) -> Row:
        return Row(app, check, "fail" if self.strict else "skip", reason)

    def _pid(self, name: str) -> int | None:
        return running_pid(self.rt, name)

    def _ns(self, pid: int, *argv: str) -> tuple[int, str] | None:
        return nsenter(self.host, pid, *argv)

    def _ifaces(self, pid: int) -> list[str] | None:
        """Return the interface names of the pid's namespace; ``None`` when nsenter cannot enter it."""
        if pid not in self._links:
            got = self._ns(pid, "ip", "-o", "link")
            names = [m.group(1) for line in (got[1].splitlines() if got and got[0] == 0 else [])
                     if (m := re.match(r"\d+:\s+([^:@\s]+)", line))]  # fmt: skip
            self._links[pid] = names or None
        return self._links[pid]

    def _on_old(self, app: str) -> bool:
        """Say whether the app is a pending joiner still running in its old own tunnel (D22)."""
        try:
            return on_old_gluetun(self.rt, app)
        except (DockerError, DockerUnavailable):
            return False  # unknown: the shared tunnel's stricter reading applies

    def _ipv4_only(self, app: str) -> bool:
        """Judge the RUNNING shared tunnel's families; the stored settings only when it cannot be read (WP-185)."""
        if self._running_v4 is None:
            self._running_v4 = (running_ipv4_only(self.rt, vpn.SHARED_CONTAINER),)
        if self._running_v4[0] is not None:
            return self._running_v4[0]
        group = {**vpn_group(self.rt, vpn.SHARED_ID), "enabled": True}  # the one tunnel (D22)
        try:
            return vpn.ipv4_only(vpn.VpnOptions.model_validate({k: v for k, v in group.items()
                                                                if k not in vpn.SECRET_FIELDS}))
        except ValueError:
            return False  # unparsable: demand an IPv6 tunnel route, the stricter reading

    def _env(self, name: str) -> dict[str, str]:
        return gluetun_env(self.rt, name)

    def _targets(self, gluetun: str) -> list[tuple[int, str, int]] | str:
        """Return the bypass targets, or the reason there are none."""
        raw = self.target
        if not raw:
            env = self._env(gluetun)
            raw = next((env[k].split(",")[0].strip() for k in _HEALTH_ENV if env.get(k)), None)
        if not raw or not TARGET.match(raw):
            return "no probe target: gluetun sets no health target; pass --target host:port"
        host, _, port = raw.rpartition(":")
        try:
            found = self.resolve(host.strip("[]"), int(port))
        except (OSError, ValueError, UnicodeError):
            found = []
        return found or "the probe target did not resolve"

    def _connect(self, pid: int, targets: list[tuple[int, str, int]], skip: str) -> str:
        """Run the forced connects in the pid's namespace; return ``blocked``, ``open`` or ``error``."""
        got = self._ns(pid, sys.executable, "-c", _BYPASS_SCRIPT, json.dumps(targets), str(BYPASS_S), skip)
        try:
            out = json.loads(got[1].strip().splitlines()[-1]) if got and got[0] == 0 else None
        except (ValueError, IndexError):
            out = None
        if not isinstance(out, dict) or not all(isinstance(out.get(k), int) for k in ("ifaces", "hit", "err")):
            return "error"
        return "open" if out["hit"] else "error" if out["err"] or not out["ifaces"] else "blocked"

    # -- the checks ------------------------------------------------------------------------------
    def applied(self, app: str) -> Row:
        """Check that main joins a gluetun namespace."""
        ok = tunnel_ok(self.rt, app)
        if ok is None:
            return Row(app, "applied", "skip", "no container yet")
        if ok:
            return Row(app, "applied", "ok", "main joins a gluetun namespace")
        if self._pid(container_name(app, "main")) is None:
            return Row(app, "applied", "skip", "stopped; its container has a plain network")
        return Row(app, "applied", "fail", "main runs on a plain network, outside the tunnel")

    def route(self, app: str, pid: int) -> Row:
        """Check that the namespace routes leave through the tunnel device."""
        if self._ifaces(pid) is None:
            return self._cant(app, "route", "cannot enter the network namespace (nsenter, root)")
        # the shared group says nothing about an old own tunnel's IPv6: check its IPv4 route only (REV-166 M2)
        old = self._on_old(app)
        v4only = not old and self._ipv4_only(app)
        for flag, dest in ROUTE_PROBES:
            if flag == "-6" and old:
                continue
            got = self._ns(pid, "ip", flag, "route", "get", dest)
            dev = re.search(r"\bdev (\S+)", got[1]) if got and got[0] == 0 and not got[1].startswith(
                ("unreachable", "blackhole", "prohibit")) else None  # fmt: skip
            fam = "IPv4" if flag == "-4" else "IPv6"
            if dev is None:
                if flag == "-6" and v4only:
                    continue  # IPv6 dropped on an IPv4-only tunnel is the intent
                return Row(app, "route", "fail", f"no {fam} route")
            if not dev.group(1).startswith(TUNNEL_DEVS):
                return Row(app, "route", "fail", f"the {fam} route leaves through a non-tunnel interface")
        if old:
            return Row(app, "route", "skip", "IPv4 leaves through the tunnel device; on its old tunnel until it "
                       "joins; IPv6 not checked")  # fmt: skip
        return Row(app, "route", "ok", "routes leave through the tunnel device")

    def dns(self, app: str, pid: int) -> Row:
        """Check that the namespace's resolver is gluetun's."""
        text = self.host.read_text(f"/proc/{pid}/root/etc/resolv.conf")
        if text is None:
            return self._cant(app, "dns", "resolv.conf is unreadable")
        servers = [p[1] for line in text.splitlines() if len(p := line.split()) >= 2 and p[0] == "nameserver"]
        if not servers:
            return Row(app, "dns", "fail", "resolv.conf names no resolver")
        if any(s not in ("127.0.0.1", "::1") for s in servers):
            return Row(app, "dns", "fail", "a resolver other than gluetun's is configured")
        return Row(app, "dns", "ok", "the resolver is gluetun's")

    def bypass(self, app: str, pid: int) -> Row:
        """Check that a connect out of the non-tunnel interface is dropped."""
        targets = self._targets(gluetun_of(self.rt, app))
        if isinstance(targets, str):
            return Row(app, "bypass", "skip", targets)
        if self._ifaces(pid) is None:
            return self._cant(app, "bypass", "cannot enter the network namespace (nsenter, root)")
        res = self._connect(pid, targets, ",".join(TUNNEL_DEVS))
        if res == "open":
            return Row(app, "bypass", "fail", "a connect out of the non-tunnel interface succeeded")
        if res == "error":
            return self._cant(app, "bypass", "the bypass probe could not run")
        return Row(app, "bypass", "ok", "connects out of the non-tunnel interface are dropped")

    def public_ip(self, app: str) -> Row:
        """Check that the control server reports a tunnel public IP (present yes/no only)."""
        name = gluetun_of(self.rt, app)
        if name not in self._ip:
            try:
                self._ip[name] = exit_address(self.rt, name) is not None
            except (DockerError, DockerUnavailable, ValueError):
                self._ip[name] = None
        got = self._ip[name]
        if got is None:
            return self._cant(app, "public-ip", "the gluetun control server did not answer")
        return Row(app, "public-ip", "ok" if got else "fail", f"tunnel public IP present: {'yes' if got else 'no'}")

    def sidecars(self, app: str, *, connect: bool = True) -> list[Row]:
        """Check that each sidecar has no default route and (``connect``) no direct connect."""
        try:
            keys = list(self.rt.registry.get(app).vpn_sidecars)
        except Exception:  # an app without a manifest has no sidecars to check
            return []
        # only the connect needs a target: the cheap row reads no env and resolves nothing (REV-166 M1)
        targets = self._targets(gluetun_of(self.rt, app)) if connect else "not probed"
        rows = []
        for key in keys:
            check, pid = f"sidecar:{key}", self._pid(container_name(app, key))
            if pid is None:
                rows.append(Row(app, check, "skip", "not running"))
            elif self._ifaces(pid) is None:
                rows.append(self._cant(app, check, "cannot enter the network namespace (nsenter, root)"))
            elif any((got := self._ns(pid, "ip", flag, "route", "show", "default")) is None or got[0] != 0
                     or got[1].strip() for flag in ("-4", "-6")):  # fmt: skip
                rows.append(Row(app, check, "fail", "has a default route, so it can reach out directly"))
            elif not connect:
                rows.append(Row(app, check, "ok", "no default route (cs vpn verify also probes a direct connect)"))
            elif isinstance(targets, str):
                rows.append(Row(app, check, "ok", "no default route (bypass connect not probed: no target)"))
            else:
                res = self._connect(pid, targets, "")
                rows.append(Row(app, check, "fail", "a direct connect succeeded") if res == "open"
                            else self._cant(app, check, "the bypass probe could not run") if res == "error"
                            else Row(app, check, "ok", "no default route; direct connects fail"))  # fmt: skip
        return rows

    def app(self, app: str, checks: tuple[str, ...]) -> list[Row]:
        """Return the rows of ``checks`` for one app."""
        rows = [self.applied(app)] if "applied" in checks else []
        pid = self._pid(container_name(app, "main"))
        if pid is None:
            return rows + ([] if rows and rows[0].status == "skip" else [Row(app, "running", "skip", "not running")])
        for name in ("route", "bypass", "dns"):
            if name in checks:
                rows.append(getattr(self, name)(app, pid))
        if "public-ip" in checks:
            rows.append(self.public_ip(app))
        if "sidecars" in checks:
            rows += self.sidecars(app)
        elif "sidecar-routes" in checks:
            rows += self.sidecars(app, connect=False)
        return rows


def vpn_apps(rt: Any) -> list[str]:
    """Return the installed VPN apps that want to run."""
    if getattr(rt, "db", None) is None:
        return []
    return [a for a in records.installed_apps(rt.db) if vpn_enabled(rt, a) and records.wants_running(rt.db, a)]


def verify(rt: Any, *, checks: tuple[str, ...] = EVERYTHING, strict: bool = True, target: str | None = None,
           host: Any = None, resolve: Any = None) -> list[Row]:  # fmt: skip
    """Run ``checks`` for every VPN app; ``host`` defaults to ``rt.host``."""
    v = Verifier(rt, host or rt.host, strict=strict, target=target, resolve=resolve)
    return [row for a in vpn_apps(rt) for row in v.app(a, checks)]


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    target = params.get("target")
    if target is not None and not TARGET.match(str(target)):
        raise ValueError("target must be host:port")
    rows = verify(ctx.runtime, target=target)
    if not rows:
        ctx.log("no VPN app is installed and wanted running")
        return
    for line in format_rows(rows):
        ctx.log(line)
    if failed := [r for r in rows if r.status == "fail"]:
        raise RuntimeError(f"{len(failed)} VPN check(s) failed")


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)

