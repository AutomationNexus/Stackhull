"""Host and Docker preflight checks, registered with the shared runner (WP-06, D5, D8, D20)."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections.abc import Iterator, Sequence
from typing import Any

from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, HostProbe, register_check
from stackhull.core.db import Database
from stackhull.core.gpu import NVIDIA_HOOK, GpuFacts, detect_gpu_facts
from stackhull.docker.controller import MANAGED_LABEL, DockerError, DockerUnavailable
from stackhull.docker.images import helper_image
from stackhull.docker.versions import CHECK_KEY, check_versions
from stackhull.lifecycle import link_net, records, sidecar_net, vpn_listeners
from stackhull.apps import linknet, vpn
from stackhull.lifecycle.health import (
    container_name,
    namespace_gone,
    namespace_stale,
    on_old_gluetun,
    on_shared,
    pending_join,
    tunnel_ok,
    vpn_enabled,
    vpn_group,
)
from stackhull.net import vpn_verify
from stackhull.net.ipam import gateway_for
from stackhull.net.network import NetworkAssertionError, assert_network
from stackhull.net.ports import (
    WILDCARD,
    HostBind,
    HostListenerProbe,
    PortAllocator,
)
from stackhull.net.probe_v6 import PROBE_LABEL

log = logging.getLogger(__name__)

SYSCTL_DROPIN = "/etc/sysctl.d/90-stackhull-accept-ra.conf"
_SYSCTL = "/proc/sys/net/ipv6/conf"
_DEV = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_BRIDGE_SCRIPT = """
import json, socket, sys
host, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
out = {"connected": False, "status": None}
try:
    s = socket.create_connection((host, port), timeout=5)
    out["connected"] = True
    if mode == "http":
        # the Host the bridge listener allows (api/hosts.py), as Traefik's forwardAuth sends it
        s.sendall(f"GET /api/health HTTP/1.0\\r\\nHost: {host}:{port}\\r\\n\\r\\n".encode())
        parts = s.recv(64).split(b" ")
        out["status"] = int(parts[1]) if len(parts) > 1 else None
    s.close()
except Exception:
    pass
print(json.dumps(out))
"""


def _daemon(ctx: CheckContext) -> CheckResult:
    """``docker.daemon``: a rootful Docker Engine answers on the local socket."""
    cid = "docker.daemon"
    try:
        info, versions = ctx.docker.info(), ctx.docker.version()
    except (DockerUnavailable, DockerError):
        return CheckResult(cid, "fail", "No Docker Engine answered on the local socket.",
                           "Install and start Docker Engine (rootful).")  # fmt: skip
    os_name = info.operating_system.lower()
    data = {"operating_system": info.operating_system, "docker_root_dir": info.docker_root_dir}
    rootless = any("name=rootless" in o for o in info.security_options)
    podman = "podman" in os_name or any("podman" in c.lower() for c in versions.components)
    if rootless or podman or "docker desktop" in os_name:
        return CheckResult(
            cid, "fail",
            "Rootless Docker, Docker Desktop and Podman are not supported. "
            "Install Docker Engine (rootful).",
            data={**data, "rootless": rootless, "podman": podman},
        )  # fmt: skip
    if info.docker_root_dir.startswith("/var/snap/"):
        return CheckResult(
            cid, "warn",
            "Docker is installed from snap; bind mounts outside allowed paths may fail.",
            data=data,
        )  # fmt: skip
    return CheckResult(cid, "ok", f"Docker Engine {info.server_version} (rootful)", data=data)


def _skipped(ctx: CheckContext, cid: str) -> CheckResult | None:
    """Return a ``warn`` result when ``docker.daemon`` fails, so dependents do not cascade."""
    if _daemon(ctx).status == "fail":
        return CheckResult(cid, "warn", "skipped: docker.daemon failed", data={"skipped": True})
    return None


def _v6_off(ctx: CheckContext, cid: str) -> CheckResult | None:
    if ctx.settings.network.v6_mode == "off":
        return CheckResult(cid, "ok", "IPv6 is off; check skipped", data={"skipped": True})
    return None


def check_cgroup(ctx: CheckContext) -> CheckResult:
    """``os.cgroup``: cgroup v2 is the tested baseline."""
    if (skip := _skipped(ctx, "os.cgroup")) is not None:
        return skip
    version = ctx.docker.info().cgroup_version
    if version != "2":
        return CheckResult(
            "os.cgroup", "warn",
            "cgroup v1 detected. It works, but resource stats and GPU support are tested on "
            "cgroup v2 only.", data={"cgroup_version": version},
        )  # fmt: skip
    return CheckResult("os.cgroup", "ok", "cgroup v2", data={"cgroup_version": version})


def check_version(ctx: CheckContext) -> CheckResult:
    """``docker.version``: WP-04's ``check_versions`` passed straight through."""
    if (skip := _skipped(ctx, CHECK_KEY)) is not None:
        return skip
    vc = check_versions(ctx.docker.version())
    return CheckResult(CHECK_KEY, vc.status, vc.message, vc.message if vc.status != "ok" else None,
                       {"engine": vc.engine, "compose": vc.compose})  # fmt: skip


def supports_gw_priority(docker: Any) -> bool:
    """``gw_priority`` needs Engine >= 28 and Compose >= 2.33 (D5, R20)."""
    return check_versions(docker.version()).status != "fail"


def _daemon_json(host: HostProbe) -> dict[str, Any]:
    try:
        raw = json.loads(host.read_text("/etc/docker/daemon.json") or "{}")
    except ValueError:
        return {}
    if not isinstance(raw, dict):
        return {}
    return {k: raw[k] for k in ("ip6tables", "firewall-backend", "ipv6") if k in raw}


def _nodes(obj: Any) -> Iterator[dict]:
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _nodes(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _nodes(v)


def _same_addr(text: Any, addr: Any) -> bool:
    try:
        return ipaddress.ip_address(text) == addr
    except ValueError:
        return False


def _nft_masquerades(text: str, subnet: Any) -> bool | None:
    try:
        rules = [i["rule"] for i in json.loads(text)["nftables"] if "rule" in i]
    except (ValueError, KeyError, TypeError):
        return None
    for rule in rules:
        nodes = list(_nodes(rule.get("expr", [])))
        prefixes = [(n["addr"], n["len"]) for n in nodes if "addr" in n and "len" in n]
        if any("masquerade" in n for n in nodes) and any(
            _same_addr(a, subnet.network_address) and ln == subnet.prefixlen for a, ln in prefixes
        ):
            return True
    return False


def _masquerade_rule(host: HostProbe, subnet: Any, backend: str | None) -> bool | None:
    """True/False if a v6 masquerade rule for ``subnet`` is (not) there; None if unverifiable."""
    for tool in ["nft", "ip6tables"] if backend == "nftables" else ["ip6tables", "nft"]:
        if tool == "nft":
            res = host.run(["nft", "-j", "list", "ruleset"])
            if res is not None and res[0] == 0:
                return _nft_masquerades(res[1], subnet)
        else:
            res = host.run(["ip6tables", "-t", "nat", "-S", "POSTROUTING"])
            if res is not None and res[0] == 0:
                return any("MASQUERADE" in ln and str(subnet) in ln for ln in res[1].splitlines())
    return None


def check_ip6tables(ctx: CheckContext) -> CheckResult:
    """``docker.ip6tables``: the daemon's ip6tables is on and the masquerade rule exists."""
    cid = "docker.ip6tables"
    if (skip := _skipped(ctx, cid)) is not None:
        return skip
    net = ctx.settings.network
    if net.v6_mode in ("routed", "off"):
        return CheckResult(cid, "ok", f"not needed for v6 mode {net.v6_mode}",
                           data={"skipped": True})  # fmt: skip
    cfg = _daemon_json(ctx.host)
    ps = ctx.host.run(["ps", "-C", "dockerd", "-o", "args="])
    flag = ps is not None and "--ip6tables=false" in ps[1]
    if cfg.get("ip6tables") is False or flag:
        return CheckResult(
            cid, "fail", "Docker has ip6tables disabled, so IPv6 NAT cannot work.",
            "Enable it in the Docker daemon config, or choose v6 mode `off` or `routed`.",
            {**cfg, "dockerd_flag": flag},
        )  # fmt: skip
    if ctx.docker.network_inspect(net.name) is None or net.v6_subnet is None:
        return CheckResult(cid, "ok", "ip6tables is not disabled", data=cfg)
    found = _masquerade_rule(ctx.host, net.v6_subnet, cfg.get("firewall-backend"))
    if found is None:
        return CheckResult(cid, "warn", "cannot verify; the egress probe is the real proof",
                           data=cfg)  # fmt: skip
    if not found:
        return CheckResult(cid, "fail", "no v6 masquerade rule for the network subnet",
                           "restart Docker, or check that ip6tables is enabled", cfg)  # fmt: skip
    return CheckResult(cid, "ok", "v6 masquerade rule present", data=cfg)


def _stack_masquerade_gaps(ctx: CheckContext) -> list[str]:
    """Return the stack networks (``cs-<stack>``) with a v6 subnet and no masquerade rule; none when unverifiable."""
    db = getattr(ctx, "db", None)
    if db is None or ctx.settings.network.v6_mode in ("off", "routed"):
        return []
    from stackhull.lifecycle import stack_net  # circular import

    backend = _daemon_json(ctx.host).get("firewall-backend")
    gaps = []
    try:
        for row in stack_net.rows(db.connection()):
            if not row.get("v6_subnet") or ctx.docker.network_inspect(row["network"]) is None:
                continue
            if _masquerade_rule(ctx.host, ipaddress.ip_network(row["v6_subnet"]), backend) is False:
                gaps.append(row["network"])
    except (DockerError, DockerUnavailable):
        return []
    return gaps


def _nat_ok(ctx: CheckContext, cid: str, tool: str, text: str) -> CheckResult:
    """Say ok for a present NAT table, unless a stack network's v6 subnet has no masquerade rule (WP-290)."""
    if gaps := _stack_masquerade_gaps(ctx):
        return CheckResult(cid, "warn", f"no v6 masquerade rule for {', '.join(gaps)}: egress from them silently loses IPv6",
                           "Restart Docker so it writes the masquerade rule of each network (check that ip6tables is "
                           "enabled), or recreate the network", {"tool": tool, "networks": gaps})  # fmt: skip
    return CheckResult(cid, "ok", text, data={"tool": tool})


def check_nat_available(ctx: CheckContext) -> CheckResult:
    """``ipv6.nat_available``: the kernel supports IPv6 NAT, and every stack network's v6 subnet is masqueraded."""
    cid = "ipv6.nat_available"
    if (off := _v6_off(ctx, cid)) is not None:
        return off
    ipt = ctx.host.run(["ip6tables", "-t", "nat", "-S"])
    if ipt is not None and ipt[0] == 0:
        return _nat_ok(ctx, cid, "ip6tables", "ip6tables nat table available")
    nft = ctx.host.run(["nft", "-j", "list", "ruleset"])
    if nft is not None and nft[0] == 0:
        return _nat_ok(ctx, cid, "nft", "nftables available")
    if ipt is None and nft is None:
        return CheckResult(cid, "warn", "cannot verify: neither ip6tables nor nft is installed",
                           data={"tool": None})  # fmt: skip
    return CheckResult(cid, "fail", "the kernel has no IPv6 NAT support",
                       "load ip6table_nat (or nf_tables nat), or use --v6-mode off or routed")  # fmt: skip


def _uplinks(host: HostProbe) -> list[dict[str, Any]]:
    rows = host.ip_json("-6", "route", "show", "default") or []
    return [r for r in rows if isinstance(r, dict) and r.get("dev")]


def check_default_route(ctx: CheckContext) -> CheckResult:
    """``ipv6.default_route``: the host has an IPv6 default route."""
    cid = "ipv6.default_route"
    if (off := _v6_off(ctx, cid)) is not None:
        return off
    rows = _uplinks(ctx.host)
    data = {"uplinks": sorted({r["dev"] for r in rows}),
            "protocols": sorted({str(r.get("protocol")) for r in rows})}  # fmt: skip
    if not rows:
        return CheckResult(cid, "fail", "no IPv6 default route on the host",
                           "the host has no IPv6 default route; use --v6-mode off", data)  # fmt: skip
    return CheckResult(cid, "ok", "IPv6 default route present", data=data)


def check_forwarding(ctx: CheckContext) -> CheckResult:
    """``ipv6.forwarding``: Docker enables it when the network is created."""
    cid = "ipv6.forwarding"
    if (off := _v6_off(ctx, cid)) is not None:
        return off
    if (skip := _skipped(ctx, cid)) is not None:
        return skip
    value = (ctx.host.read_text(f"{_SYSCTL}/all/forwarding") or "").strip()
    data = {"forwarding": value or None}
    if value == "1":
        return CheckResult(cid, "ok", "IPv6 forwarding is on", data=data)
    if ctx.docker.network_inspect(ctx.settings.network.name) is None:
        return CheckResult(cid, "warn", "IPv6 forwarding is off; Docker enables it when the "
                           "network is created", data=data)  # fmt: skip
    return CheckResult(cid, "fail", "IPv6 forwarding is off although the network exists",
                       "set net.ipv6.conf.all.forwarding=1", data)  # fmt: skip


def check_accept_ra(ctx: CheckContext) -> CheckResult:
    """``ipv6.accept_ra``: forwarding makes accept_ra=1 ignore RAs, so the route would expire."""
    cid = "ipv6.accept_ra"
    if (off := _v6_off(ctx, cid)) is not None:
        return off
    ra = sorted({r["dev"] for r in _uplinks(ctx.host) if r.get("protocol") == "ra"})
    state = {d: (ctx.host.read_text(f"{_SYSCTL}/{d}/accept_ra") or "").strip() for d in ra}
    bad = [d for d, v in state.items() if v != "2"]
    data = {"uplinks": [{"dev": d, "accept_ra": v or None} for d, v in state.items()]}
    if bad:
        return CheckResult(cid, "fail",
                           f"RA-configured uplink(s) {', '.join(bad)} need accept_ra=2 once "
                           "forwarding is on, or the host loses its IPv6 default route",
                           "cs doctor --fix ipv6.accept_ra", data)  # fmt: skip
    summary = "accept_ra=2 on every RA uplink" if ra else "no RA-configured uplink"
    return CheckResult(cid, "ok", summary, data=data)


def fix_accept_ra(
    uplinks: Sequence[str], *, confirm: bool, host: HostProbe, db: Database
) -> list[str]:
    """Persist and apply ``accept_ra=2`` on ``uplinks``; only the CLI calls this, never a check.

    Writes ``SYSCTL_DROPIN`` (0644), runs ``sysctl -w``, records ``host.sysctl.accept_ra``.
    Returns the sysctl keys set. Raises ``PermissionError`` without ``confirm`` (or as non-root),
    ``ValueError`` for no/invalid uplinks, ``RuntimeError`` if ``sysctl -w`` fails.
    """
    if not confirm:
        raise PermissionError("fix_accept_ra requires confirm=True")
    if host.geteuid() != 0:
        raise PermissionError("fix_accept_ra must run as root")
    devs = sorted(set(uplinks))
    if not devs or any(_DEV.fullmatch(d) is None for d in devs):
        raise ValueError("fix_accept_ra needs one or more valid uplink device names")
    keys = [f"net.ipv6.conf.{d}.accept_ra" if "." not in d else f"net/ipv6/conf/{d}/accept_ra"
            for d in devs]  # fmt: skip
    host.write_text(SYSCTL_DROPIN, "".join(f"{k} = 2\n" for k in keys), 0o644)
    failed = [k for k in keys if (r := host.run(["sysctl", "-w", f"{k}=2"])) is None or r[0] != 0]
    activity.record(db, actor="operator", action="host.sysctl.accept_ra",
                    detail={"uplinks": devs, "file": SYSCTL_DROPIN, "applied": not failed})  # fmt: skip
    if failed:
        raise RuntimeError(f"sysctl -w failed for: {', '.join(failed)}")
    return keys


def check_default_network(ctx: CheckContext) -> CheckResult:
    """``net.default_network``: the R15 assert, as a check."""
    cid = "net.default_network"
    if (skip := _skipped(ctx, cid)) is not None:
        return skip
    try:
        assert_network(ctx.settings, ctx.docker)
    except (NetworkAssertionError, ValueError) as exc:
        unset = isinstance(exc, ValueError)
        mismatches = [str(exc)] if unset else exc.mismatches
        absent = unset or mismatches == ["network does not exist"]
        hint = "cs setup" if absent else (
            "the live network differs from settings; it is never recreated, "
            "so migrate or fix it by hand"
        )
        return CheckResult(cid, "fail", "; ".join(mismatches), hint, {"mismatches": mismatches})
    return CheckResult(cid, "ok", "the default network matches settings (dual-stack asserted)")


def check_bridge_host(ctx: CheckContext) -> CheckResult:
    """``net.bridge_host``: a container on the bridge reaches the manager listener (ARCH 2)."""
    cid = "net.bridge_host"
    if (skip := _skipped(ctx, cid)) is not None:
        return skip
    net, port = ctx.settings.network, ctx.listen_port
    if net.v4_subnet is None or ctx.docker.network_inspect(net.name) is None:
        return CheckResult(cid, "warn", "skipped: the default network does not exist yet",
                           "cs setup", {"skipped": True})  # fmt: skip
    gateway = str(net.v4_gateway or gateway_for(net.v4_subnet))
    listening = ctx.host.tcp_open(gateway, port)

    def probe() -> dict | None:
        res = ctx.docker.run_oneshot(
            helper_image("probe-musl"),
            ["python3", "-c", _BRIDGE_SCRIPT, gateway, str(port), "http" if listening else "tcp"],
            network=net.name, labels={MANAGED_LABEL: "true", PROBE_LABEL: "bridge-host"},
            timeout=15,
        )  # fmt: skip
        try:
            out = None if res.timed_out else json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return None
        return out if isinstance(out, dict) else None

    if listening:
        out = probe()
        ok = bool(out and out.get("connected") and out.get("status") == 200)
    else:
        with ctx.host.listen(gateway, port) as bound:
            if not bound:
                return CheckResult(cid, "warn", f"cannot bind a test listener on tcp/{port}",
                                   data={"port": port})  # fmt: skip
            out = probe()
        ok = bool(out and out.get("connected"))
    data = {"port": port, "manager_listening": listening, "status": (out or {}).get("status")}
    if ok:
        return CheckResult(cid, "ok", f"containers reach the host on tcp/{port}", data=data)
    return CheckResult(cid, "fail", f"a container cannot reach the host on tcp/{port}",
                       f"a host firewall drops traffic from the Docker bridge to tcp/{port}; "
                       "allow it", data)  # fmt: skip


_METRICS_SCRIPT = """
import json, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
out = {"connected": False, "status": None}
try:
    s = socket.create_connection((host, port), timeout=5)
    out["connected"] = True
    # no credential on purpose: any HTTP answer (401) proves the route is reachable from this network
    s.sendall(f"GET /api/metrics HTTP/1.0\\r\\nHost: {host}:{port}\\r\\n\\r\\n".encode())
    parts = s.recv(64).split(b" ")
    out["status"] = int(parts[1]) if len(parts) > 1 else None
    s.close()
except Exception:
    pass
print(json.dumps(out))
"""


def check_metrics_scrape(ctx: CheckContext) -> CheckResult | None:
    """``metrics.scrape``: Prometheus's scrape of the daemon is written, current and reachable (WP-339b, warn only).

    Silent unless Prometheus is installed. The files are current when the credential file holds the stored secret and
    the scrape file exists; reachability is a one-shot from Prometheus's network that sends no credential (a 401 proves
    the route answers). Never prints or sends the secret.
    """
    cid = "metrics.scrape"
    if ctx.db is None or ctx.paths is None or "prometheus" not in records.installed_apps(ctx.db):
        return None
    from stackhull.links import daemon_scrape as ds
    from stackhull.links import observe as obs

    base = ctx.paths.stacks / "prometheus" / "files"
    hint = "a links sync (cs links sync) rewrites the scrape files"
    try:
        cred = (base / obs.cred_file(ds.JOB)).read_text(encoding="utf-8")
        have_scrape = (base / obs.scrape_file(ds.JOB)).is_file()
        stored = ctx.secrets.get(ds.NAME).reveal() if ctx.secrets is not None else None
    except Exception:  # an unreadable file or a missing secret is the same result
        cred, have_scrape, stored = None, False, None
    if cred is None or not have_scrape or stored is None:
        return CheckResult(cid, "warn", "Prometheus does not scrape the daemon yet: its scrape files are missing", hint)
    if cred != stored:
        return CheckResult(cid, "warn", "Prometheus's credential for the daemon is older than the stored secret", hint)
    net, port = ctx.settings.network, ctx.listen_port
    if net.v4_subnet is None or ctx.registry is None:
        return CheckResult(cid, "ok", "the daemon scrape files are current")
    from stackhull.lifecycle import stack_net  # circular import

    try:
        network = stack_net.app_network(ctx.db, ctx.registry.get("prometheus")) or "cs-observe"
        if ctx.docker.network_inspect(network) is None:
            return CheckResult(cid, "ok", "the daemon scrape files are current (Prometheus's network is not up)")
        gateway = str(net.v4_gateway or gateway_for(net.v4_subnet))
        res = ctx.docker.run_oneshot(
            helper_image("probe-musl"), ["python3", "-c", _METRICS_SCRIPT, gateway, str(port)],
            network=network, labels={MANAGED_LABEL: "true", PROBE_LABEL: "metrics-scrape"}, timeout=15,
        )  # fmt: skip
        out = None if res.timed_out else json.loads(res.stdout.strip().splitlines()[-1])
    except (DockerError, DockerUnavailable, ValueError, IndexError, KeyError):
        return CheckResult(cid, "ok", "the daemon scrape files are current (reachability not checked)")
    data = {"network": network, "port": port, "status": (out or {}).get("status")}
    if isinstance(out, dict) and out.get("status") in (200, 401):
        return CheckResult(cid, "ok", f"Prometheus's network reaches the daemon on tcp/{port}", data=data)
    return CheckResult(cid, "warn", f"{network} cannot reach the daemon on tcp/{port}: the cs-daemon target is down",
                       "a host firewall drops traffic from that bridge to the core gateway; allow it", data)  # fmt: skip


MAIL_PORTS = (25, 465, 993)
EDGE_APP = "traefik"


def check_privileged_ports(
    ctx: CheckContext,
    *,
    mail: bool = False,
    binds: Sequence[HostBind] = (),
    app_id: str | None = None,
) -> CheckResult:
    """``net.privileged_ports``: the edge ports, mail ports (when asked) and operator binds < 1024.

    The edge and mail ports belong to ``traefik``; operator ``binds`` belong to ``app_id``.
    A port held by its own app's containers is fine; anything else is a ``fail`` naming the holder.
    """
    cid = "net.privileged_ports"
    edge = ctx.settings.edge
    wanted = [(EDGE_APP, p) for p in (edge.http_port, edge.https_port)]
    if mail:
        wanted += [(EDGE_APP, p) for p in MAIL_PORTS]
    families = ("v4",) if ctx.settings.network.v6_mode == "off" else ("v4", "v6")
    todo = [(owner, HostBind("tcp", port, fam, WILDCARD[fam]))
            for owner, port in wanted for fam in families]  # fmt: skip
    todo += [(app_id or "", b) for b in binds if b.host_port < 1024]
    try:
        alloc = PortAllocator(ctx.db, ctx.docker, HostListenerProbe(ctx.host))
        snap = alloc.snapshot()
    except (DockerUnavailable, DockerError):
        return CheckResult(cid, "warn", "skipped: docker.daemon failed", data={"skipped": True})
    bad: list[str] = []
    for owner, bind in todo:
        for c in _conflicts_for(alloc, bind, owner, snap):
            if c not in bad:
                bad.append(c)
    data = {"checked": sorted({f"{b.host_port}/{b.proto}" for _, b in todo})}
    if bad:
        return CheckResult(cid, "fail", "; ".join(bad),
                           "stop the holder or move it to another port", data)  # fmt: skip
    return CheckResult(cid, "ok", "privileged host ports are free: " + ", ".join(data["checked"]),
                       data=data)  # fmt: skip


def _conflicts_for(alloc: PortAllocator, bind: HostBind, owner: str, snap: Any) -> list[str]:
    return [c.message.replace(" is held by", " held by").replace(" is published by", " held by")
            for c in alloc.check([bind], owner, snap)]  # fmt: skip


def _vpn_apps(ctx: CheckContext) -> list[str]:
    """Return the installed apps routed through a gluetun sidecar (empty when there is no database)."""
    if ctx.db is None:
        return []
    return [a for a in records.installed_apps(ctx.db) if vpn_enabled(ctx, a)]


def check_vpn_tun(ctx: CheckContext) -> CheckResult | None:
    """``vpn.tun``: ``/dev/net/tun`` exists on the host; only when an installed app routes through gluetun."""
    if not _vpn_apps(ctx):
        return None
    out = ctx.host.run(["test", "-c", "/dev/net/tun"])
    if out is not None and out[0] == 0:
        return CheckResult("vpn.tun", "ok", "/dev/net/tun is present")
    return CheckResult("vpn.tun", "fail", "/dev/net/tun is missing, so gluetun cannot start",
                       "load the tun module (modprobe tun) or enable TUN for the LXC/VM")  # fmt: skip


def check_vpn_namespace(ctx: CheckContext) -> CheckResult | None:
    """``vpn.namespace_stale``: a VPN app started before its gluetun holds a dead network namespace.

    A shared member created on a replaced ``cs-vpn-gluetun`` counts too, running or exited (``namespace_gone``):
    only a redeploy (a recreate) moves it, a restart cannot (ARCH 18, WP-82).
    """
    apps = _vpn_apps(ctx)
    if not apps:
        return None
    stale = [a for a in apps if namespace_stale(ctx, a) or namespace_gone(ctx, a)]
    if stale:
        first = stale[0]
        fix = f"Redeploy {first} (cs redeploy {first})"
        return CheckResult("vpn.namespace_stale", "warn",
                           f"{', '.join(stale)} still use a replaced gluetun's network",
                           fix, {"apps": stale})  # fmt: skip
    return CheckResult("vpn.namespace_stale", "ok", "VPN apps share their gluetun's current namespace")


def check_vpn_shared(ctx: CheckContext) -> CheckResult | None:
    """``vpn.shared``: while apps are on the shared VPN, ``cs-vpn-gluetun`` runs and is healthy (ADR-074)."""
    ids = [a for a in _vpn_apps(ctx) if on_shared(ctx, a)]
    if not ids:
        return None
    state = (ctx.docker.inspect_container(vpn.SHARED_CONTAINER) or {}).get("State") or {}
    health = (state.get("Health") or {}).get("Status")
    if state.get("Running") and health == "healthy":
        return CheckResult("vpn.shared", "ok", f"the shared VPN is up for {', '.join(ids)}")
    what = health or ("running" if state.get("Running") else "not running" if state else "missing")
    return CheckResult("vpn.shared", "fail", f"{vpn.SHARED_CONTAINER} is {what}, so {', '.join(ids)} have no network",
                       "Redeploy the shared VPN under Settings → Shared VPN (POST /api/vpn/redeploy) and read its log", {"apps": ids})  # fmt: skip


VPN_REDEPLOY = "Settings → Shared VPN (POST /api/vpn/redeploy)"


def check_vpn_pending(ctx: CheckContext) -> CheckResult | None:
    """``vpn.pending``: the saved shared-VPN settings are not the ones running (WP-180).

    A failed ``vpn.redeploy`` rolls the tunnel back to the previous settings and keeps the saved ones pending
    (WP-101); without this the operator has no lasting hint. None while no shared tunnel is deployed. Names
    setting paths only, never a value.
    """
    from stackhull.lifecycle import shared_vpn  # lazy: shared_vpn imports the lifecycle, which imports this

    if ctx.db is None or not shared_vpn.deployed(ctx):
        return None
    if not shared_vpn.pending(ctx):
        return CheckResult("vpn.pending", "ok", "the shared VPN runs its saved settings")
    have = shared_vpn.set_fields(ctx.secrets).__contains__ if ctx.secrets is not None else (lambda f: True)
    bad = sorted({p for p, _ in vpn.shared_problems(shared_vpn.group(ctx), have)})
    summary = ("the saved VPN settings are not running: the last VPN redeploy failed or has not run; "
               "the previous settings still run")
    fix = (f"Redeploy the shared VPN under {VPN_REDEPLOY} after correcting its settings, and read its job log; "
           "or put the previous settings back")
    if bad:
        summary += f"; the saved settings are refused ({', '.join(bad)})"
        fix = f"Correct {', '.join(bad)} under Settings → Shared VPN (PUT /api/vpn), then redeploy it ({VPN_REDEPLOY})"
    return CheckResult("vpn.pending", "warn", summary, fix, {"problems": bad})


def check_vpn_applied(ctx: CheckContext) -> CheckResult | None:
    """``vpn.applied``: no VPN-enabled app's main runs outside a tunnel (WP-149).

    Fails for a running main whose container has a plain network; warns for one a failed shared-VPN join
    left stopped (``vpn.join_failed_stopped``), which wants to run but is held off the network.
    """
    apps = _vpn_apps(ctx)
    if not apps:
        return None
    bad = [a for a in apps if tunnel_ok(ctx, a) is False]
    state = lambda a: (ctx.docker.inspect_container(f"cs-{a}") or {}).get("State") or {}  # noqa: E731
    leaking = [a for a in bad if state(a).get("Running")]
    if leaking:
        return CheckResult("vpn.applied", "fail", f"{', '.join(leaking)} run outside the VPN tunnel (direct network)",
                           f"Redeploy {leaking[0]} (cs redeploy {leaking[0]})", {"apps": leaking})  # fmt: skip
    held = [a for a in bad if records.wants_running(ctx.db, a)
            and activity.list_recent(ctx.db, 1, action="vpn.join_failed_stopped", target=a)]  # fmt: skip
    if held:
        return CheckResult("vpn.applied", "warn", f"{', '.join(held)} stay stopped: the VPN join failed",
                           f"Start {held[0]} (cs start {held[0]}) to recreate it on the VPN", {"apps": held})  # fmt: skip
    return CheckResult("vpn.applied", "ok", "VPN apps run inside their tunnel")


def check_vpn_trust_zone(ctx: CheckContext) -> CheckResult | None:
    """``vpn.trust_zone``: members of the shared tunnel on different stack networks share one namespace (WP-288).

    Rule-only (no Docker call). Warns when members span more than one stack id or their nets differ: anything on
    a joined network reaches the members' filtered ports only (WP-294); the members reach each other on localhost.
    """
    from stackhull.apps import stacknet
    from stackhull.lifecycle import shared_vpn, stack_net  # circular import

    if ctx.db is None or ctx.registry is None:
        return None
    ids = shared_vpn.members(ctx)
    if not ids:
        return None
    apps = {a: ctx.registry.get(a) for a in ids}
    stacks = {a: stacknet.stack_of(m) for a, m in apps.items()}
    nets = {a: stack_net.vpn_nets(ctx, m) for a, m in apps.items()}
    if len(set(stacks.values())) <= 1 and len(set(nets.values())) <= 1:
        return CheckResult("vpn.trust_zone", "ok", "the shared VPN's members sit in one trust zone")
    return CheckResult("vpn.trust_zone", "warn",
                       f"{', '.join(sorted(ids))} share one network namespace across stacks: the members can reach each "
                       f"other (localhost); other apps reach only the filtered ports (vpn.port_filter)",
                       "Acceptable by design: members share one namespace, and splitting the tunnel per stack is "
                       "not possible", {"apps": sorted(ids), "stacks": sorted(set(stacks.values()))})  # fmt: skip


def _live_subnets(ctx: CheckContext, name: str) -> tuple[str | None, str | None] | None:
    """Return the network's actual normalised ``(v4, v6)`` subnets, or None when the daemon cannot describe it (S2).

    ``docker network inspect``'s ``IPAM.Config`` holds one entry per family; a v6-only network has no v4 entry.
    """
    from stackhull.render import port_filter as pf  # circular import

    try:
        net = ctx.docker.network_inspect(name)
    except (DockerUnavailable, DockerError):
        return None
    if not net:
        return None
    v4 = v6 = None
    for cfg in (net.get("IPAM") or {}).get("Config") or []:
        sub = (cfg or {}).get("Subnet") or ""
        if not sub:
            continue
        if ":" in sub:
            v6 = v6 or pf.norm_subnet(sub)
        else:
            v4 = v4 or pf.norm_subnet(sub)
    return v4, v6


def check_vpn_port_filter(ctx: CheckContext) -> CheckResult | None:
    """``vpn.port_filter``: the running ``cs-vpn-gluetun`` enforces its port filter (WP-294, report-only).

    The file is mounted read-only at ``/iptables/post-rules.txt`` and its lines are live in the container's
    ``iptables``/``ip6tables`` INPUT chain (WP-294 review S1: no custom chain, so the rules are checked where they
    are inserted). A member port missing from the live filter of one of its networks FAILs (the member would be
    unreachable through the tunnel); a network with members but no live rule at all -- or an allowed-port ACCEPT without its DROP,
    which leaves that whole subnet open -- FAILs too: the filter is not enforced, and calling that a warning hid a
    real exposure (review S1/N2). A live rule still using the pre-review ``-j RETURN`` verdict is not an
    allowed-port rule: in the built-in INPUT chain it applies gluetun's DROP policy and breaks every member
    (review B1), so the check reports it as missing. A network gluetun is attached to but the filter does not cover
    (a member's sidecar network whose subnets were never stored) also FAILs (review B1); so does a filter whose
    subnet is not the network's actual subnet (a recreated network moved: the filter would open the old subnet and
    leave the new one wide open, review S2). Members with no known subnet at all FAIL rather than skip (review N3);
    a network with only IPv6 subnets while the filter carries no IPv6 rules WARNs (it cannot be filtered, but the
    tunnel's IPv6 is off). A missing mount WARNs. The check runs only while the tunnel is healthy (review S1),
    because a starting gluetun has not applied the file yet. Reads only (``docker inspect``, ``docker network
    inspect`` and ``iptables -S`` through ``docker exec``); a daemon that cannot answer is not a finding.
    """
    from stackhull.lifecycle import shared_vpn  # circular import
    from stackhull.render import port_filter as pf

    if ctx.db is None or ctx.registry is None:
        return None
    installed = set(records.installed_apps(ctx.db))
    ids = [a for a in shared_vpn.deployed(ctx) if a in installed]
    if not ids:
        return None
    try:  # review N3: a transient daemon error is vpn.shared's finding, never this check's crash
        info = ctx.docker.inspect_container(vpn.SHARED_CONTAINER)
    except (DockerUnavailable, DockerError):
        return None
    state = (info or {}).get("State") or {}
    if not (state.get("Running") and (state.get("Health") or {}).get("Status") == "healthy"):
        return None  # S1: vpn.shared reports a tunnel that is not up and healthy; its startup rules are not a finding
    try:
        want = shared_vpn.port_filter(ctx, [shared_vpn._member(ctx, a) for a in ids])
    except Exception:  # a render problem is vpn.pending's to report
        return None
    restart = f"Restart the tunnel: redeploy it under {VPN_REDEPLOY} (the filter is read when gluetun starts)"
    if not want:  # N3: members exist, so an empty filter means no joined subnet is known: nothing is filtered
        return CheckResult("vpn.port_filter", "fail",
                           f"no joined network of {', '.join(ids)} has a known subnet, so "
                           f"{vpn.SHARED_CONTAINER} filters nothing", restart, {"missing": "subnets"})  # fmt: skip
    mounts = [m for m in (info or {}).get("Mounts") or [] if m.get("Destination") == pf.MOUNT]
    if not mounts or any(m.get("RW") for m in mounts):
        return CheckResult("vpn.port_filter", "warn",
                           f"{vpn.SHARED_CONTAINER} has no read-only {pf.MOUNT}: its port filter is not applied",
                           restart, {"missing": "mount"})  # fmt: skip
    live: dict[str, dict[str, tuple[set[int] | None, bool]]] = {}
    for cmd in ["iptables"] + (["ip6tables"] if any(n.v6 for n in want) else []):
        try:
            res = ctx.docker.exec(vpn.SHARED_CONTAINER, [cmd, "-S", "INPUT"])
        except (DockerUnavailable, DockerError):
            return None
        if res.exit_code != 0:
            return CheckResult("vpn.port_filter", "fail",
                               f"the live firewall of {vpn.SHARED_CONTAINER} cannot be read: {cmd} -S INPUT failed",
                               f"Read the tunnel's log ({cmd}) and restart it under {VPN_REDEPLOY}", {"missing": cmd})  # fmt: skip
        live[cmd] = pf.live_rules(res.stdout)
    gaps, short = [], []
    for cmd, pick in (("iptables", lambda n: n.v4), ("ip6tables", lambda n: n.v6)):
        for n in (n for n in want if pick(n)):
            ports, drop = live[cmd].get(pf.norm_subnet(str(pick(n))), (None, False))
            if ports is None and not drop:
                gaps.append(f"{cmd}: {n.name} has no rule (the filter was not applied there)")
                continue
            if not drop:  # an ACCEPT without the subnet DROP lets every other port through: the exposure this check exists for
                gaps.append(f"{cmd}: {n.name} is not dropped after its allowed ports")
            if n.ports and ports is None:
                gaps.append(f"{cmd}: {n.name} has no allowed-port rule")
            elif lack := sorted(n.ports - (ports or set())):
                short.append(f"{n.name} ({cmd}): port {', '.join(map(str, lack))}")
    attached = set((((info or {}).get("NetworkSettings") or {}).get("Networks")) or ())
    by_name = {n.name: n for n in want}
    notes: list[str] = []
    for name in sorted(attached - set(by_name)):
        # B1: gluetun joined it, so its own ACCEPT for that subnet is the only rule there. S2: a network with only
        # IPv6 subnets while the filter carries no IPv6 rules cannot be filtered at all -- flag it, do not pretend
        # it is a missing entry (an IPv4-only tunnel disables IPv6 inside the namespace).
        subs = _live_subnets(ctx, name)
        if subs and not subs[0] and subs[1] and not any(n.v6 for n in want):
            notes.append(f"{name} has only IPv6 subnets and the filter has no IPv6 rules")
        else:
            gaps.append(f"no filter for {name} (a member's sidecar network without stored subnets?)")
    for name in sorted(attached & set(by_name)):
        # S2: compare the subnets the network ACTUALLY has, not just its name: a recreated stack or sidecar network
        # can move to a new subnet, and the filter would then open the old one while the new one stays wide open.
        subs = _live_subnets(ctx, name)
        if subs is None:
            continue  # the daemon could not describe it: vpn.shared's finding, not drift we can prove
        want_net = by_name[name]
        if want_net.v4 and subs[0] and pf.norm_subnet(want_net.v4) != subs[0]:
            gaps.append(f"{name}: the filter uses {want_net.v4} but the network is {subs[0]}")
        if want_net.v6 and pf.norm_subnet(want_net.v6) != subs[1]:
            gaps.append(f"{name}: the filter uses {want_net.v6} but the network is {subs[1] or 'IPv4-only'}")
        # S2: a family the network GAINED (a v4-only stack net recreated dual-stack) has no rule at all in the
        # filter, so that whole subnet is wide open even though every rule the filter carries still matches.
        if subs[0] and not want_net.v4:
            gaps.append(f"{name}: the network has {subs[0]} but the filter has no IPv4 rule")
        if subs[1] and not want_net.v6:
            gaps.append(f"{name}: the network has {subs[1]} but the filter has no IPv6 rule")
    if short:
        return CheckResult("vpn.port_filter", "fail",
                           "members would be unreachable through the tunnel: the live filter lacks " + "; ".join(short),
                           restart, {"ports": short})  # fmt: skip
    if gaps:
        return CheckResult("vpn.port_filter", "fail",
                           f"{vpn.SHARED_CONTAINER} does not enforce its port filter: " + "; ".join(gaps),
                           restart, {"missing": gaps})  # fmt: skip
    if notes:
        return CheckResult("vpn.port_filter", "warn", "; ".join(notes) + " (not filtered)",
                           f"Disable IPv6 on that network, or enable IPv6 on the tunnel and redeploy it under {VPN_REDEPLOY}", {"notes": notes})  # fmt: skip
    return CheckResult("vpn.port_filter", "ok",
                       f"only the members' ports are open on {', '.join(n.name for n in want)}")


def check_vpn_egress(ctx: CheckContext) -> CheckResult | None:
    """``vpn.egress``: the cheap leak checks (applied, route, dns, sidecar routes) pass for every VPN app (WP-152).

    The bypass connects (main's and the sidecars') and the public-IP read take time and run in ``cs vpn verify``
    only. An app still on its old per-app tunnel (``vpn.pending_join``) is checked in that tunnel's namespace,
    IPv4 route only: its old tunnel's IPv6 settings are not known (the route row is a skip).
    """
    apps = vpn_verify.vpn_apps(ctx)
    if not apps:
        return None
    rows = vpn_verify.verify(ctx, checks=vpn_verify.CHEAP, strict=False, host=ctx.host)
    bad = [r for r in rows if r.status == "fail"]
    if bad:
        first = bad[0]
        return CheckResult("vpn.egress", "fail", "; ".join(f"{r.app}: {r.check}: {r.reason}" for r in bad),
                           f"Redeploy {first.app} (cs redeploy {first.app}), then run cs vpn verify",
                           {"apps": sorted({r.app for r in bad})})  # fmt: skip
    if not any(r.status == "ok" for r in rows):
        return None  # nothing could be checked here (stopped, or no nsenter)
    return CheckResult("vpn.egress", "ok", f"{', '.join(apps)}: traffic leaves through the tunnel (cs vpn verify probes more)")


def check_vpn_listeners(ctx: CheckContext) -> CheckResult | None:
    """``vpn.listeners``: no two shared-VPN members hold one port in the namespace, declared or not (WP-144, R66).

    Read from ``/proc`` (root, Linux); nothing to report when it cannot be read.
    """
    ids = [a for a in _vpn_apps(ctx) if on_shared(ctx, a)]
    found = vpn_listeners.doctor(ctx, ids) if ids else None
    if found is None:
        return None
    if not found:
        return CheckResult("vpn.listeners", "ok", f"no two apps on the shared VPN listen on one port ({', '.join(ids)})")
    return CheckResult("vpn.listeners", "warn", "listener clash on the shared VPN: " + "; ".join(found),
                       "One namespace has one set of ports (127.0.0.1 too): use the app's alternate port "
                       "(vpn_shared.ports) or turn one app's VPN off, then redeploy it",
                       {"clashes": found})  # fmt: skip


def check_vpn_legacy_own(ctx: CheckContext) -> CheckResult | None:
    """``vpn.legacy_own``: apps that still keep settings or credentials of the removed own tunnel (D22, WP-159).

    App names only: never a setting or a credential value (credentials are existence checks).
    """
    if ctx.db is None:
        return None
    found = []
    for a in records.installed_apps(ctx.db):
        app = records.get_app(ctx.db, a)
        group = (app.options.get("vpn") if app else None) or {}
        if a != vpn.SHARED_ID and ((isinstance(group, dict) and vpn.LEGACY_KEY in group)
                                   or (ctx.secrets is not None and vpn.set_fields(ctx.secrets, a))):
            found.append(a)
    if not found:
        return None
    return CheckResult("vpn.legacy_own", "warn",
                       f"settings of the removed per-app VPN tunnel are still kept for: {', '.join(found)}",
                       "The per-app tunnel is gone: these apps use the shared VPN. Set it up under Settings → Shared VPN, "
                       "then redeploy them. The old settings (options.vpn.legacy_own) and the <app>.vpn_* credentials "
                       "are kept and unused; to delete both for one app, send PUT /api/apps/<app>/options with "
                       '{"vpn": {"legacy_own": null}}', {"apps": found})  # fmt: skip


def check_vpn_pending_join(ctx: CheckContext) -> CheckResult | None:
    """``vpn.pending_join``: apps set to use the shared VPN that have not joined it yet (D22, REV-614).

    An upgraded per-app-tunnel app stays on its old own tunnel until its redeploy joins it; its start, restore
    and secret rotation are refused until then. App names only, never a setting or a credential value.
    """
    if ctx.db is None:
        return None
    found = [a for a in records.installed_apps(ctx.db) if pending_join(ctx, a)]
    if not found:
        return None
    try:
        old = [a for a in found if ctx.docker is not None and on_old_gluetun(ctx, a)]
    except (DockerError, DockerUnavailable):
        old = []
    summary = f"not on the shared VPN yet: {', '.join(found)}"
    if old:  # WP-166: name them; vpn.ipv6 reads the shared tunnel only, so their old tunnel's IPv6 is not checked
        summary += f"; still on their old per-app tunnel: {', '.join(old)}"
    return CheckResult("vpn.pending_join", "warn", summary,
                       "Redeploy them to join the shared VPN (cs redeploy <app>); set it up under Settings → Shared VPN "
                       "first. Until then an app on its old per-app tunnel keeps running in it, and its start, "
                       "restore and secret rotation are refused. In its old tunnel vpn.egress checks only its "
                       "IPv4 route, DNS and sidecar routes, not IPv6; vpn.ipv6 checks the shared tunnel only",
                       {"apps": found, "on_old_tunnel": old})  # fmt: skip


def _legacy_link_networks(ctx: CheckContext) -> CheckResult | None:
    """Check ``cs-observe`` as the 1.6.1 link network, the branch of ``net.stack_networks`` before any stack row exists.

    Used while the host has no ``stack_networks`` row (ADR-093); its messages are the 1.6.1 ones, under the new id.

    Fails for a network an installed member needs that is missing, a same-name network Stackhull did not make, a
    container attached that is no member's main, a member's main not on it, and the isolation drift: a main the
    render keeps off the Stackhull network (``on_default_network: false`` at exposure ``internal``) that is on it. Warns
    for a Stackhull-made link network no installed app uses and for one with IPv6 on. Names only, never an address.

    A problem that belongs to a member pending a redeploy (``options.has_pending``: it still runs what an older Stackhull
    rendered, so the network is missing or the member is not on it) is a warn, "not redeployed since the update",
    not a fail: a Stackhull update never redeploys an app (ADR-051), and the redeploy is the fix (D49). A missing network
    is a warn only while every member is pending; the problem of a member that is not pending stays a fail, and so
    does every other problem of a pending one (``link_net.awaits_redeploy``): the isolation drift above, an
    unmanaged same-name network, a sidecar off the Stackhull network.
    """
    if ctx.db is None or ctx.registry is None or ctx.docker is None:
        return None
    from stackhull.lifecycle import options  # options imports this module

    installed = set(records.installed_apps(ctx.db))
    late: dict[str, bool] = {}

    def pending(m: Any) -> bool:
        if m.id not in late:
            late[m.id] = options.has_pending(ctx, m)
        return late[m.id]

    fails: list[tuple[str, str]] = []  # (why, fix)
    warns: list[tuple[str, str]] = []
    carried: list[str] = []
    try:
        for n in linknet.NAMES:
            name = linknet.docker_name(n)
            members = [m for m in linknet.members(ctx.registry, n) if m.id in installed]
            net = ctx.docker.network_inspect(name)
            if not members:
                if net is not None and linknet.is_ours(net, n):
                    warns.append((f"{name} is left over: no installed app uses it", f"docker network rm {name}"))
                continue
            first = members[0].id
            if net is None:
                need = f"{name} is missing ({', '.join(m.id for m in members)} need it)"
                if all(pending(m) for m in members):  # their redeploy makes it (D49)
                    warns.append((f"{need}: not redeployed since the update",
                                  f"Redeploy {', '.join(m.id for m in members)} (cs redeploy <app>)"))  # fmt: skip
                else:
                    fails.append((need, f"Redeploy {first} (cs redeploy {first})"))
                continue
            if not linknet.is_ours(net, n):
                fails.append((f"a network named {name} exists and is not managed",
                              f"Remove or rename {name}, then redeploy {first} (cs redeploy {first})"))  # fmt: skip
                continue
            if extra := link_net.attached_unexpected(ctx, n):
                fails.append((f"{name} carries containers that are no member's: {', '.join(extra)}",
                              f"Disconnect them: docker network disconnect {name} <container>"))  # fmt: skip
            for m in members:
                app = records.get_app(ctx.db, m.id)
                for why in link_net.problems(ctx, m, (app.exposure if app else None) or "internal"):
                    fix = f"Redeploy {m.id} (cs redeploy {m.id})"
                    if link_net.awaits_redeploy(why) and pending(m):  # never the isolation drift (ADR-093)
                        warns.append((f"{m.id} not redeployed since the update: {why}", fix))
                    else:
                        fails.append((why, fix))
            if net.get("EnableIPv6"):
                warns.append((f"{name} has IPv6 on (Stackhull creates it IPv4 only)",
                              f"Remove the members, then docker network rm {name}; a redeploy recreates it"))  # fmt: skip
            on = sorted(str(c.get("Name") or cid) for cid, c in (net.get("Containers") or {}).items())
            carried.append(f"{name} carries only {', '.join(on) or 'no running container'}")
    except (DockerError, DockerUnavailable):
        return None
    if fails:
        return CheckResult("net.stack_networks", "fail", "; ".join(w for w, _ in fails), fails[0][1])
    if warns:
        return CheckResult("net.stack_networks", "warn", "; ".join(w for w, _ in warns), warns[0][1])
    if not carried:
        return None
    return CheckResult("net.stack_networks", "ok", "; ".join(carried))


def _manifest_map(ctx: CheckContext, ids: Sequence[str]) -> dict[str, Any]:
    """Return ``{app id: manifest}`` for the ids the registry knows (a removed catalog entry is left out)."""
    out: dict[str, Any] = {}
    for a in ids:
        try:
            out[a] = ctx.registry.get(a)
        except Exception:  # noqa: S112 - an unknown app is the registry check's to report
            continue
    return out


def _owner(who: str, ids: Sequence[str]) -> str | None:
    """Return the installed app a container name (``cs-<id>`` / ``cs-<id>-<key>``) belongs to, longest id first."""
    hits = [a for a in ids if who == f"cs-{a}" or who.startswith(f"cs-{a}-")]
    return max(hits, key=len) if hits else None


def _nets_of(info: dict[str, Any] | None) -> dict[str, Any]:
    return dict(((info or {}).get("NetworkSettings") or {}).get("Networks") or {})


def _ipam_warnings(ctx: CheckContext) -> list[tuple[str, str]]:
    """WP-320: stored subnets that overlap each other, or sit inside ``network.ipam_exclude``; owners and CIDRs only.

    A network that exists is never moved (that recreates every member), so these are warnings, not fails.
    """
    from stackhull.net import ipam

    stored = ipam.stored_subnets(ctx, ctx.db.connection())
    out: list[tuple[str, str]] = []
    for i, (a, na) in enumerate(stored):
        for b, nb in stored[i + 1:]:
            if a != b and na.version == nb.version and na.overlaps(nb):
                out.append((f"{a} ({na}) overlaps {b} ({nb})",
                            "Stackhull never moves a live network: stop the apps on one of them, remove it and redeploy them"))
        for ex in ipam.exclusions(ctx):
            if not a.startswith("extra ") and na.version == ex.version and na.overlaps(ex):  # an extra is chosen on purpose
                out.append((f"{a} ({na}) is inside network.ipam_exclude ({ex})",
                            "Keep it, or move it: the exclusion only steers new picks"))
    return out


def check_stack_networks(ctx: CheckContext) -> CheckResult | None:
    """``net.stack_networks``: every ``cs-<stack>`` network exists, is Stackhull's, matches its row and holds only its own (D50).

    With no ``stack_networks`` row (a host before the migration) this is the 1.6.1 link-network check for
    ``cs-observe``, unchanged. With rows, each network is checked for: existence (a warn, "not redeployed since the
    update", while every app that needs it is pending, D49), Stackhull's labels, the stored subnet/IPv6 (never recreated
    while apps are attached: the fix says so), its members' presence (a shared-VPN member by its alias on
    ``cs-vpn-gluetun``'s endpoint), and isolation drift: a container that is neither a member, a linked consumer's
    main (a link joins main only, WP-309), Traefik nor gluetun is a fail; a linked consumer's sidecar there (a
    1.7.1 join the next ``net.stack_reconcile`` removes) is a warn. After the migration (phase ``done``) an app still
    on the core network is a fail, and a stored static address that is not the live one is a warn. Read-only. It names
    owners and, for the stored-subnet overlap, exclusion and gateway/driver warnings, the CIDRs involved; never a
    live container address.
    """
    if ctx.db is None or ctx.registry is None or ctx.docker is None:
        return None
    from stackhull.apps import stacknet
    from stackhull.lifecycle import net_grants, options, shared_vpn, stack_net  # circular import
    from stackhull.lifecycle.edge import TRAEFIK
    from stackhull.lifecycle.health import container_name

    srows = stack_net.rows(ctx.db.connection())
    if not srows:
        return _legacy_link_networks(ctx)
    installed = records.installed_apps(ctx.db)
    apps = _manifest_map(ctx, installed)
    # A timed grant makes its tool a legitimate visitor of the granted network (WP-297); net.grants reports them,
    # including an expired one still joined, so the generic extra-member fail stays quiet for it.
    granted: dict[str, set[str]] = {}
    for g in net_grants.rows(ctx.db):
        if (tm := apps.get(g["tool"])) is not None:
            granted.setdefault(str(g["network"]), set()).update(
                container_name(g["tool"], k) for k in tm.all_containers)  # fmt: skip
    phase = stack_net.phase(ctx.db)
    core = str(ctx.settings.network.name)
    vpn_ids = {a for a in apps if shared_vpn.is_member(ctx, a)}
    states = {s["app_id"]: s for s in stack_net.app_states(ctx.db)}
    homes = {a: stack_net.home(ctx.db, m, core) for a, m in apps.items()}
    desired = {a: stack_net._desired(ctx, m) for a, m in apps.items()}  # the reader the runtime uses
    linked = {a: stack_net._provider_nets(ctx, m) for a, m in apps.items()}  # the link joins alone
    vnets = {a: set(stack_net.vpn_nets(ctx, apps[a])) for a in vpn_ids}
    xnets = {a: stack_net.extra_nets_by_container(ctx, m) for a, m in apps.items() if a not in vpn_ids}  # WP-295
    exposure = {a: ((r.exposure if (r := records.get_app(ctx.db, a)) else None) or "internal") for a in apps}
    late: dict[str, bool] = {}

    def pending(a: str) -> bool:
        if a not in late:
            late[a] = options.has_pending(ctx, apps[a])
        return late[a]

    fails: list[tuple[str, str]] = []  # (why, fix)
    warns: list[tuple[str, str]] = []
    carried: list[str] = []

    def report(a: str, why: str, fix: str) -> None:
        if phase != "done" and pending(a):  # it still runs what an older Stackhull rendered; its redeploy is the fix (D49)
            warns.append((f"{a} not redeployed since the update: {why}", fix))
        else:
            fails.append((why, fix))

    try:
        for row in srows:
            stack, name = row["stack"], row["network"]
            need: dict[str, set[str]] = {}  # app -> the containers that must be on the network
            allowed: set[str] = set()
            stray: dict[str, str] = {}  # a linked consumer's sidecar -> its app: a 1.7.1 link join (WP-309)
            for a, m in apps.items():
                on_home, joins = homes[a] == name, name in desired[a]
                if name in linked[a] and not on_home:  # reapply disconnects these; not an isolation breach
                    stray.update({container_name(a, k): a for k in m.all_containers if k != stack_net.LINK_CONTAINER})
                for n in linknet.declared(m):  # a link-network member (ADR-093): cs-observe's exporters, VPN or not
                    if linknet.docker_name(n) == name:
                        link = {container_name(a, k) for k, s in m.all_containers.items()
                                if n in s.link_networks and not s.network_mode}  # fmt: skip
                        need.setdefault(a, set()).update(link)
                        allowed.update(link)
                if a in vpn_ids:  # main is gluetun's endpoint (home and providers' homes); its sidecars stay home
                    if name in vnets[a]:
                        need.setdefault(a, set())
                    if on_home:  # a provider's net is main's (via gluetun) only: a sidecar there is drift (WP-309)
                        allowed.update(container_name(a, k) for k in m.all_containers if k != "main")
                    continue
                for k, xs in xnets[a].items():  # an ``extra_hosts`` app target's net: joined in compose, so expected (WP-295)
                    if name in xs:
                        need.setdefault(a, set()).add(container_name(a, k))
                        allowed.add(container_name(a, k))
                keys = {k for k, s in m.all_containers.items() if not s.network_mode and linknet.on_cs(m, k, exposure[a])}
                if on_home:
                    need.setdefault(a, set()).update(container_name(a, k) for k in keys)
                    allowed.update(container_name(a, k) for k in keys)
                elif joins and stack_net.LINK_CONTAINER in keys:  # a link joins main only (WP-309); grants: ``granted``
                    allowed.add(container_name(a, stack_net.LINK_CONTAINER))
            if phase in stack_net.EDGE_PHASES:
                tm = apps.get(TRAEFIK)
                allowed.update(container_name(TRAEFIK, k) for k in (tm.all_containers if tm else ("main",)))
            if vnets and any(name in n for n in vnets.values()):
                allowed.add(vpn.SHARED_CONTAINER)
            net = ctx.docker.network_inspect(name)
            if net is None:
                if not need:
                    continue
                who = sorted(need)
                text = f"{name} is missing ({', '.join(who)} need it)"
                if phase != "done" and all(pending(a) for a in who):
                    warns.append((f"{text}: not redeployed since the update", f"Redeploy {', '.join(who)} (cs redeploy <app>)"))
                else:
                    fails.append((text, f"Redeploy {who[0]} (cs redeploy {who[0]})"))
                continue
            first = sorted(need)[0] if need else None
            redo = f"cs redeploy {first}" if first else "cs redeploy <app>"
            if not stacknet.is_ours(net, stack):
                fails.append((f"a network named {name} exists and is not managed",
                              f"Remove or rename {name}, then redeploy ({redo})"))  # fmt: skip
                continue
            if drift := stack_net.differs(net, row):
                fails.append((f"{name} differs from its stored settings ({', '.join(drift)})",
                              f"Stackhull never recreates a network while apps are attached: stop its apps, docker network rm {name}, "
                              f"then redeploy them ({redo})"))  # fmt: skip
            if more := [d for d in stack_net.differs(net, row, strict=True) if d not in drift]:
                warns.append((f"{name} differs from its stored row ({', '.join(more)})",
                              f"Kept while its apps use it; to apply the stored row: stop its apps, docker network rm {name}, "
                              f"then redeploy them ({redo})"))  # fmt: skip
            for a in sorted(need):
                if a in vpn_ids and name in vnets[a]:  # its main is gluetun's endpoint here: look for its alias
                    gl = ctx.docker.inspect_container(vpn.SHARED_CONTAINER)
                    if gl is not None and a not in (_nets_of(gl).get(name) or {}).get("Aliases", []):
                        report(a, f"{a} is not on {name}: {vpn.SHARED_CONTAINER} has no {a} alias there",
                               f"Redeploy {a} (cs redeploy {a})")  # fmt: skip
                for who in sorted(need[a]):
                    info = ctx.docker.inspect_container(who)
                    if info is not None and name not in _nets_of(info):
                        report(a, f"{who} is not on {name}", f"Redeploy {a} (cs redeploy {a})")
            attached = sorted(str(c.get("Name") or cid) for cid, c in (net.get("Containers") or {}).items())
            for who in sorted(set(attached) - allowed - granted.get(name, set())):
                if who in stray:
                    warns.append((f"{name} carries {who} ({stray[who]}): a link joins {stray[who]}'s main only, so "
                                  "this sidecar join is left over",
                                  f"removed by the next reconcile; or cs redeploy {stray[who]}"))  # fmt: skip
                    continue
                owner = _owner(who, installed)
                fixes = f"docker network disconnect {name} {who}" + (f", or cs redeploy {owner}" if owner else "")
                fails.append((f"{name} carries {who}{f' ({owner})' if owner else ''}, which is neither a member of "
                              f"{stack!r} nor a linked consumer", fixes))  # fmt: skip
            if attached or need:  # an empty stack network is the normal case: nothing to say about it
                carried.append(f"{name} carries only {', '.join(attached) or 'no running container'}")
        if phase == "done":
            on_core = []
            for a, m in apps.items():
                st = states.get(a)
                # a core join is a leftover unless a link or (WP-295) an ``extra_hosts`` target on core declares it
                if (a in vpn_ids or stacknet.stack_of(m) == stacknet.CORE or (st and st["status"] in ("rolled_back", "failed"))
                        or stack_net.app_network(ctx.db, m) is None or core in desired[a]
                        or core in xnets.get(a, {}).get("main", ())):  # fmt: skip
                    continue
                if core in _nets_of(ctx.docker.inspect_container(container_name(a, "main"))):
                    on_core.append(a)
            if on_core:
                fails.append((f"{', '.join(on_core)} still on {core} although the stack-network migration is done",
                              f"Redeploy them (cs redeploy {on_core[0]}) or run the migration again (cs net segment)"))  # fmt: skip
        names = {r["network"] for r in srows}
        for r in ctx.db.connection().execute("SELECT app_id, container, network, family, address FROM addresses "
                                             "ORDER BY app_id, network, container, family"):  # fmt: skip
            if r["app_id"] not in apps or r["network"] not in names:
                continue
            ent = _nets_of(ctx.docker.inspect_container(container_name(r["app_id"], r["container"]))).get(r["network"])
            live = (ent or {}).get("IPAddress" if r["family"] == "v4" else "GlobalIPv6Address") or ""
            if not live:
                continue
            try:
                same = ipaddress.ip_address(live) == ipaddress.ip_address(r["address"])
            except ValueError:
                same = False
            if not same:
                warns.append((f"{r['app_id']}: the stored static {r['family']} address is not the live one on {r['network']}",
                              f"Redeploy {r['app_id']} (cs redeploy {r['app_id']}) to apply the stored address"))  # fmt: skip
    except (DockerError, DockerUnavailable):
        return None
    warns += _ipam_warnings(ctx)
    data = {"networks": [r["network"] for r in srows], "phase": phase}
    if fails:
        return CheckResult("net.stack_networks", "fail", "; ".join(w for w, _ in fails), fails[0][1], data)
    if warns:
        return CheckResult("net.stack_networks", "warn", "; ".join(w for w, _ in warns), warns[0][1], data)
    if not carried:
        return None
    return CheckResult("net.stack_networks", "ok", "; ".join(carried), data=data)


def check_segmentation(ctx: CheckContext) -> CheckResult | None:
    """``net.segmentation``: where the stack-network migration stands, and which apps' move failed (D50).

    Silent once the phase is ``done`` with no failed app. A failed app is a fail naming it and its stored error
    (human text the job wrote, never a credential); every other state short of done is a warn.
    """
    if ctx.db is None:
        return None
    from stackhull.apps import stacknet
    from stackhull.lifecycle import stack_net  # circular import

    phase = stack_net.phase(ctx.db)
    installed = records.installed_apps(ctx.db)
    apps = _manifest_map(ctx, installed) if ctx.registry is not None else {}
    scope = [a for a in installed if a not in apps or stacknet.stack_of(apps[a]) != stacknet.CORE]
    states = {s["app_id"]: s for s in stack_net.app_states(ctx.db) if s["app_id"] in installed}
    redo = "Re-run the migration job (cs net segment); it retries the apps that failed"
    failed = sorted(a for a, s in states.items() if s["status"] == "failed")
    data = {"phase": phase, "failed": failed}
    if phase == "reverting":  # WP-292: a rollback's revert stopped midway; a retry resumes it
        return CheckResult("net.segmentation", "fail",
                           "a rollback started reverting the stack networks and did not finish",
                           "Run `cs self-update --rollback` again; it resumes the revert", data)  # fmt: skip
    if phase == "reverted":  # the revert finished, the rollback itself did not
        return CheckResult("net.segmentation", "warn",
                           "the stack networks were reverted for a rollback that did not complete",
                           "Finish the rollback (cs self-update --rollback), or run `cs net segment` to migrate again",
                           data)  # fmt: skip
    if failed:
        why = "; ".join(f"{a} ({states[a].get('last_error') or 'no error recorded'})" for a in failed)
        return CheckResult("net.segmentation", "fail", f"the move to its stack network failed for {why}", redo, data)
    if phase == "done":
        return None
    if phase == "pending":
        if not scope:
            return None
        from stackhull.lifecycle import segment  # the migration imports this module's kin

        try:  # name the permanent reason the schedule will never retry (B2): startup/schedule leave it here
            why = segment.blocked(ctx) if ctx.docker is not None else None
        except Exception:  # a doctor check never fails on a probe
            why = None
        more = f"; it cannot run: {why}" if why else ""
        return CheckResult("net.segmentation", "warn",
                           f"the stack-network migration has not run: {len(scope)} installed apps share the core "
                           f"network{more}",
                           "Run the migration job (cs net segment)", data)  # fmt: skip
    if phase == "running":
        moved = sum(1 for a in scope if (states.get(a) or {}).get("status") == "segmented")
        return CheckResult("net.segmentation", "warn", f"the stack-network migration is running: {moved}/{len(scope)} apps segmented",
                           "Wait for the job to finish, then check again", data)  # fmt: skip
    if phase == "partial":
        left = sorted(a for a, s in states.items() if s["status"] in ("pending", "rolled_back"))
        return CheckResult("net.segmentation", "warn",
                           f"the stack-network migration is partial: {', '.join(left) or 'some apps'} not moved",
                           redo, {**data, "apps": left})  # fmt: skip
    return CheckResult("net.segmentation", "warn", f"the stack-network migration is in phase {phase!r}, which this check does not know",
                       "Check the migration job with cs net segment", data)  # fmt: skip


def check_vpn_sidecars(ctx: CheckContext) -> CheckResult | None:
    """``vpn.sidecars``: every installed app's sidecars sit on the network of its VPN state (ADR-079, WP-178).

    A shared-VPN member's sidecars are on ``cs-<app>-vpn`` and not on the default network; any other app's are on
    the default network. Fails for a sidecar on the wrong one. Warns for a ``cs-<app>-vpn`` whose app is not on the
    shared VPN (a leftover of a leave, or of a join that was rolled back while its VPN option stays on) and for a
    member's one whose settings differ from what Stackhull creates. Names only, never an address. Nothing repairs this on
    its own: the boot check recreates main containers only.
    """
    if ctx.db is None or ctx.registry is None or ctx.docker is None:
        return None
    installed = set(records.installed_apps(ctx.db))
    apps = [m for m in ctx.registry.all() if m.vpn_sidecars and (m.id in installed or "vpn" in m.capabilities)]
    wrong: list[tuple[str, str]] = []
    left: list[tuple[str, str, str]] = []  # (app, what, why: "join" / "leave" / "drift")
    try:
        for m in apps:
            member = m.id in installed and on_shared(ctx, m.id)
            if m.id in installed:
                wrong += [(m.id, f"{container_name(m.id, k)} {why}") for k, why in sidecar_net.problems(ctx, m)]
            name = vpn.sidecar_network(m.id)
            if (net := ctx.docker.network_inspect(name)) is None:
                continue
            if not member and m.id in installed and vpn.is_on(vpn_group(ctx, m.id).get("enabled")):
                left.append((m.id, f"{name} is left over: {m.id}'s VPN is on but it is not on the shared VPN "
                                   "(its join did not complete)", "join"))  # fmt: skip
            elif not member:
                left.append((m.id, f"{name} is left over: {m.id} is not on the shared VPN", "leave"))
            elif why := sidecar_net.drift(ctx, m.id, net):
                left.append((m.id, f"{name} differs from what {m.id} needs ({', '.join(why)})", "drift"))
    except (DockerError, DockerUnavailable):
        return None
    if wrong:
        ids = list(dict.fromkeys(a for a, _ in wrong))
        return CheckResult("vpn.sidecars", "fail", "sidecars on the wrong network: " + "; ".join(w for _, w in wrong),
                           f"Redeploy {ids[0]} (cs redeploy {ids[0]})", {"apps": ids})  # fmt: skip
    if left:
        ids = list(dict.fromkeys(a for a, _, _ in left))
        first, kind = left[0][0], left[0][2]
        fix = {"join": f"The VPN join of {first} did not complete: retry it (cs redeploy {first}); a failed join "
                       "names its cause in the job log",
               "drift": f"Redeploy {first} (cs redeploy {first}): it takes over the subnets of "
                        f"{vpn.sidecar_network(first)}; if the network is not internal or lacks IPv6, turn "
                        f"{first}'s VPN off and on again to recreate it",
               "leave": f"Redeploy {first} (cs redeploy {first}): an app off the VPN drops its unused network"}[kind]
        if first not in installed:
            fix = f"Remove the unused network: docker network rm {vpn.sidecar_network(first)}"
        return CheckResult("vpn.sidecars", "warn", "; ".join(w for _, w, _ in left), fix, {"apps": ids})
    with_sidecars = [m.id for m in apps if m.id in installed]
    if not with_sidecars:
        return CheckResult("vpn.sidecars", "ok", "no installed app has sidecars") if installed else None
    return CheckResult("vpn.sidecars", "ok",
                       f"the sidecars of {', '.join(with_sidecars)} are on the network of their VPN state")


# Cloudflare's public DNS resolver (1.1.1.1 and 2606:4700:4700::1111), a documented, well-known anycast service
# that answers TCP 443 on both families. Literals, so the probe needs no DNS through the tunnel (WP-91, R68).
TUNNEL_PROBE_HOSTS = ("1.1.1.1", "2606:4700:4700::1111")
TUNNEL_PROBE_PORT = 443
_TUNNEL_SCRIPT = """
import json, socket, sys
out = {}
for fam, host in (("v4", sys.argv[1]), ("v6", sys.argv[2])):
    try:
        socket.create_connection((host, int(sys.argv[3])), timeout=5).close()
        out[fam] = True
    except Exception:
        out[fam] = False
print(json.dumps(out))
"""


def _tunnels(ctx: CheckContext) -> dict[str, tuple[str | None, dict[str, Any]]]:
    """Return ``{gluetun container: (None, stored non-secret group)}``: the one shared tunnel, while in use (D22).

    The ``None`` is the owner slot of the removed own tunnels, kept for the callers.
    """
    if not any(on_shared(ctx, a) for a in _vpn_apps(ctx)):
        return {}
    group = {**vpn_group(ctx, vpn.SHARED_ID), "enabled": True}
    return {vpn.SHARED_CONTAINER: (None, {k: v for k, v in group.items() if k not in vpn.SECRET_FIELDS})}


def _has_v6(group: dict[str, Any]) -> bool:
    try:
        return not vpn.ipv4_only(vpn.VpnOptions.model_validate(group))
    except ValueError:  # an unrenderable group never reached a container
        return False


def _probe_tunnel(ctx: CheckContext, name: str) -> tuple[bool, bool] | None:
    """Return ``(v4 connects, v6 connects)`` from ``name``'s namespace; None when the probe says nothing."""
    try:
        res = ctx.docker.run_oneshot(
            helper_image("probe-musl"), ["python3", "-c", _TUNNEL_SCRIPT, *TUNNEL_PROBE_HOSTS, str(TUNNEL_PROBE_PORT)],
            network=f"container:{name}", labels={MANAGED_LABEL: "true", PROBE_LABEL: "vpn-ipv6"}, timeout=20,
        )  # fmt: skip
        out = json.loads(res.stdout.strip().splitlines()[-1])
    except (DockerUnavailable, DockerError, ValueError, IndexError):
        return None
    if res.timed_out or not isinstance(out, dict) or not all(isinstance(out.get(k), bool) for k in ("v4", "v6")):
        return None
    return out["v4"], out["v6"]


def _v6_running(ctx: CheckContext, tunnels: dict[str, tuple[str | None, dict[str, Any]]]) -> list[str]:
    """Return the sorted running tunnels that have an IPv6 address.

    The running container's own address list decides; the stored group only when that cannot be read (WP-185:
    after a refused redeploy the previous render runs while the new settings stay saved).
    """
    out = []
    for n, (_, g) in tunnels.items():
        info = ctx.docker.inspect_container(n, include_env=True) or {}
        if not (info.get("State") or {}).get("Running"):
            continue
        v4only = vpn_verify.env_ipv4_only(info)
        if (not v4only) if v4only is not None else _has_v6(g):
            out.append(n)
    return sorted(out)


def check_vpn_ipv6(ctx: CheckContext) -> CheckResult | None:
    """``vpn.ipv6``: a running tunnel with an IPv6 address where IPv4 connects and IPv6 does not (WP-91, R68).

    Members then try IPv6 first and stall. A tunnel down on both families is left to ``vpn.shared`` and the gate.
    """
    tunnels = _tunnels(ctx)
    if not tunnels:
        return None
    v6 = _v6_running(ctx, tunnels)
    if not v6:
        return CheckResult("vpn.ipv6", "ok", "no running tunnel has an IPv6 address; check skipped",
                           data={"skipped": True})  # fmt: skip
    probed = {n: _probe_tunnel(ctx, n) for n in v6}
    up = [n for n, r in probed.items() if r is not None and r[0]]
    drop = [n for n in up if probed[n] == (True, False)]
    if not up:
        return None
    data = {"tunnels": len(v6), "v4_ok": len(up), "drop_v6": drop}
    if not drop:
        return CheckResult("vpn.ipv6", "ok", f"IPv6 and IPv4 both pass through {len(up)} tunnel(s)", data=data)
    owner, group = tunnels[drop[0]]
    redeploy = f"cs redeploy {owner}" if owner else "save it under Settings → Shared VPN, then redeploy it there; API: PUT /api/vpn, then POST /api/vpn/redeploy"
    return CheckResult(
        "vpn.ipv6", "warn",
        f"{', '.join(drop)} drops IPv6: IPv4 connects through the tunnel and IPv6 does not, "
        "so apps that try IPv6 first stall", _ipv6_hint(group, redeploy), data,
    )  # fmt: skip


def _ipv6_hint(group: dict[str, Any], redeploy: str) -> str:
    """Return the ``vpn.ipv6`` fix for one tunnel; names setting fields only, never an address (WP-93).

    An IPv6 endpoint needs an IPv6 tunnel address (ADR-075), so its fix starts with an IPv4 endpoint.
    """
    fix = f"remove the IPv6 address from the tunnel's wireguard_addresses and redeploy it ({redeploy})"
    try:
        v6_endpoint = ipaddress.ip_address(str(group.get("endpoint_ip"))).version == 6
    except ValueError:
        v6_endpoint = False
    if v6_endpoint or group.get("endpoint_family") == "ipv6":
        first = "set endpoint_family: ipv4" if group.get("endpoint_host") else "set an IPv4 endpoint_ip"
        return (f"Switch the tunnel to an IPv4 endpoint ({first}), then {fix}, so its apps use IPv4; "
                "or ask the VPN provider to fix its IPv6 routing")  # fmt: skip
    aside = " (or ::/0 from the VPN peer's AllowedIPs)" if group.get("provider") == "custom" else ""
    return f"Remove the IPv6 address from the tunnel's wireguard_addresses{aside} and redeploy it ({redeploy}), " \
           "so its apps use IPv4"


PLEX_NOTE = ("plex is behind the VPN: \"not reachable\" on its Remote Access page is expected; "
             "clients use https://{host}:443")  # fmt: skip
PLEX_FAILED = "plex could not set its remote-access preferences behind the VPN ({error}); the next configure retries"


def _plex_notes(ctx: CheckContext, m: Any, exposure: str) -> list[str]:
    """Return the Plex host note (the edge's own host resolution) and the newest remote-access failure, if any."""
    from stackhull.lifecycle.edge import app_fqdn  # the edge imports the lifecycle

    notes = []
    host = app_fqdn(ctx, m) if exposure == "domain" else None
    if host:
        notes.append(PLEX_NOTE.format(host=host))
    last = activity.list_recent(ctx.db, 1, action="hook.plex.remote_access", target="plex")
    if last and last[0].detail.get("ok") is False:
        notes.append(PLEX_FAILED.format(error=last[0].detail.get("error") or "unknown error"))
    return notes


def vpn_notes(ctx: CheckContext) -> list[str]:
    """Return the expected effects of a VPN the operator should know about (ADR-077).

    Plex on ``domain`` reports itself not reachable, and a published non-web port on a VPN app gets no
    inbound connection unless the VPN provider forwards one.
    """
    notes = []
    for a in _vpn_apps(ctx):
        rec = records.get_app(ctx.db, a)
        try:
            m = ctx.registry.get(a) if ctx.registry is not None else None
        except Exception:  # an app without a manifest has nothing to note
            m = None
        if m is None or rec is None:
            continue
        web = vpn.effective(m, rec.options).http_port
        if a == "plex":
            notes.extend(_plex_notes(ctx, m, rec.exposure))
        rows = ctx.db.connection().execute(
            "SELECT DISTINCT container_port, proto FROM ports WHERE app_id = ? AND container = 'main'"
            " ORDER BY container_port, proto", (a,)).fetchall()  # fmt: skip
        held = [f"{r['container_port']}/{r['proto']}" for r in rows if r["container_port"] != web]
        if held:
            notes.append(f"{a} publishes {', '.join(held)} behind the VPN: inbound connections need the "
                         "VPN provider's port forwarding")  # fmt: skip
    return notes


def check_vpn_notes(ctx: CheckContext) -> CheckResult | None:
    """``vpn.notes``: what a VPN changes on purpose (ADR-077); a warning only for a failed Plex step."""
    notes = vpn_notes(ctx) if ctx.db is not None else []
    if not notes:
        return None
    failed = any(n.startswith(PLEX_FAILED.split("(", 1)[0]) for n in notes)
    return CheckResult("vpn.notes", "warn" if failed else "ok", "; ".join(notes), data={"notes": notes})


def gpu_result(mode: str, facts: GpuFacts) -> CheckResult:
    """Judge one ``gpu`` mode (``dri`` or ``nvidia``) against the host facts (ARCH section 19)."""
    if mode == "dri":
        data = {"nodes": list(facts.dri_nodes), "gids": list(facts.dri_gids)}
        if not facts.dri_render:
            return CheckResult("gpu.dri", "fail", "no render device under /dev/dri",
                               "load your GPU driver (i915, amdgpu) and check `ls -l /dev/dri`; "
                               "a VM needs the GPU passed through", data)  # fmt: skip
        if facts.dri_root_only:
            return CheckResult("gpu.dri", "warn", "the /dev/dri devices are owned by root:root, so no group is added",
                               "check the udev rules: the render node should belong to the render group", data)  # fmt: skip
        return CheckResult("gpu.dri", "ok", f"{len(facts.dri_nodes)} device(s) under /dev/dri; groups {list(facts.dri_gids)}",
                           data=data)  # fmt: skip
    data = {"hook": facts.nvidia_hook, "gpus": facts.nvidia_gpus, "runtime_registered": facts.nvidia_runtime}
    if not facts.nvidia_hook:
        return CheckResult("gpu.nvidia", "fail", f"{NVIDIA_HOOK} is not on PATH",
                           "install the NVIDIA Container Toolkit (nvidia-container-toolkit) and restart Docker", data)  # fmt: skip
    if facts.nvidia_gpus < 1:
        return CheckResult("gpu.nvidia", "fail", "`nvidia-smi -L` lists no GPU",
                           "install the NVIDIA driver and check that `nvidia-smi -L` works on the host", data)  # fmt: skip
    return CheckResult("gpu.nvidia", "ok", f"NVIDIA container toolkit present, {facts.nvidia_gpus} GPU(s)", data=data)


def _gpu_modes(ctx: CheckContext) -> set[str]:
    """Return the gpu modes (other than none) set on installed apps."""
    from stackhull.lifecycle import records  # lazy: lifecycle imports this module

    if ctx.db is None:
        return set()
    apps = (records.get_app(ctx.db, a) for a in records.installed_apps(ctx.db))
    return {m for app in apps if app and (m := app.options.get("gpu")) in ("dri", "nvidia")}


def _gpu_check(ctx: CheckContext, mode: str) -> CheckResult | None:
    if mode not in _gpu_modes(ctx):
        return None
    return gpu_result(mode, (ctx.gpu_facts or detect_gpu_facts)())


def check_gpu_dri(ctx: CheckContext) -> CheckResult | None:
    """``gpu.dri``: only when an installed app uses ``dri``."""
    return _gpu_check(ctx, "dri")


def check_gpu_nvidia(ctx: CheckContext) -> CheckResult | None:
    """``gpu.nvidia``: only when an installed app uses ``nvidia``."""
    return _gpu_check(ctx, "nvidia")


def check_grants(ctx: CheckContext) -> CheckResult | None:
    """``net.grants``: the active timed grants, and every join that outlived its grant (WP-297).

    One line per active grant (tool -> network, expires in N min) as a warn: it is an open hole by design, so it is
    shown, not fixed. An expired grant whose tool is still attached is a fail (report-only, ADR-051): the
    ``net.grant_expire`` job runs every minute and at startup, so waiting or ``cs net revoke`` clears it.
    Silent when there is no grant row at all. Names only, never an address.
    """
    if ctx.db is None or ctx.registry is None or ctx.docker is None:
        return None
    from stackhull.lifecycle import net_grants, stack_net  # circular import
    from stackhull.lifecycle.health import container_name

    try:
        all_rows = net_grants.rows(ctx.db)
        if not all_rows:
            return None
        apps = _manifest_map(ctx, records.installed_apps(ctx.db))

        def still_on(tool: str, network: str) -> list[str]:
            m = apps.get(tool)
            if m is None:
                return []
            out = []
            for key in m.all_containers:
                who = container_name(tool, key)
                if network in _nets_of(ctx.docker.inspect_container(who)):
                    out.append(who)
            return out

        fails: list[tuple[str, str]] = []  # (why, hint)
        warns: list[tuple[str, str]] = []
        for r in all_rows:
            if net_grants.is_active(r):
                left = (net_grants.seconds_left(r) + 59) // 60
                warns.append((f"{r['tool']} has temporary access to every app on {r['network']} (expires in "
                              f"{left} min)", "cs net grants · cs net revoke <id>"))  # fmt: skip
                continue
            tool, network = str(r["tool"]), str(r["network"])
            if any(o is not r and o["tool"] == tool and o["network"] == network and net_grants.is_active(o)
                   for o in all_rows):  # a newer active grant covers this (tool, network): its line is above
                continue
            m_tool = apps.get(tool)
            kept: set[str] = set()  # the containers a link (main only, WP-309) or an extra_hosts target (WP-295) keeps
            by_link = False  # the tool links to ``network``: a sidecar there is a leftover link join, not the grant
            if m_tool is not None:
                if network in stack_net._provider_nets(ctx, m_tool):  # the join reader reapply uses
                    kept.add(container_name(tool, stack_net.LINK_CONTAINER))
                    by_link = True
                kept.update(container_name(tool, k) for k, xs in stack_net.extra_nets_by_container(ctx, m_tool).items()
                            if network in xs)  # fmt: skip
            joined = [w for w in still_on(tool, network) if w not in kept]
            if by_link and joined:  # 1.7.1 joined every container on a link; reapply now disconnects the sidecars
                warns.append((f"leftover link join: {tool}'s link to {network} joins its main only, but "
                              f"{', '.join(joined)} is still there",
                              f"removed by the next reconcile; or cs redeploy {tool}"))  # fmt: skip
                continue
            if not joined:
                continue
            if net_grants.expired(r):
                fails.append((f"grant expired but {r['tool']} is still on {r['network']} ({', '.join(joined)})",
                              "wait for net.grant_expire (it runs every minute) or run cs net revoke <id>"))  # fmt: skip
            else:
                fails.append((f"grant revoked but {r['tool']} is still on {r['network']} ({', '.join(joined)})",
                              "the revoke is reapplied by net.stack_reconcile; wait for it"))  # fmt: skip
    except (DockerError, DockerUnavailable):
        return None
    data = {"grants": [r["id"] for r in all_rows]}
    if fails:
        return CheckResult("net.grants", "fail", "; ".join(w for w, _ in fails), fails[0][1], data)
    if warns:
        return CheckResult("net.grants", "warn", "; ".join(w for w, _ in warns), warns[0][1], data)
    return None


def check_vpn_port_forward(ctx: CheckContext) -> CheckResult | None:
    """``vpn.port_forward``: qBittorrent's actual listen port is the provider's forwarded port (WP-323b, warn only).

    Runs only while forwarding is on, qBittorrent is a member and the tunnel is healthy. It compares gluetun's
    ``/tmp/gluetun/forwarded_port`` with the ``listen_port`` qBittorrent reports through its WebUI (a read-only hook):
    nothing is stored, so a restored backup or a hand edit shows here. It warns when no port appeared (the provider
    may not offer forwarding), when qBittorrent cannot be asked, and when the two differ; it fixes nothing: the
    ``vpn.self_heal`` tick applies a changed port at its next run.
    """
    from stackhull.lifecycle import shared_vpn  # lazy: shared_vpn imports the lifecycle, which imports this

    if ctx.db is None or ctx.registry is None or not shared_vpn.forwarding_on(ctx):
        return None
    if vpn.FORWARD_APP not in shared_vpn.deployed(ctx):
        return None
    try:
        info = ctx.docker.inspect_container(vpn.SHARED_CONTAINER)
    except (DockerUnavailable, DockerError):
        return None
    state = (info or {}).get("State") or {}
    if not (state.get("Running") and (state.get("Health") or {}).get("Status") == "healthy"):
        return None  # vpn.shared reports a tunnel that is not healthy
    port = shared_vpn.forwarded_port(ctx)
    if port is None:
        return CheckResult("vpn.port_forward", "warn",
                           "port forwarding is on but the provider has given gluetun no forwarded port",
                           "Check the provider supports port forwarding for the chosen servers (see the tunnel log)",
                           {"forwarded": None, "actual": None})
    if shared_vpn._qbit_key(ctx) is None:
        return None  # qBittorrent is not running: nothing to ask, and no login to send
    held = shared_vpn.pause_state(ctx)
    if held is None:
        paused = shared_vpn.current_pause()
        actual, why = shared_vpn.read_actual(ctx)
        if why:
            shared_vpn.note_login_failure(ctx, why)
            held = shared_vpn.current_pause()
        elif actual is not None:
            shared_vpn.clear_pause(paused)
    else:
        actual = None
    data = {"forwarded": port, "actual": actual}
    fix = "The VPN self-heal tick corrects it within about 30 minutes, or redeploy qBittorrent to apply it now"
    if held is not None and held["why"] == "banned":
        return CheckResult("vpn.port_forward", "warn",
                           "qBittorrent has banned Stackhull's address, so its listen port cannot be checked",
                           "qBittorrent has banned Stackhull's address after failed logins; it retries after the ban (about 1 h)",
                           {**data, "banned": True})
    if held is not None:
        return CheckResult("vpn.port_forward", "warn",
                           "qBittorrent refused the stored WebUI credentials, so its listen port cannot be checked",
                           "qBittorrent refused Stackhull's stored WebUI login; fix the password in Stackhull (Apps -> qbittorrent) "
                           "or wait for the hourly retry",
                           {**data, "refused": True})
    if actual is None:
        return CheckResult("vpn.port_forward", "warn",
                           f"the provider forwards port {port} but qBittorrent's listen port could not be read", fix, data)
    if actual != port:
        return CheckResult("vpn.port_forward", "warn",
                           f"qBittorrent listens on {actual} but the provider forwards {port}", fix, data)
    return CheckResult("vpn.port_forward", "ok", f"qBittorrent listens on the forwarded port {port}", None, data)


def _fold(rows: Sequence[Any]) -> list[dict[str, Any]]:
    """Fold ``ports`` rows into ``{app, port, proto, families}`` entries, one per host port and protocol."""
    out: dict[tuple[str, int, str], set[str]] = {}
    for r in rows:
        out.setdefault((r["app_id"], r["host_port"], r["proto"]), set()).add(r["family"])
    return [{"app": a, "port": p, "proto": pr, "families": sorted(f)} for (a, p, pr), f in sorted(out.items())]


def check_wildcard_published(ctx: CheckContext) -> CheckResult | None:
    """``net.wildcard_published``: host ports that are, or are about to be, published wider than the rule says (WP-323c).

    Docker's DNAT rules bypass ufw, so a wildcard-published port is reachable by whatever can reach the host. Six lists,
    from stored rows, the apps' exposure and manifests only (names and ports, never an address, option or secret):
    ``legacy`` (an internal app still publishing grandfathered ports), ``drift`` (internal, a redeploy is pending),
    ``wildcard`` (lan/domain rows on the wildcard or an old address instead of the publish address, or that differ
    from the operator's own host IP for the bind), ``p2p`` (a shared-VPN member
    publishes a p2p port), ``required_published`` (an internal app has a ``forward: required`` port open) and
    ``host_network`` (a custom host-network app; informational). Warn only, never a fail, and it fixes nothing.
    """
    from stackhull.lifecycle import alloc  # alloc imports this package's neighbours
    from stackhull.net.ports import PortError

    if ctx.db is None:
        return None
    conn = ctx.db.connection()
    apps = {r["id"]: r for r in conn.execute(
        "SELECT id, exposure, publish_legacy, options_json FROM apps WHERE installed = 1 ORDER BY id")}  # fmt: skip
    if not apps:
        return None
    rows: dict[str, list[Any]] = {}
    for r in conn.execute("SELECT app_id, container, container_port, proto, family, host_ip, host_port FROM ports"
                          " ORDER BY app_id, container, container_port, proto, family"):  # fmt: skip
        if r["app_id"] in apps:
            rows.setdefault(r["app_id"], []).append(r)
    manifests = _manifest_map(ctx, list(apps)) if ctx.registry is not None else {}
    legacy: list[Any] = []
    drift: list[Any] = []
    wildcard: list[Any] = []
    p2p: list[Any] = []
    required: list[Any] = []
    host_net: list[dict[str, Any]] = []
    set_ips = {f: alloc.publish_default(ctx.settings, f) for f in ("v4", "v6")}
    for app_id, app in apps.items():
        mine, m = rows.get(app_id, []), manifests.get(app_id)
        try:
            opts = json.loads(app["options_json"] or "{}")
        except ValueError:
            opts = {}
        opts = opts if isinstance(opts, dict) else {}
        inv = {v: k for k, v in vpn.moves(m, opts).items()} if m is not None else {}  # a shared-VPN main is remapped

        def mkey(r: Any, inv: dict[int, int] = inv) -> tuple[str, int, str]:
            port = inv.get(r["container_port"], r["container_port"]) if r["container"] == "main" else r["container_port"]
            return (r["container"], port, r["proto"])

        explicit: dict[tuple[str, int, str, str], str] = {}  # an operator's own canonical host IP per bind and family
        net_opts = opts.get("network") if isinstance(opts.get("network"), dict) else {}
        for e in net_opts.get("binds") or []:
            if not isinstance(e, dict):
                continue
            for f in ("v4", "v6"):
                if not e.get(f"host_ip_{f}"):
                    continue
                try:
                    ip = alloc.bind_ip(f, e[f"host_ip_{f}"])
                except PortError:
                    continue  # an invalid stored entry: desired_binds refuses it, the doctor skips it
                explicit[(e.get("container") or "main", e.get("container_port"), e.get("proto"), f)] = ip
        if app["exposure"] == "internal" and mine:
            (legacy if app["publish_legacy"] else drift).extend(mine)
            if m is not None:
                need = {(k, p.container, p.proto) for k, c in m.all_containers.items()
                        for p in c.ports if p.forward == "required"}  # fmt: skip
                required += [r for r in mine if mkey(r) in need]
        elif app["exposure"] in ("lan", "domain") and m is not None:
            keep = alloc.forward_ports(m)  # the edge and a router-forwarded port stay on the wildcard
            for r in mine:
                f = r["family"]
                if explicit.get((*mkey(r), f)) == r["host_ip"]:
                    continue
                want = WILDCARD[f] if (m.id == "traefik" or mkey(r) in keep) else (set_ips[f] or WILDCARD[f])
                if r["host_ip"] != want:
                    wildcard.append(r)
        if m is not None and mine:
            group = opts.get("vpn")
            if vpn.is_shared(group if isinstance(group, dict) else None):
                held = alloc.p2p_ports(m)
                p2p += [r for r in mine if mkey(r) in held]
        main = m.all_containers.get("main") if m is not None and m.group == "custom" else None
        if main is not None and main.network_mode == "host":
            port = main.web_port or next((p.container for p in main.ports), None)
            host_net.append({"app": app_id, "proto": "tcp"} if port is None else {"app": app_id, "port": port, "proto": "tcp"})
    def short(rs: list[Any]) -> list[dict[str, Any]]:
        return [{k: e[k] for k in ("app", "port", "proto")} for e in _fold(rs)]

    data = {"legacy": _fold(legacy), "drift": _fold(drift), "wildcard": _fold(wildcard),
            "p2p": short(p2p), "required_published": short(required), "host_network": host_net}  # fmt: skip
    if not any(data.values()):
        return None
    def names(key: str) -> str:
        return ", ".join(sorted({e["app"] for e in data[key]}))

    msgs: list[str] = []
    hints: list[str] = []
    if data["legacy"]:
        msgs.append(f"internal apps still publish host ports ({names('legacy')})")
        hints.append("Close them with `cs app close-ports <app>` (or the panel); nothing is closed automatically")
    if data["drift"]:
        msgs.append(f"internal apps publish host ports until their next redeploy ({names('drift')})")
        hints.append("Run `cs redeploy <app>` to apply the exposure rule")
    if data["wildcard"]:
        use = " and ".join(f"{set_ips[f]}" for f in ("v4", "v6") if set_ips[f]) or "their expected address"
        what = "the publish address" if any(set_ips.values()) else "their expected address"
        msgs.append(f"lan/domain apps do not bind {what} ({names('wildcard')})")
        hints.append(f"Redeploy them to bind {use}; a stored bind keeps the old address until then. After setting or changing "
                     "a publish address, also redeploy the shared-VPN members: until then their updates are refused "
                     "with 'redeploy <app> first: its shared-VPN change is pending'")
    if data["p2p"]:
        msgs.append(f"shared-VPN members publish a p2p port on the host ({names('p2p')})")
        hints.append("A p2p port is reached through the VPN's forwarded port; redeploy the app to drop the host bind")
    if data["required_published"]:
        msgs.append(f"internal apps have a required-forward port open ({names('required_published')})")
        hints.append("Required port open while internal: closing it stops the service, so move the app to lan/domain first")
    if not msgs:  # only host-network apps: informational
        return CheckResult("net.wildcard_published", "ok",
                           f"host-network apps sit outside the exposure rule ({names('host_network')})", None, data)
    if data["host_network"]:
        msgs.append(f"host-network apps sit outside the exposure rule ({names('host_network')})")
    return CheckResult("net.wildcard_published", "warn", "; ".join(msgs), "; ".join(hints), data)


_ALL = ["setup", "install", "doctor"]
register_check("docker.daemon", _daemon, order=10, phases=_ALL)
register_check("os.cgroup", check_cgroup, order=11, phases=_ALL)
register_check(CHECK_KEY, check_version, order=12, phases=_ALL)
register_check("docker.ip6tables", check_ip6tables, order=20, phases=_ALL)
register_check("ipv6.nat_available", check_nat_available, order=21, phases=_ALL)
register_check("ipv6.default_route", check_default_route, order=22, phases=_ALL)
register_check("ipv6.forwarding", check_forwarding, order=23, phases=_ALL)
register_check("ipv6.accept_ra", check_accept_ra, order=24, phases=_ALL)
register_check("net.default_network", check_default_network, order=30, phases=["install", "doctor"])
register_check("net.bridge_host", check_bridge_host, order=31, phases=["install", "doctor"])
register_check("net.stack_networks", check_stack_networks, order=31, phases=["doctor"])  # D50, ADR-093
register_check("net.segmentation", check_segmentation, order=31, phases=["doctor"])  # D50
register_check("net.grants", check_grants, order=31, phases=["doctor"])  # timed grants (WP-297)
register_check("metrics.scrape", check_metrics_scrape, order=42, phases=["doctor"])  # WP-339b
register_check("net.privileged_ports", check_privileged_ports, order=32,
               phases=["install", "doctor"])
register_check("vpn.tun", check_vpn_tun, order=33, phases=["install", "doctor"])
register_check("vpn.namespace_stale", check_vpn_namespace, order=34, phases=["doctor"])
register_check("vpn.shared", check_vpn_shared, order=35, phases=["doctor"])
register_check("vpn.applied", check_vpn_applied, order=35, phases=["doctor"])
register_check("vpn.pending", check_vpn_pending, order=35, phases=["doctor"])
register_check("vpn.trust_zone", check_vpn_trust_zone, order=35, phases=["doctor"])
register_check("vpn.port_filter", check_vpn_port_filter, order=35, phases=["doctor"])
register_check("vpn.notes", check_vpn_notes, order=36, phases=["doctor"])
register_check("vpn.ipv6", check_vpn_ipv6, order=37, phases=["doctor"])
register_check("vpn.egress", check_vpn_egress, order=37, phases=["doctor"])
register_check("vpn.listeners", check_vpn_listeners, order=38, phases=["doctor"])
register_check("vpn.legacy_own", check_vpn_legacy_own, order=38, phases=["doctor"])
register_check("vpn.pending_join", check_vpn_pending_join, order=39, phases=["doctor"])
register_check("vpn.sidecars", check_vpn_sidecars, order=39, phases=["doctor"])
register_check("vpn.port_forward", check_vpn_port_forward, order=42, phases=["doctor"])
register_check("net.wildcard_published", check_wildcard_published, order=43, phases=["doctor"])  # WP-323c
register_check("gpu.dri", check_gpu_dri, order=40, phases=["doctor"])
register_check("gpu.nvidia", check_gpu_nvidia, order=41, phases=["doctor"])
