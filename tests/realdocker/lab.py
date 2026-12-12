"""Helpers the real-Docker suite shares: gluetun and Compose services on a ``Lab``.

Kept out of ``conftest.py`` so the tests import plain functions; every object goes through ``Lab`` so its
teardown still removes it.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from stackhull.render import port_filter as pf
from realdocker.conftest import PROBE, Ctr, Lab, Net, docker

# A WireGuard tunnel that can never handshake (TEST-NET-1, RFC 5737). Both keys are example values copied from the
# WireGuard documentation -- not credentials, and not a matching pair (nothing ever has to agree with them); gluetun
# only validates their shape at start.
WG_PRIVATE_KEY = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="  # example value only
WG_PEER_PUBLIC_KEY = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="  # example value only
CONTROL_PORT = pf.CONTROL_PORT  # gluetun's control API, on 127.0.0.1 inside its namespace
# ip6tables -S prints the ICMPv6 types the rendered lines name as their numbers on some backends.
_ICMP6 = {"neighbour-solicitation": "135", "neighbour-advertisement": "136"}


def gluetun(lab: Lab, name: str, nets: list[Net], post_rules: str, *, control_port: int = CONTROL_PORT) -> Ctr:
    """Start the pinned gluetun on ``nets`` with ``post_rules`` mounted read-only at ``pf.MOUNT``.

    No tunnel handshake ever succeeds, but the firewall is built at process start, before the connect, which is
    exactly the state the filter is asserted in. ``HEALTH_RESTART_VPN=off``: the failing health check must not
    restart the VPN on its own, or it races the control API and a test's ``running`` comes back ``already running``
    (seen on the real daemon); only the tests' own PUTs stop and start it.
    """
    rules = lab.tmp / f"{name}-post-rules.txt"
    rules.write_text(post_rules, encoding="utf-8")
    doc: dict[str, Any] = {
        "services": {name: {
            "image": lab.images["gluetun"],
            "container_name": name,
            "cap_add": ["NET_ADMIN"],
            "devices": ["/dev/net/tun:/dev/net/tun"],
            "volumes": [f"{rules}:{pf.MOUNT}:ro"],
            "environment": {
                "VPN_SERVICE_PROVIDER": "custom",
                "VPN_TYPE": "wireguard",
                "WIREGUARD_ENDPOINT_IP": "192.0.2.1",
                "WIREGUARD_ENDPOINT_PORT": "51820",
                "WIREGUARD_PUBLIC_KEY": WG_PEER_PUBLIC_KEY,
                "WIREGUARD_PRIVATE_KEY": WG_PRIVATE_KEY,
                # only on gluetun's own wg interface, inside its namespace: never a Docker network
                "WIREGUARD_ADDRESSES": "10.99.0.2/32",
                "HTTP_CONTROL_SERVER_ADDRESS": f"127.0.0.1:{control_port}",
                "HTTPPROXY": "off",
                "SHADOWSOCKS": "off",
                "FIREWALL_OUTBOUND_SUBNETS": "10.220.0.0/16",
                "HEALTH_VPN_DURATION_INITIAL": "2s",
                "HEALTH_VPN_DURATION": "2s",
                "HEALTH_RESTART_VPN": "off",
            },
            "networks": {n.name: {} for n in nets},
        }},
        "networks": {n.name: {"external": True, "name": n.name} for n in nets},
    }
    lab.compose(f"{name}-stack", doc, "up", "-d")
    return Ctr(name)


def rule_lines(post_rules: str) -> list[list[str]]:
    """The rendered file's executable lines as argv, the way gluetun runs them (``strings.Fields``, no shell)."""
    return [line.split() for line in post_rules.splitlines() if line.split()[:1] in (["iptables"], ["ip6tables"])]


def _needles(argv: list[str]) -> list[str]:
    """What ``<cmd> -S INPUT`` shows for the rendered rule ``argv``: its subnet/ICMPv6 type, ports and target."""
    out = []
    for flag in ("-s", "--dports", "-j"):
        if flag in argv:
            val = argv[argv.index(flag) + 1]
            out.append(f"{flag} {pf.norm_subnet(val) if flag == '-s' else val}")
    return out


def _has_rule(listing: str, argv: list[str]) -> bool:
    lines = listing.splitlines()
    needles = _needles(argv)
    if "--icmpv6-type" in argv:
        kind = argv[argv.index("--icmpv6-type") + 1]
        alts = (f"--icmpv6-type {kind}", f"--icmpv6-type {_ICMP6.get(kind, kind)}")
        return any(any(re.search(rf"{re.escape(a)}(\s|/|$)", ln) for a in alts) and all(n in ln for n in needles)
                   for ln in lines)  # fmt: skip
    return any(all(n in ln for n in needles) for ln in lines)


def wait_filter(name: str, post_rules: str, timeout: float = 180) -> tuple[str, str]:
    """Wait until the LAST executable line of ``post_rules`` is in gluetun's INPUT; return both listings.

    gluetun runs the file top to bottom and aborts (and exits) on the first failing line, so the last line being
    in the chain means every line ran. That is the ND neighbour-advertisement accept in ``ip6tables -S INPUT``
    for a dual-stack filter, and the first net's v4 ACCEPT (or bare DROP) for an IPv4-only one.
    """
    last = rule_lines(post_rules)[-1]
    end = time.monotonic() + timeout
    listing = ""
    while time.monotonic() < end:
        listing = docker("exec", name, last[0], "-S", "INPUT", check=False).stdout
        if _has_rule(listing, last):
            return input_rules(name)
        time.sleep(0.5)
    raise AssertionError(f"{name}: the filter's last line {' '.join(last)!r} never appeared within {timeout}s:\n"
                         f"{listing}")  # fmt: skip


def rerun_post_rules(name: str, post_rules: str) -> None:
    """Run every rendered line a second time inside the live gluetun's namespace, as argv (no shell), in file order."""
    for argv in rule_lines(post_rules):
        docker("exec", name, *argv)


def input_rules(name: str) -> tuple[str, str]:
    """Return ``(iptables -S INPUT, ip6tables -S INPUT)`` of ``name``."""
    return (docker("exec", name, "iptables", "-S", "INPUT").stdout,
            docker("exec", name, "ip6tables", "-S", "INPUT").stdout)


def member(lab: Lab, name: str, tunnel: str, ports: tuple[int, ...]) -> Ctr:
    """Start a VPN member: a probe container sharing ``tunnel``'s namespace (``network_mode: container:``)."""
    return lab.run(name, [], serve=ports, network_mode=f"container:{tunnel}")


def put_control(lab: Lab, joiner: str, status: str, control_port: int = CONTROL_PORT) -> dict[str, Any]:
    """Drive gluetun's control API from inside its namespace: ``PUT /v1/vpn/status``."""
    out = lab.exec(joiner, "python", PROBE, "put", f"http://127.0.0.1:{control_port}/v1/vpn/status",
                   json.dumps({"status": status}))  # fmt: skip
    return json.loads(out)
