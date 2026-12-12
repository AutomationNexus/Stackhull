"""The default Docker network: spec, ensure, assert, adopt (ARCH section 10, R15)."""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from stackhull.core import locks
from stackhull.core.paths import StatePaths
from stackhull.core.settings import NetworkSettings, Settings
from stackhull.docker.controller import MANAGED_LABEL, managed_labels
from stackhull.net.ipam import ULA_ROOT, IPNet, V4Net, V6Net, gateway_for

log = logging.getLogger(__name__)

NETWORK_LABEL = "io.stackhull.network"
GATEWAY_MODE_OPTION = "com.docker.network.bridge.gateway_mode_ipv6"
_LOCK_TIMEOUT = 30.0
_NAT66_ROOT = ipaddress.ip_network("2001:db8::/32")


class NetworkAssertionError(Exception):
    """The live network does not match intent; ``mismatches`` lists every difference."""

    def __init__(self, name: str, mismatches: list[str]) -> None:
        super().__init__(f"network {name!r}: " + "; ".join(mismatches))
        self.name, self.mismatches = name, mismatches


class NetworkConflict(Exception):
    """A network of that name exists and must not be recreated or taken over."""


def _lower_half(subnet: IPNet) -> IPNet:
    return next(subnet.subnets(prefixlen_diff=1))


def _gateway_mode(mode: str) -> str:
    return "routed" if mode == "routed" else "nat"


def _expected(net: NetworkSettings) -> list[tuple[IPNet, Any]]:
    """Return the (subnet, gateway) pairs the network must carry, v4 first."""
    if net.v4_subnet is None:
        raise ValueError("network.v4_subnet is not set; run setup first")
    pairs: list[tuple[IPNet, Any]] = [(net.v4_subnet, net.v4_gateway or gateway_for(net.v4_subnet))]
    if net.v6_mode != "off":
        if net.v6_subnet is None:
            raise ValueError(f"network.v6_subnet is not set for v6_mode {net.v6_mode!r}")
        pairs.append((net.v6_subnet, net.v6_gateway or gateway_for(net.v6_subnet)))
    return pairs


def network_spec(settings: Settings) -> dict[str, Any]:
    """Return the Docker create arguments for the default network (pure; frozen by goldens)."""
    net = settings.network
    ipam = [
        {"subnet": str(s), "gateway": str(g), "ip_range": str(_lower_half(s))}
        for s, g in _expected(net)
    ]
    options = {GATEWAY_MODE_OPTION: _gateway_mode(net.v6_mode)} if net.v6_mode != "off" else {}
    return {
        "name": net.name,
        "driver": "bridge",
        "enable_ipv6": net.v6_mode != "off",
        "ipam": ipam,
        "labels": {MANAGED_LABEL: "true", NETWORK_LABEL: "default"},
        "options": options,
    }


def _live_pools(live: dict) -> list[tuple[IPNet, Any, IPNet | None]]:
    pools = []
    for p in (live.get("IPAM") or {}).get("Config") or []:
        try:
            subnet = ipaddress.ip_network(p["Subnet"], strict=False)
            # Docker omits Gateway when none was configured; it then uses the first host address.
            gw = ipaddress.ip_address(p["Gateway"]) if p.get("Gateway") else gateway_for(subnet)
            rng = ipaddress.ip_network(p["IPRange"], strict=False) if p.get("IPRange") else None
            pools.append((subnet, gw, rng))
        except (KeyError, ValueError):
            continue
    return pools


def assert_network(
    settings: Settings, docker: Any, *, check_range: bool | None = None
) -> dict:
    """Compare the live network with settings; raise ``NetworkAssertionError`` on any mismatch.

    ``ip_range`` is compared only for a created network (``check_range``; default
    ``not settings.network.adopted``). Returns the inspect dict.
    """
    net = settings.network
    live = docker.network_inspect(net.name)
    if live is None:
        raise NetworkAssertionError(net.name, ["network does not exist"])
    check_range = (not net.adopted) if check_range is None else check_range
    want_v6 = net.v6_mode != "off"
    bad: list[str] = []
    if live.get("Driver") != "bridge":
        bad.append(f"driver is {live.get('Driver')!r}, expected 'bridge'")
    pools = _live_pools(live)
    live_v6 = any(isinstance(s, V6Net) for s, _, _ in pools)
    if bool(live.get("EnableIPv6")) != want_v6:
        if live_v6 and want_v6:
            bad.append("Docker dropped IPv6: a v6 IPAM block exists but EnableIPv6 is false")
        else:
            bad.append(f"EnableIPv6 is {bool(live.get('EnableIPv6'))}, expected {want_v6}")
    for family, cls in (("v4", V4Net), ("v6", V6Net)):
        mine = [p for p in pools if isinstance(p[0], cls)]
        want = [e for e in _expected(net) if isinstance(e[0], cls)]
        if [(s, g) for s, g, _ in mine] != [(s, g) for s, g in want]:
            have = [f"{s} gw {g}" for s, g, _ in mine] or ["none"]
            need = [f"{s} gw {g}" for s, g in want] or ["none"]
            bad.append(f"{family} IPAM is {', '.join(have)}; expected {', '.join(need)}")
        elif check_range and any(r != _lower_half(s) for s, _, r in mine):
            bad.append(f"{family} ip_range is not the lower half of the subnet")
    mode = (live.get("Options") or {}).get(GATEWAY_MODE_OPTION)
    if want_v6 and mode is not None and mode != _gateway_mode(net.v6_mode):
        bad.append(f"gateway_mode_ipv6 is {mode!r}, expected {_gateway_mode(net.v6_mode)!r}")
    if bad:
        raise NetworkAssertionError(net.name, bad)
    return live


def ensure_network(
    settings: Settings, docker: Any, *, paths: StatePaths | None = None
) -> str:
    """Create the network, or confirm it; returns ``created``, ``unchanged`` or ``adopted``.

    Holds the ``network`` lock. A created network that fails the assert is removed again.
    A differing live network is never recreated (containers may be attached).
    """
    name = settings.network.name
    with locks.acquire("network", timeout=_LOCK_TIMEOUT, owner="network.ensure", paths=paths):
        live = docker.network_inspect(name)
        if live is None:
            spec = network_spec(settings)
            docker.network_create(spec.pop("name"), **spec)
            try:
                assert_network(settings, docker, check_range=True)
            except NetworkAssertionError:
                docker.network_remove(name)
                raise
            return "created"
        if managed_labels(live.get("Labels")):
            try:
                assert_network(settings, docker)
            except NetworkAssertionError as exc:
                raise NetworkConflict(
                    f"managed network {name!r} differs from settings and is never recreated "
                    f"(containers may be attached): {'; '.join(exc.mismatches)}"
                ) from exc
            return "unchanged"
        if settings.network.adopted:
            assert_network(settings, docker)
            return "adopted"
        raise NetworkConflict(
            f"a network named {name} exists and is not managed; "
            "migrate it (cs migrate) or choose another name"
        )


def adopt_network(name: str, docker: Any) -> NetworkSettings:
    """Inspect, assert and describe an existing network as settings; never changes it."""
    live = docker.network_inspect(name)
    if live is None:
        raise NetworkAssertionError(name, ["network does not exist"])
    pools = _live_pools(live)
    v4 = [p for p in pools if isinstance(p[0], V4Net)]
    v6 = [p for p in pools if isinstance(p[0], V6Net)]
    missing = []
    if live.get("Driver") != "bridge":
        missing.append(f"driver is {live.get('Driver')!r}, expected 'bridge'")
    if not live.get("EnableIPv6"):
        missing.append("EnableIPv6 is false")
    if len(v4) != 1:
        missing.append(f"expected exactly one v4 subnet, found {len(v4)}")
    if len(v6) != 1:
        missing.append(f"expected exactly one v6 subnet, found {len(v6)}")
    if missing:
        raise NetworkAssertionError(name, missing)
    (s4, g4, _), (s6, g6, _) = v4[0], v6[0]
    if s6.subnet_of(_NAT66_ROOT):
        mode = "nat66"
    elif s6.subnet_of(ULA_ROOT):
        mode = "ula"
    else:
        mode = "routed"
    adopted = NetworkSettings(
        name=name, adopted=True, v4_subnet=s4, v4_gateway=g4,
        v6_mode=mode, v6_subnet=s6, v6_gateway=g6,
    )  # fmt: skip
    assert_network(Settings(network=adopted), docker, check_range=False)
    return adopted


def trusted_cidrs(settings: Settings) -> list[str]:
    """Return the trusted-proxy CIDRs (v4 then v6); the one helper consumers read."""
    return list(settings.network.trusted_proxy_cidrs)
