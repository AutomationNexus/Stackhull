"""Facts the DNS desired state is built from: the NAT's public IPv4, the host's global IPv6, the v4 proof (ADR-085).

Nothing here writes to the zone. The only outside call is ``GET https://<v4 resolver>/cdn-cgi/trace`` (D23); no
domain, token or header is sent. Logs carry ports and counts only, never an address or a name.
"""

from __future__ import annotations

import ipaddress
import logging
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from stackhull.core.db import now_iso
from stackhull.dns import store
from stackhull.net import forward, preflight

log = logging.getLogger(__name__)

TRACE_TIMEOUT = 5.0
PROOF_VALID_S = 24 * 3600  # an ``ok`` proof stays valid this long
STREAK = 3  # counted runs without a success before a port reads ``no``
FAIL_GAP_S = 3600  # a run counts toward the streak only this long after the last counted one
PortKey = tuple[int, str]
BRIDGE_PREFIXES = ("docker", "br-", "veth", "cni", "flannel", "virbr")


@dataclass(frozen=True)
class Fact:
    """A learned value: ``stale`` means the last fetch failed and ``value`` is the cached one."""

    value: str | None
    stale: bool = False
    at: str | None = None

    @property
    def fresh(self) -> bool:
        """Known and fetched on this run."""
        return self.value is not None and not self.stale


@dataclass(frozen=True)
class Facts:
    """Everything ``desired_records`` needs; ``nat4`` maps ``(port, proto)`` to ok | no | unknown."""

    public_v4: Fact = field(default_factory=lambda: Fact(None))
    host_v6: ipaddress.IPv6Address | None = None
    nat4: dict[PortKey, str] = field(default_factory=dict)


def trace_url() -> str:
    """Return the v4 echo URL, built from the IPv4 entry of ``TUNNEL_PROBE_HOSTS`` (no new address literal)."""
    return f"https://{preflight.TUNNEL_PROBE_HOSTS[0]}/cdn-cgi/trace"


def _fetch_trace(url: str) -> str:
    with urllib.request.urlopen(url, timeout=TRACE_TIMEOUT) as resp:  # noqa: S310  # nosec B310 - fixed https URL
        return resp.read(4096).decode("ascii", "replace")


def parse_trace(text: str) -> str | None:
    """Return the ``ip=`` value when it is a global unicast IPv4, else ``None``."""
    for line in text.splitlines():
        k, _, v = line.partition("=")
        if k.strip() == "ip":
            try:
                ip = ipaddress.IPv4Address(v.strip())
            except ValueError:
                return None
            return str(ip) if forward.routable(ip) else None
    return None


def public_v4(rt: Any, fetch: Callable[[str], str] | None = None) -> Fact:
    """Learn the NAT's public IPv4; on any failure return the cached value marked stale."""
    try:
        got = parse_trace((fetch or _fetch_trace)(trace_url()))
    except Exception:  # a failed fetch keeps the cached address
        got = None
    if got is not None:
        stamp = now_iso()
        store.set_state(rt.db, "public_v4", got)
        store.set_state(rt.db, "public_v4_at", stamp)
        store.set_state(rt.db, "public_v4_stale", "0")
        return Fact(got, False, stamp)
    log.info("dns: the public IPv4 could not be learned this run")
    store.set_state(rt.db, "public_v4_stale", "1")  # for the status page: the cached value is stale
    return Fact(store.get_state(rt.db, "public_v4"), True, store.get_state(rt.db, "public_v4_at"))


def host_v6(rt: Any) -> ipaddress.IPv6Address | None:
    """Return the host's stable global IPv6, or ``None`` (v6 off, or none exists).

    Same interface query as ``certs.preflight.host_addresses`` (``ip -j -6 addr show``), kept with its flags so
    temporary (privacy), deprecated and non-global (ULA, link-local) addresses are skipped.
    """
    if rt.settings.network.v6_mode == "off":
        return None
    rows = rt.host.ip_json("-6", "addr", "show") or []
    cs_net = rt.settings.network.v6_subnet
    found: list[ipaddress.IPv6Address] = []
    for row in rows:
        if str(row.get("ifname", "")).startswith(BRIDGE_PREFIXES):
            continue  # a Docker bridge (routed v6 mode gives it a global address), never the host's own
        for a in row.get("addr_info", []):
            if not a.get("local") or a.get("temporary") or a.get("deprecated") or a.get("scope", "global") != "global":
                continue
            try:
                ip = ipaddress.IPv6Address(a["local"])
            except ValueError:
                continue
            if cs_net is not None and ip in ipaddress.IPv6Network(str(cs_net)):
                continue  # the Stackhull Docker network's gateway, not the host
            if forward.routable(ip):
                found.append(ip)
    return min(found) if found else None


def prefix64(addr: ipaddress.IPv6Address) -> ipaddress.IPv6Network:
    """Return the /64 an address sits in."""
    return ipaddress.IPv6Network((int(addr) >> 64 << 64, 64))


def from_suffix(prefix: ipaddress.IPv6Network | ipaddress.IPv6Address, suffix: str) -> ipaddress.IPv6Address:
    """Join a /64 (or an address in it) with an interface id: ``::1`` becomes ``<prefix>::1``."""
    net = prefix if isinstance(prefix, ipaddress.IPv6Network) else prefix64(prefix)
    low = int(ipaddress.IPv6Address(suffix)) & ((1 << 64) - 1)
    return ipaddress.IPv6Address(int(net.network_address) | low)


def _age_s(stamp: str | None) -> float | None:
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(str(stamp))).total_seconds()
    except (TypeError, ValueError):
        return None


def _count_miss(rt: Any, name: str) -> int:
    """Count one run without a success (spaced ``FAIL_GAP_S`` apart); return the streak."""
    n = int(store.get_state(rt.db, f"nat4_fails:{name}") or 0)
    age = _age_s(store.get_state(rt.db, f"nat4_fail_at:{name}"))
    if age is None or age >= FAIL_GAP_S:
        n += 1
        store.set_state(rt.db, f"nat4_fails:{name}", str(n))
        store.set_state(rt.db, f"nat4_fail_at:{name}", now_iso())
    return n


def _valid(raw: str | None) -> bool:
    state, _, at = (raw or "").partition("|")
    age = _age_s(at)
    return state == "ok" and age is not None and age < PROOF_VALID_S


def nat4_proof(
    rt: Any, ports: Iterable[PortKey], v4: Fact | None = None, prober: Any = None, *, count: bool = True
) -> dict[PortKey, str]:
    """Prove, per port, that the NAT's public IPv4 reaches this host (hairpin with an identity proof).

    ``ok`` stays valid 24 h. One inconclusive run is ``unknown``; ``no`` only after ``STREAK`` counted runs
    without a success while the public v4 is known and fresh. Without a fresh v4 everything is ``unknown``.
    ``count=False`` (a run triggered by an install, a redeploy or an edge apply) may record a success but never
    counts a miss toward the streak (the ``may_break=False`` rule of ``net.forward``).
    """
    v4 = v4 or public_v4(rt)
    wanted = sorted(set(ports))
    out: dict[PortKey, str] = {k: "unknown" for k in wanted}
    if not v4.fresh or not wanted:
        return out
    prober = prober or forward.Prober(rt, rt.host)
    by_port = {(t.port, t.proto): t for t in reversed(forward.targets(rt))}
    mine = forward.host_ips(prober.host)
    leaves = forward.expected_leaves(rt)
    for key in wanted:
        name = f"{key[0]}/{key[1]}"
        t = by_port.get(key)
        if t is None:
            continue  # no live target for this port: nothing was tested, so nothing is counted
        try:
            ok = bool(prober.inside(t, [v4.value], mine, leaves))
        except Exception:  # a probe error says nothing about the NAT
            if _valid(store.get_state(rt.db, f"nat4:{name}")):
                out[key] = "ok"
            continue
        if ok:
            store.set_state(rt.db, f"nat4:{name}", f"ok|{now_iso()}")
            store.set_state(rt.db, f"nat4_fails:{name}", "0")
            out[key] = "ok"
            continue
        streak = _count_miss(rt, name) if count else int(store.get_state(rt.db, f"nat4_fails:{name}") or 0)
        if _valid(store.get_state(rt.db, f"nat4:{name}")):
            out[key] = "ok"  # a proof younger than 24 h still stands
        elif streak >= STREAK:
            out[key] = "no"
    return out


def gather(
    rt: Any, ports: Iterable[PortKey], fetch: Callable[[str], str] | None = None, prober: Any = None, *,
    count: bool = True,
) -> Facts:
    """Collect all facts for one desired-state run (``count``: see ``nat4_proof``)."""
    v4 = public_v4(rt, fetch)
    return Facts(v4, host_v6(rt), nat4_proof(rt, ports, v4, prober, count=count))
