"""Subnet selection and validation for the default network (ARCH section 10)."""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from stackhull.core.checks import HostProbe

V4Net, V6Net = ipaddress.IPv4Network, ipaddress.IPv6Network
IPNet = V4Net | V6Net

ULA_WARNING = (
    "containers will prefer IPv4 for dual-stack destinations (RFC 6724); "
    "this cannot be overridden on musl-based images"
)

_RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_NAT66_ROOT = ipaddress.ip_network("2001:db8::/32")
# WP-345a: every stack/sidecar nat66 /80 comes from this fixed /48. The core network's /80 is NOT pooled: it is a
# random /48-then-/80 anywhere in ``_NAT66_ROOT`` (2001:db8::/32), so it usually lies outside this /48 by design.
_NAT66_POOL = ipaddress.ip_network("2001:db8::/48")
ULA_ROOT = ipaddress.ip_network("fd00::/8")  # RFC 4193 locally assigned: new `ula` subnets and adoption share it
_GUA_ROOT = ipaddress.ip_network("2000::/3")
_V4_POOL_SECONDS = range(89, 100)  # candidate /24s: 10.<89..99>.<0..255>.0/24, in this order
_PICK_TRIES = 64


@dataclass(frozen=True)
class Taken:
    """Address space in use: host routes, host interface networks, Docker subnets."""

    routes: tuple[IPNet, ...] = ()
    addrs: tuple[IPNet, ...] = ()
    docker: tuple[IPNet, ...] = ()
    avoid: tuple[IPNet, ...] = ()  # ``network.ipam_exclude``: Stackhull never picks inside it; an operator may still choose it

    def clash(self, net: IPNet) -> IPNet | None:
        """Return a used network overlapping ``net``, or ``None``."""
        used = (*self.routes, *self.addrs, *self.docker)
        return next((u for u in used if u.version == net.version and u.overlaps(net)), None)

    def blocks(self, net: IPNet) -> IPNet | None:
        """Return what stops Stackhull from picking ``net``: a used network or an ``avoid`` entry, or ``None``."""
        used = (*self.routes, *self.addrs, *self.docker, *self.avoid)
        return next((u for u in used if u.version == net.version and u.overlaps(net)), None)


def _parse(rows: Iterable[Any], routes: bool) -> list[IPNet]:
    nets: list[IPNet] = []
    for row in rows:
        try:
            if routes:
                if row["dst"] != "default":
                    nets.append(ipaddress.ip_network(row["dst"], strict=False))
            else:
                for ai in row.get("addr_info", []):
                    nets.append(ipaddress.ip_interface(f"{ai['local']}/{ai['prefixlen']}").network)
        except (KeyError, ValueError, AttributeError, TypeError):
            continue  # a row we cannot read must not block setup
    return nets


def taken_from_host(host: HostProbe, docker_subnets: Iterable[str] = ()) -> Taken:
    """Read routes and interface addresses; ``docker_subnets`` are existing Docker networks'."""
    routes = [
        n
        for fam in ("-4", "-6")
        for n in _parse(host.ip_json(fam, "route", "show", "table", "all") or [], True)
    ]
    addrs = _parse(host.ip_json("addr", "show") or [], False)
    docker = [ipaddress.ip_network(s, strict=False) for s in docker_subnets]
    return Taken(tuple(routes), tuple(addrs), tuple(docker))


def gateway_for(subnet: IPNet) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the gateway: the first host address (``.1`` or ``::1``)."""
    return subnet[1]


def pick_v4_subnet(taken: Taken | None = None) -> V4Net:
    """Return the first candidate /24 that overlaps no route, interface or Docker network."""
    taken = taken or Taken()
    for second in _V4_POOL_SECONDS:
        for third in range(256):
            cand = V4Net(f"10.{second}.{third}.0/24")
            if taken.blocks(cand) is None:
                return cand
    hint = " (network.ipam_exclude leaves no room)" if taken.avoid else ""
    raise RuntimeError(f"no free private /24 left in the candidate pool{hint}; pass --v4-subnet")


# -- the one allocator (WP-320): every picker gets its subnets here

KINDS = ("core", "stack", "link", "sidecar")


@dataclass(frozen=True)
class Picked:
    """What :func:`allocate` decided for one owner: ``v4``/``v6`` are ``None`` when not wanted (or not stored)."""

    v4: V4Net | None = None
    v6: V6Net | None = None


def _net(rt: Any) -> Any:
    return getattr(getattr(rt, "settings", None), "network", None)


def exclusions(rt: Any) -> tuple[IPNet, ...]:
    """Return ``network.ipam_exclude`` as networks (empty when the setting does not exist)."""
    return tuple(getattr(_net(rt), "ipam_exclude", None) or ())


def stored_subnets(rt: Any, conn: Any) -> list[tuple[str, IPNet]]:
    """Return ``(owner, subnet)`` for every subnet Stackhull has stored: stack rows, sidecar rows, core and extra networks.

    Owners read ``stack media``, ``sidecar app``, ``core``, ``extra name``: ids only, never an address.
    """
    from stackhull.apps import vpn  # apps import this module

    out: list[tuple[str, IPNet]] = []
    for r in conn.execute("SELECT stack, v4_subnet, v6_subnet FROM stack_networks ORDER BY stack"):
        out += [(f"stack {r['stack']}", ipaddress.ip_network(r[k], strict=False))
                for k in ("v4_subnet", "v6_subnet") if r[k]]  # fmt: skip
    for r in conn.execute("SELECT app_id, address FROM addresses WHERE container = ? ORDER BY app_id, family",
                          (vpn.SIDECAR_NET_CONTAINER,)):  # fmt: skip
        out.append((f"sidecar {r['app_id']}", ipaddress.ip_network(r["address"], strict=False)))
    net = _net(rt)
    out += [("core", n) for n in (getattr(net, "v4_subnet", None), getattr(net, "v6_subnet", None)) if n is not None]
    for e in getattr(net, "extra_networks", None) or ():
        out += [(f"extra {e.name}", n) for n in (e.v4_subnet, e.v6_subnet) if n is not None]
    return out


def taken_for(rt: Any, skip: str | None = None, own_live: Iterable[str] = ()) -> Taken:
    """Return everything a new subnet must avoid.

    The host's routes and interfaces; every Docker network but ``own_live`` (the subnets of the network being
    decided); every stored subnet (:func:`stored_subnets`) but the owner ``skip``; and ``network.ipam_exclude``.
    A daemon that cannot be asked counts as no networks: the stored rows and the host still count.
    """
    from stackhull.docker.controller import DockerUnavailable

    try:
        docker = list(rt.docker.network_subnets())
    except DockerUnavailable:
        docker = []
    for s in own_live:
        if s in docker:
            docker.remove(s)
    docker += [str(n) for who, n in stored_subnets(rt, rt.db.connection()) if who != skip]
    return replace(taken_from_host(rt.host, docker_subnets=docker), avoid=exclusions(rt))


def own_names(rt: Any, kind: str, owner: str) -> tuple[str, str]:
    """Return ``(Docker network name, stored-subnet owner label)`` of one owner."""
    from stackhull.apps import linknet, stacknet, vpn

    if kind == "core":
        return str(rt.settings.network.name), "core"
    if kind == "stack":
        return stacknet.name(owner), f"stack {owner}"
    if kind == "link":
        return linknet.docker_name(owner), f"link {owner}"
    return vpn.sidecar_network(owner), f"sidecar {owner}"


def allocate(rt: Any, kind: str, owner: str, *, v4: bool = True, v6_mode: str = "off") -> Picked:
    """Return the subnets of ``owner`` (``kind``: core, stack, link or sidecar): its stored pick, or a new one.

    The only way a picker gets a subnet. It runs in ``BEGIN IMMEDIATE`` (a caller's transaction is joined), so two
    jobs cannot read the same free space; the caller inserts its row in the same transaction. Rules:

    * a stored pick that overlaps nothing else is returned unchanged;
    * a stored pick that overlaps something else is dropped and picked again (activity ``net.ipam.repicked``)
      only while no Docker network exists for it: a network that exists, that a stored static address sits on, or
      that Docker cannot be asked about is never moved, and the doctor reports the overlap;
    * the owner's own rows and own live subnets are not "taken"; ``core`` is never moved (settings own it);
    * a family that is not stored is picked when wanted: ``v4`` (default), ``v6_mode`` nat66 or ula; a stack that
      has a row keeps a missing v6 (its row was decided once). ``routed`` raises ``ValueError``: no prefix is
      ever invented.

    It takes no lock. It normally runs under ``network`` (``stack_net.allocate_all`` via ``link_net._network_lock``,
    ``app.install``/``app.redeploy`` via ``redeploy._alloc_lock``), but two read-only paths do not hold it: the setup
    job holds only ``setup`` (and ``system.setup`` sorts before ``network``), and ``plan_setup`` is called lock-free
    by the API preflight and the CLI preview. On those paths ``core`` never moves, so nothing is written.
    The stale-pick delete is otherwise the only row it writes.
    """
    from stackhull.apps import vpn
    from stackhull.core import activity
    from stackhull.docker.controller import DockerUnavailable

    if kind not in KINDS:
        raise ValueError(f"unknown allocation kind {kind!r}")
    name, label = own_names(rt, kind, owner)
    with rt.db.transaction() as conn:
        mine: dict[str, Any] = {"v4": None, "v6": None}
        for who, n in stored_subnets(rt, conn):
            if who == label:
                mine["v6" if n.version == 6 else "v4"] = n
        try:
            live = rt.docker.network_inspect(name)
            known = True
        except DockerUnavailable:
            live, known = None, False
        own_live = [str(c["Subnet"]) for c in ((live or {}).get("IPAM") or {}).get("Config") or [] if c.get("Subnet")]
        taken: list[Taken] = []  # read lazily: an unchanged pick of a live network needs no probe of the host

        def read() -> Taken:
            if not taken:
                taken.append(taken_for(rt, label, own_live))
            return taken[0]

        stored = any(mine.values())
        fixed = live is not None or not known or kind == "core" or (
            kind == "stack" and conn.execute(  # a stored static address sits on the network: it is in use
                "SELECT 1 FROM addresses WHERE network = ? AND container != ? LIMIT 1",
                (name, vpn.SIDECAR_NET_CONTAINER)).fetchone() is not None)  # fmt: skip
        was: str | None = None
        if stored and not fixed and any(n is not None and read().blocks(n) is not None for n in mine.values()):
            was = ", ".join(str(n) for n in mine.values() if n is not None)
            if kind == "stack":
                conn.execute("DELETE FROM stack_networks WHERE stack = ?", (owner,))
            else:
                conn.execute("DELETE FROM addresses WHERE app_id = ? AND container = ?",
                             (owner, vpn.SIDECAR_NET_CONTAINER))  # fmt: skip
            if v6_mode == "off" and mine["v6"] is not None:  # keep the family it had
                v6_mode = "ula" if mine["v6"].subnet_of(ULA_ROOT) else "nat66"
            v4, mine, stored = v4 or mine["v4"] is not None, {"v4": None, "v6": None}, False
        keep_row = kind == "stack" and stored  # a stack row was decided once: a missing v6 stays missing
        if v4 and mine["v4"] is None and not keep_row:
            mine["v4"] = pick_v4_subnet(read())
        if v6_mode != "off" and mine["v6"] is None and not keep_row:
            # WP-345a: stack and sidecar picks share one persisted ULA /48 (nat66 carves the fixed /48).
            # ``core`` stays a random /48: ``plan_setup`` is "no side effects beyond reads" and must not
            # persist a pool; a core+ula host's /48 is derived later from the core subnet.
            pool = pool_for(rt, v6_mode) if kind in ("stack", "sidecar") else None
            mine["v6"] = pick_v6_subnet(v6_mode, read(), pool=pool)
        if was is not None:
            new = ", ".join(str(n) for n in mine.values() if n is not None)
            activity.record(rt.db, actor="system", action="net.ipam.repicked", target=label,
                            detail={"old": was, "new": new})  # fmt: skip
        return Picked(mine["v4"], mine["v6"])


def validate_v4_subnet(value: str | V4Net, taken: Taken | None = None) -> V4Net:
    """Check an operator-supplied v4 subnet (RFC 1918, /16 to /28, no overlap)."""
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"invalid v4 subnet {value!r}: {exc}") from None
    if not isinstance(net, V4Net):
        raise ValueError(f"{net} is not an IPv4 subnet")
    if not any(net.subnet_of(p) for p in _RFC1918):
        raise ValueError(f"{net} is not an RFC 1918 private subnet")
    if not 16 <= net.prefixlen <= 28:
        raise ValueError(f"{net}: the prefix length must be between /16 and /28")
    if (hit := (taken or Taken()).clash(net)) is not None:
        raise ValueError(f"{net} overlaps {hit}, already in use on this host")
    return net


def pick_v6_subnet(
    mode: str, taken: Taken | None = None, *, pool: V6Net | None = None,
    bits: Callable[[int], int] = secrets.randbits,
) -> V6Net | None:
    """Pick a /80 for ``nat66`` or ``ula``; ``off`` gives ``None``, ``routed`` raises.

    With ``pool`` (a /48 of the same family) the pick is deterministic: the first free /80 inside it
    (walking the pool's /64s, then the /80s inside each; a taken net of /64 or wider skips its /64s, WP-345a). Without one it is the old random /48-then-first-/80.
    """
    if mode == "off":
        return None
    if mode == "routed":
        raise ValueError("v6 mode 'routed' needs an operator-supplied --v6-subnet")
    if mode not in ("nat66", "ula"):
        raise ValueError(f"unknown v6 mode {mode!r}")
    taken = taken or Taken()
    if pool is not None:
        pool = ipaddress.ip_network(pool, strict=False)
        base = int(pool.network_address)
        used = [u for u in (*taken.routes, *taken.addrs, *taken.docker, *taken.avoid)
                if u.version == 6 and u.overlaps(pool)]  # fmt: skip
        wide = [u for u in used if u.prefixlen <= 64]  # one of these blocks a whole /64 at once
        narrow = [u for u in used if u.prefixlen > 64]
        for j in range(1 << 16):  # every /64 of the /48, then every /80 of that /64
            row = V6Net((base | (j << 64), 64))
            if any(u.overlaps(row) for u in wide):
                continue
            for i in range(1 << 16):
                cand = V6Net((base | (j << 64) | (i << 48), 80))
                if not any(u.overlaps(cand) for u in narrow):
                    return cand
        raise RuntimeError(f"no free /80 left in {pool}; pass --v6-subnet")
    for _ in range(_PICK_TRIES):
        if mode == "nat66":
            base = int(_NAT66_ROOT.network_address) | (bits(48) << 48)
        else:  # RFC 4193: fd + a 40-bit global ID is a /48; use its first /80
            base = (0xFD << 120) | (bits(40) << 80)
        cand = V6Net((base, 80))
        if taken.blocks(cand) is None:
            return cand
    raise RuntimeError("could not find a free IPv6 subnet; pass --v6-subnet")


def pool_for(
    rt: Any, mode: str, *, persist: bool = True, bits: Callable[[int], int] = secrets.randbits
) -> V6Net | None:
    """Return the /48 a new v6 pick comes from (WP-345a): ``None`` for ``off``/``routed``.

    ``nat66`` always carves the fixed :data:`_NAT66_POOL`. ``ula`` uses ``network.ula_pool`` when set, else the
    /48 of a ULA core subnet longer than /48, else one random ULA /48 (not overlapping the core) persisted
    (``persist``) as ``network.ula_pool``. That write joins the caller's transaction (``core/db.py`` nests); it
    records one ``settings.update`` row per host, ever. Its listeners run too: the scheduler marks dirty, and the
    edge listener (``lifecycle/edge.py``) fires on the ``network`` group and, when a domain is set, submits one
    ``edge.apply`` job (``trigger_apply``) inside the open transaction.
    """
    if mode in ("off", "routed"):
        return None
    if mode == "nat66":
        return _NAT66_POOL
    if mode != "ula":
        raise ValueError(f"unknown v6 mode {mode!r}")
    net = _net(rt)
    known = getattr(net, "ula_pool", None)
    if known is not None:
        return V6Net(ipaddress.ip_network(str(known), strict=False))
    core = getattr(net, "v6_subnet", None)
    if core is not None:
        core = ipaddress.ip_network(core, strict=False)
        if isinstance(core, V6Net) and core.subnet_of(ULA_ROOT) and core.prefixlen > 48:
            return core.supernet(new_prefix=48)  # a /48 (or wider) core would block its own pool: pick a fresh one
    for _ in range(_PICK_TRIES):  # bounded: a core of fd00::/8 or wider overlaps every ULA /48
        pool = V6Net(((0xFD << 120) | (bits(40) << 80), 48))
        if core is None or not isinstance(core, V6Net) or not pool.overlaps(core):
            break
    else:
        raise RuntimeError("could not find a free ULA /48 outside the core v6 subnet; set network.ula_pool")
    if persist:
        store = getattr(rt, "store", None)
        if store is not None:  # ``rt.settings`` is the loaded model here; the store owns the write
            store.update("network", {"ula_pool": str(pool)}, actor="system")
    return pool


def validate_v6_subnet(
    mode: str, value: str | V6Net | None, taken: Taken | None = None
) -> V6Net | None:
    """Check an operator-supplied v6 subnet for ``mode``; ``off`` accepts none."""
    if mode == "off":
        if value is not None:
            raise ValueError("--v6-subnet cannot be combined with --v6-mode off")
        return None
    if value is None:
        raise ValueError(f"v6 mode {mode!r} needs a v6 subnet")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"invalid v6 subnet {value!r}: {exc}") from None
    if not isinstance(net, V6Net):
        raise ValueError(f"{net} is not an IPv6 subnet")
    taken = taken or Taken()
    if mode == "nat66":
        ok, rule, lengths = net.subnet_of(_NAT66_ROOT), "inside 2001:db8::/32", (64, 80)
    elif mode == "ula":
        ok, rule, lengths = net.subnet_of(ULA_ROOT), "inside fd00::/8 (RFC 4193)", (48, 80)
    elif mode == "routed":
        ok = net.subnet_of(_GUA_ROOT) and not net.overlaps(_NAT66_ROOT)
        rule, lengths = "inside 2000::/3 and outside 2001:db8::/32", (64, 80)
        if any(a.version == 6 and a.overlaps(net) for a in taken.addrs):
            raise ValueError(f"{net} is already assigned on a host interface")
    else:
        raise ValueError(f"unknown v6 mode {mode!r}")
    if not ok:
        raise ValueError(f"{net} must lie {rule} for v6 mode {mode!r}")
    low, high = lengths
    if not low <= net.prefixlen <= high:
        raise ValueError(f"{net}: the prefix length must be between /{low} and /{high}")
    if (hit := taken.clash(net)) is not None:
        raise ValueError(f"{net} overlaps {hit}, already in use on this host")
    return net


# -- static addresses on the default network (WP-18): one validator, used by every caller

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
_AUTO_TRIES = 1 << 16


@dataclass(frozen=True)
class AddressSpace:
    """One family of the default network, with what already holds addresses in it.

    ``allocated`` maps an address to its ``addresses`` row holder (``"app/container"``);
    ``live`` maps an address to the container that holds it on the real network.
    """

    subnet: IPNet
    gateway: IPAddr
    ip_range: IPNet | None = None
    allocated: Mapping[IPAddr, str] = field(default_factory=dict)
    live: Mapping[IPAddr, str] = field(default_factory=dict)


def _errors(space: AddressSpace, ip: IPAddr, owner: str | None) -> list[str]:
    net, out = space.subnet, []
    if ip.version != net.version:
        return [f"{ip} is an IPv{ip.version} address; this network family is IPv{net.version}"]
    if ip not in net:
        return [f"{ip} is outside the subnet {net}"]
    if ip == net.network_address:
        out.append(f"{ip} is the network address of {net}")
    elif net.version == 4 and ip == net.broadcast_address:
        out.append(f"{ip} is the broadcast address of {net}")
    if ip == space.gateway:
        out.append(f"{ip} is the gateway")
    if space.ip_range is not None and ip in space.ip_range:
        out.append(f"{ip} is inside the dynamic pool {space.ip_range}")
    holder = space.allocated.get(ip)
    if holder is not None and holder != owner:
        out.append(f"{ip} is already allocated to {holder}")
    live = space.live.get(ip)
    if live is not None:
        out.append(f"{ip} is in use by the running container {live}")
    return out


def validate_static_address(
    network: AddressSpace, family: str, address: str, *, owner: str | None = None
) -> list[str]:
    """Return the reasons ``address`` cannot be a static address (empty when valid).

    ``family`` is ``"v4"`` or ``"v6"``; ``owner`` (``"app/container"``) is the row holder whose
    own current allocation does not count as a clash. This is the only such validator.
    """
    want = 4 if family == "v4" else 6
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return [f"{address!r} is not an IP address"]
    if want != network.subnet.version:
        return [f"the network has no {family} subnet"]
    if ip.version != want:
        return [f"{ip} is an IPv{ip.version} address but the family is {family}"]
    return _errors(network, ip, owner)


def allocate_address(
    network: AddressSpace, family: str, app_id: str, container: str, requested: str,
    *, owner: str | None = None,
) -> str:  # fmt: skip
    """Return the literal address for ``requested`` (``"auto"`` or an address); raise ValueError.

    ``auto`` walks down from the highest address, skipping everything ``validate_static_address``
    rejects and jumping below the dynamic pool wherever it sits, so it never lands in it.
    """
    who = owner or f"{app_id}/{container}"
    if requested != "auto":
        if errs := validate_static_address(network, family, requested, owner=who):
            raise ValueError("; ".join(errs))
        return str(ipaddress.ip_address(requested.strip()))
    net, pool = network.subnet, network.ip_range
    ip = net.broadcast_address if net.version == 6 else net.broadcast_address - 1
    for _ in range(_AUTO_TRIES):
        if pool is not None and ip in pool:
            if pool.network_address <= net.network_address:
                break
            ip = pool.network_address - 1
        if ip <= net.network_address:
            break
        if not _errors(network, ip, who):
            return str(ip)
        ip -= 1
    raise ValueError(f"no free static {family} address left in {net}")


def address_space(
    net: Any, family: str, rows: Iterable[Any] = (), inspect: dict | None = None,
    ignore: Iterable[str] = (),
) -> AddressSpace | None:  # fmt: skip
    """Build the ``AddressSpace`` of ``family`` (``None`` when it has no subnet).

    Inputs are NetworkSettings, the ``addresses`` rows and a ``docker network inspect`` dict.

    Containers named in ``ignore`` (the app being allocated) are left out of ``live``.
    """
    v6_on = getattr(net, "v6_mode", "nat66") != "off"  # an extra network has no v6_mode
    subnet = net.v4_subnet if family == "v4" else (net.v6_subnet if v6_on else None)
    if subnet is None:
        return None
    gateway = (net.v4_gateway if family == "v4" else net.v6_gateway) or gateway_for(subnet)
    pools = ((inspect or {}).get("IPAM") or {}).get("Config") or []
    ip_range = next(
        (ipaddress.ip_network(p["IPRange"], strict=False) for p in pools
         if p.get("IPRange") and ipaddress.ip_network(p["Subnet"], strict=False) == subnet),
        None,
    )  # fmt: skip
    allocated = {
        ipaddress.ip_address(r["address"]): f"{r['app_id']}/{r['container']}"
        for r in rows if r["family"] == family
    }  # fmt: skip

    skip: set[str] = set(ignore)
    live: dict[IPAddr, str] = {}
    key = "IPv4Address" if family == "v4" else "IPv6Address"
    for ep in ((inspect or {}).get("Containers") or {}).values():
        if ep.get("Name") in skip:
            continue
        text = ep.get(key) or ""
        if text:
            live[ipaddress.ip_interface(text).ip] = ep.get("Name", "?")
    return AddressSpace(subnet, gateway, ip_range, allocated, live)
