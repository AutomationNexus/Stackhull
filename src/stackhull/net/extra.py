"""Extra Docker networks and ``gw_priority``: validate, create, delete, attach (WP-19, ARCH 10).

``validate`` and ``validate_attachments`` return ``Finding`` lists (``fail`` blocks, ``warn``
informs); neither writes anything. ``create`` and ``delete`` touch only Stackhull-labelled networks.
The default bridge and its ``<id>`` alias always stay on every service (LINKS section 6).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.apps import vpn
from stackhull.core.settings import ExtraNetwork, Settings
from stackhull.docker.controller import MANAGED_LABEL, DockerUnavailable, managed_labels
from stackhull.net import ipam
from stackhull.net.network import (
    NETWORK_LABEL,
    NetworkAssertionError,
    NetworkConflict,
    _live_pools,
)
from stackhull.net.preflight import supports_gw_priority

SYSFS_ROOT = Path("/sys/class/net")
_REFUSED = re.compile(r"^(lo|docker0|br-.+|veth.*)$")
_VLAN = re.compile(r"^(.+)\.(\d{1,4})$")
_KEYS = frozenset({"network", "container", "gw_priority", "ipv4_address", "ipv6_address"})
_FAMILIES = (("v4", "ipv4_address"), ("v6", "ipv6_address"))
_NOT_GUA = tuple(ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10"))
UPGRADE_HINT = "gw_priority needs Docker Engine >= 28 and Compose >= 2.33: upgrade Docker"
DYNAMIC_HINT = "give the network an ip_range (detach first) or use a static address"


@dataclass(frozen=True)
class Finding:
    """One validation result; ``path`` is the options field it concerns."""

    status: str  # "fail" | "warn"
    code: str
    message: str
    hint: str | None = None
    path: str = ""

    @property
    def text(self) -> str:
        """The message with its hint."""
        return self.message + (f" ({self.hint})" if self.hint else "")


@dataclass(frozen=True)
class Attachment:
    """One ``network.attach[]`` entry; addresses are ``"auto"``, a literal or ``None``."""

    network: str
    container: str = "main"
    gw_priority: int | None = None
    ipv4: str | None = None
    ipv6: str | None = None

    def address(self, family: str) -> str | None:
        """Return the requested address of ``family`` (``v4``/``v6``)."""
        return self.ipv4 if family == "v4" else self.ipv6


def _subnet(extra: ExtraNetwork, family: str) -> Any:
    return getattr(extra, f"{family}_subnet")


def _range(extra: ExtraNetwork, family: str) -> Any:
    return getattr(extra, f"{family}_ip_range")


def _l2ish(extra: ExtraNetwork) -> bool:
    return extra.driver in ("macvlan", "ipvlan")


def _parent(extra: ExtraNetwork, sysfs: Path) -> list[Finding]:
    name = extra.parent or ""
    out: list[Finding] = []
    vlan = _VLAN.match(name)
    base = vlan.group(1) if vlan and 1 <= int(vlan.group(2)) <= 4094 else name
    for n in dict.fromkeys((name, base)):
        if _REFUSED.match(n):
            return [Finding("fail", "parent_refused", f"{n} cannot be a parent interface",
                            "use the physical NIC or a VLAN of it", "parent")]  # fmt: skip
    here = (sysfs / name).exists()
    if not here and not (sysfs / base).exists():
        return [Finding("fail", "parent_missing", f"interface {name} does not exist on this host",
                        None, "parent")]  # fmt: skip
    if extra.driver == "macvlan" and (sysfs / base / "wireless").exists():
        out.append(Finding("fail", "parent_wireless", f"{base} is wireless; macvlan fails on Wi-Fi",
                           "use ipvlan l2", "parent"))  # fmt: skip
    try:
        state = (sysfs / (name if here else base) / "operstate").read_text().strip()
    except OSError:
        state = ""
    if state not in ("", "up", "unknown"):
        out.append(Finding("warn", "parent_down", f"{name} is {state}, so the network has no uplink",
                           None, "parent"))  # fmt: skip
    return out


def settings_rt(settings: Settings) -> Any:
    """Adapt settings to the runtime shape ``ipam.stored_subnets`` reads."""
    return SimpleNamespace(settings=settings)


def _overlaps(extra: ExtraNetwork, settings: Settings, docker: Any, host: Any, db: Any = None) -> list[Finding]:
    out: list[Finding] = []
    live = docker.network_inspect(extra.name)
    mine = live is not None and managed_labels(live.get("Labels"))
    own = {s for s, _, _ in _live_pools(live)} if mine else set()
    net = settings.network
    taken = ipam.taken_from_host(host) if host is not None and extra.driver == "bridge" else None
    for fam in ("v4", "v6"):
        subnet = _subnet(extra, fam)
        if subnet is None:
            continue
        used: list[tuple[str, Any, Any]] = [("the default network", getattr(net, f"{fam}_subnet"), None)]
        used += [(f"extra network {o.name}", _subnet(o, fam), o) for o in net.extra_networks
                 if o.name != extra.name]  # fmt: skip
        used += [("a Docker network", n, None) for n in
                 (ipaddress.ip_network(s, strict=False) for s in docker.network_subnets())
                 if n not in own]  # fmt: skip
        if db is not None:  # WP-320: the stack networks and the sidecar networks Stackhull stored; ipam_exclude is allowed here
            used += [(f"the {who} network", n, None) for who, n in ipam.stored_subnets(settings_rt(settings), db.connection())
                     if who.split()[0] in ("stack", "sidecar") and n.version == subnet.version]  # fmt: skip
        seen: set[Any] = set()
        for who, other, o in used:
            if other is None or other in seen or other.version != subnet.version:
                continue
            if other.overlaps(subnet):
                seen.add(other)
                shared = o is not None and _l2ish(o) and _l2ish(extra) and o.parent == extra.parent
                code = "parent_subnet_in_use" if shared else "subnet_overlap"
                msg = f"{subnet} overlaps {who} ({other})"
                if shared:
                    msg = f"{o.name} already uses {extra.parent} with an overlapping subnet {other}"  # type: ignore[union-attr]
                out.append(Finding("fail", code, msg, None, f"{fam}_subnet"))
        if taken is not None and (clash := taken.clash(subnet)) is not None:
            out.append(Finding("fail", "host_route_overlap", f"{subnet} overlaps the host route {clash}",
                               None, f"{fam}_subnet"))  # fmt: skip
    return out


def validate(
    extra: ExtraNetwork, settings: Settings, docker: Any, sysfs: Path = SYSFS_ROOT, *,
    host: Any = None, db: Any = None,
) -> list[Finding]:  # fmt: skip
    """Check the host and Docker side of ``extra`` (the model checked its shape). Writes nothing."""
    out: list[Finding] = []
    if extra.name == settings.network.name:
        out.append(Finding("fail", "name_reserved", f"{extra.name} is the default network", None, "name"))
    if extra.v4_subnet is None and extra.v6_subnet is None:
        out.append(Finding("fail", "no_subnet", "give the network a v4 or v6 subnet", None, "v4_subnet"))
    if extra.driver == "ipvlan" and extra.ipvlan_mode == "l3" and (extra.v4_gateway or extra.v6_gateway):
        out.append(Finding("fail", "l3_gateway", "ipvlan l3 has no gateway", "remove the gateway", "v4_gateway"))
    for fam in ("v4", "v6"):
        rng, subnet = _range(extra, fam), _subnet(extra, fam)
        if rng is not None and subnet is not None and not rng.subnet_of(subnet):
            out.append(Finding("fail", "ip_range_outside", f"{rng} is outside {subnet}", None, f"{fam}_ip_range"))
    if _l2ish(extra):
        out += _parent(extra, sysfs)
    try:
        live = docker.network_inspect(extra.name)
        if live is not None and not managed_labels(live.get("Labels")):
            out.append(Finding("fail", "foreign_network", f"a Docker network named {extra.name} already exists",
                               "choose another name; Stackhull never takes over a network it did not create", "name"))  # fmt: skip
        out += _overlaps(extra, settings, docker, host, db)
    except DockerUnavailable:
        out.append(Finding("fail", "docker_unavailable", "Docker is not reachable", None, ""))
    return out


def network_spec(extra: ExtraNetwork) -> dict[str, Any]:
    """Return the Docker create arguments (pure)."""
    pools = []
    for fam in ("v4", "v6"):
        if (subnet := _subnet(extra, fam)) is None:
            continue
        pool = {"subnet": str(subnet)}
        if gw := getattr(extra, f"{fam}_gateway"):
            pool["gateway"] = str(gw)
        if rng := _range(extra, fam):
            pool["ip_range"] = str(rng)
        pools.append(pool)
    options: dict[str, str] = {}
    if _l2ish(extra):
        options["parent"] = str(extra.parent)
    if extra.driver == "ipvlan":
        options["ipvlan_mode"] = extra.ipvlan_mode
    return {"driver": extra.driver, "enable_ipv6": extra.v6_subnet is not None, "ipam": pools,
            "labels": {MANAGED_LABEL: "true", NETWORK_LABEL: "extra"}, "options": options}  # fmt: skip


def assert_extra(extra: ExtraNetwork, docker: Any) -> dict:
    """Compare the live network with ``extra`` (R15: ``EnableIPv6`` and both subnets); fail closed."""
    live = docker.network_inspect(extra.name)
    if live is None:
        raise NetworkAssertionError(extra.name, ["network does not exist"])
    bad, pools = [], _live_pools(live)
    if live.get("Driver") != extra.driver:
        bad.append(f"driver is {live.get('Driver')!r}, expected {extra.driver!r}")
    want_v6 = extra.v6_subnet is not None
    if bool(live.get("EnableIPv6")) != want_v6:
        bad.append(f"EnableIPv6 is {bool(live.get('EnableIPv6'))}, expected {want_v6}")
    for fam in ("v4", "v6"):
        subnet, gw = _subnet(extra, fam), getattr(extra, f"{fam}_gateway")
        if subnet is not None and not any(s == subnet and (gw is None or g == gw) for s, g, _ in pools):
            bad.append(f"{fam} IPAM does not carry {subnet}")
    if bad:
        raise NetworkAssertionError(extra.name, bad)
    return live


def create(extra: ExtraNetwork, docker: Any) -> str:
    """Create the network and assert it; returns ``created`` or ``unchanged``. Fails closed."""
    live = docker.network_inspect(extra.name)
    if live is not None:
        if not managed_labels(live.get("Labels")):
            raise NetworkConflict(f"a network named {extra.name} exists and is not managed")
        assert_extra(extra, docker)
        return "unchanged"
    docker.network_create(extra.name, **network_spec(extra))
    try:
        assert_extra(extra, docker)
    except NetworkAssertionError:
        docker.network_remove(extra.name)
        raise
    return "created"


def delete(name: str, docker: Any) -> str:
    """Remove a Stackhull-labelled network; returns ``removed`` or ``absent``."""
    live = docker.network_inspect(name)
    if live is None:
        return "absent"
    if not managed_labels(live.get("Labels")):
        raise NetworkConflict(f"network {name} is not managed by Stackhull")
    docker.network_remove(name)
    return "removed"


def attachments_of(options: Any) -> list[Attachment]:
    """Return the ``network.attach[]`` entries of an options dict (tolerant; validation is separate)."""
    group = (options or {}).get("network")
    entries = group.get("attach") if isinstance(group, dict) else None
    return [
        Attachment(str(e.get("network")), e.get("container") or "main", e.get("gw_priority"),
                   e.get("ipv4_address"), e.get("ipv6_address"))
        for e in entries or [] if isinstance(e, dict)
    ]  # fmt: skip


def without_network(options: Any, name: str) -> dict[str, Any]:
    """Return ``options`` minus every attachment to ``name`` (the ``attach`` key goes when empty)."""
    out = dict(options or {})
    group = dict(out.get("network") or {})
    keep = [e for e in group.get("attach") or [] if not (isinstance(e, dict) and e.get("network") == name)]
    group["attach"] = keep
    if not keep:
        del group["attach"]
    if group:
        out["network"] = group
    else:
        out.pop("network", None)
    return out


def space_of(extra: ExtraNetwork, family: str, rows: Any = (), inspect: dict | None = None,
             ignore: Any = ()) -> Any:  # fmt: skip
    """Return the ``ipam.AddressSpace`` of one family of ``extra`` (``None`` without a subnet)."""
    space = ipam.address_space(extra, family, rows, inspect, ignore)
    return None if space is None else replace(space, ip_range=_range(extra, family))


def _gua(subnet: Any) -> bool:
    return subnet.version == 6 and not any(subnet.subnet_of(n) for n in _NOT_GUA)


def standing_warnings(extra: ExtraNetwork, static_v6: bool) -> list[Finding]:
    """Return the warnings that belong to the network itself (``cs network extra list``, the panel)."""
    out: list[Finding] = []
    if extra.driver == "macvlan" or (extra.driver == "ipvlan" and extra.ipvlan_mode == "l2"):
        out.append(Finding("warn", "host_isolation", f"the host cannot reach containers on {extra.name} directly "
                           f"({extra.driver} limitation)", "add a host shim interface by hand", ""))  # fmt: skip
    if static_v6 and _l2ish(extra) and extra.v6_subnet is not None and _gua(extra.v6_subnet):
        out.append(Finding("warn", "v6_prefix_may_rotate", f"{extra.name} has a global IPv6 prefix; a static "
                           "address in it breaks when the ISP rotates the prefix", None, ""))  # fmt: skip
    return out


def validate_attachments(rt: Any, m: Any, entries: Any, options: Any = None) -> list[Finding]:
    """Check an app's ``network.attach[]``; ``rt`` gives settings, Docker and the DB. Writes nothing."""
    if not isinstance(entries, list):
        return [Finding("fail", "attach_shape", "must be a list", None, "network.attach")]
    extras = {e.name: e for e in rt.settings.network.extra_networks}
    out: list[Finding] = []
    spaces: dict[tuple[str, str], Any] = {}
    seen: set[tuple[str, str]] = set()
    by_container: dict[str, list[Attachment]] = {}
    gw_ok = None
    ignore = [f"cs-{m.id if k == 'main' else f'{m.id}-{k}'}" for k in m.all_containers]

    def space(extra: ExtraNetwork, fam: str) -> Any:
        if (extra.name, fam) not in spaces:
            rows = [dict(r) for r in rt.db.connection().execute(
                "SELECT * FROM addresses WHERE network = ? AND app_id != ?", (extra.name, m.id))]  # fmt: skip
            try:
                inspect = rt.docker.network_inspect(extra.name) or {}
            except DockerUnavailable:
                inspect = {}
            spaces[(extra.name, fam)] = space_of(extra, fam, rows, inspect, ignore)
        return spaces[(extra.name, fam)]

    for i, e in enumerate(entries):
        p = f"network.attach[{i}]"

        def fail(code: str, msg: str, hint: str | None = None, field: str = "", p: str = p) -> None:
            out.append(Finding("fail", code, msg, hint, f"{p}.{field}" if field else p))

        if not isinstance(e, dict):
            fail("attach_shape", "must be an object")
            continue
        for k in sorted(set(e) - _KEYS):
            fail("attach_shape", "unknown field", field=str(k))
        extra = extras.get(e.get("network"))
        container = e.get("container") or "main"
        if extra is None:
            fail("unknown_network", f"no extra network named {e.get('network')!r}", field="network")
            continue
        if m.id == "traefik" and m.group == "builtin":
            fail("traefik_refused", "Traefik stays on the default network only", field="network")
            continue
        if container not in m.all_containers:
            fail("unknown_container", f"{m.id} has no container {container!r}", field="container")
            continue
        group = (options or {}).get("vpn")
        if (isinstance(group, dict) and vpn.is_on(group.get("enabled"))) or getattr(
                m.all_containers[container], "network_mode", None):  # fmt: skip
            fail("network_mode", f"{container} uses network_mode, so it cannot join {extra.name}",
                 "VPN-routed containers share another container's network", "container")  # fmt: skip
            continue
        if (extra.name, container) in seen:
            fail("duplicate_attachment", f"{container} is attached to {extra.name} twice", field="container")
            continue
        seen.add((extra.name, container))
        gw = e.get("gw_priority")
        if gw is not None and (isinstance(gw, bool) or not isinstance(gw, int)):
            fail("gw_priority_type", "gw_priority must be an integer (negative allowed)", field="gw_priority")
            gw = None
        elif gw is not None:
            gw_ok = supports_gw_priority(rt.docker) if gw_ok is None else gw_ok
            if not gw_ok:
                fail("gw_priority_unsupported", "gw_priority is not supported by this Docker", UPGRADE_HINT, "gw_priority")
        addr = {}
        for fam, key in _FAMILIES:
            req = e.get(key)
            addr[fam] = req
            if req is None:
                if _l2ish(extra) and _subnet(extra, fam) is not None and _range(extra, fam) is None:
                    fail("dynamic_needs_ip_range", f"{extra.name} has no {fam} ip_range for a dynamic address",
                         DYNAMIC_HINT, key)  # fmt: skip
                continue
            sp = space(extra, fam)
            if not isinstance(req, str):
                fail("address_type", 'must be "auto" or an address', field=key)
            elif sp is None:
                fail("no_subnet", f"{extra.name} has no {fam} subnet", field=key)
            elif req != "auto":
                for err in ipam.validate_static_address(sp, fam, req, owner=f"{m.id}/{container}"):
                    fail("address_invalid", err, field=key)
            if fam == "v6" and sp is not None and _l2ish(extra) and _gua(_subnet(extra, "v6")):
                out.append(Finding("warn", "v6_prefix_may_rotate",
                                   f"{extra.name} has a global IPv6 prefix; a static address in it breaks "
                                   "when the ISP rotates the prefix", None, f"{p}.{key}"))  # fmt: skip
        if extra.driver == "macvlan" or (extra.driver == "ipvlan" and extra.ipvlan_mode == "l2"):
            out.append(Finding("warn", "host_isolation",
                               f"the host cannot reach {container} on {extra.name} directly "
                               f"({extra.driver} limitation)", "add a host shim interface by hand", p))  # fmt: skip
        by_container.setdefault(container, []).append(Attachment(extra.name, container, gw, addr["v4"], addr["v6"]))
    for container, atts in sorted(by_container.items()):
        if all(a.gw_priority is None for a in atts):
            continue
        values = [0] + [a.gw_priority or 0 for a in atts]  # the bridge counts as 0
        if values.count(max(values)) > 1:
            out.append(Finding("fail", "gw_priority_tie", f"{container}: the highest gw_priority must be unique "
                               "(the default bridge counts as 0)", "give one network a higher value", "network.attach"))  # fmt: skip
    return out


def route_lines(attachments: list[Attachment]) -> list[str]:
    """Return preview lines for attachments that move the default route off the bridge."""
    return [
        f"default route of {a.container} leaves the bridge via {a.network}: its egress path and source address change"
        for a in attachments if (a.gw_priority or 0) > 0
    ]  # fmt: skip
