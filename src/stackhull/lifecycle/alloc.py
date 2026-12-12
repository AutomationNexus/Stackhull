"""Install step 3: turn app ports and options into ``ports``/``addresses`` rows.

The sources are the manifest ports, the ``network`` options group and the edge ports.
The result is the set of binds and addresses to allocate.

``desired_binds`` and ``requested_addresses`` are pure; ``allocate_app`` validates through
``net/ports.py`` and ``net/ipam.py`` (the only validators) and writes both tables in one
transaction. Callers hold the ``network`` lock.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from stackhull.apps import vpn
from stackhull.apps.manifest import AppManifest
from stackhull.core import activity
from stackhull.core.db import Database, now_iso
from stackhull.docker.controller import DockerUnavailable, managed_labels
from stackhull.lifecycle import exposure_default, records, stack_net
from stackhull.net import extra, ipam
from stackhull.render.traefik import tcp_in_use
from stackhull.net.ports import (
    WILDCARD,
    HostBind,
    HostListenerProbe,
    PortAllocator,
    PortConflict,
    PortError,
    Snapshot,
)

log = logging.getLogger(__name__)
_FAMILIES = ("v4", "v6")
_BIND_KEYS = frozenset({"container", "container_port", "proto", "host_port", "family",
                        "host_ip_v4", "host_ip_v6", "auto"})
_BUSY = re.compile(r"already allocated|already in use|address in use", re.IGNORECASE)
_PORT_AT = re.compile(r":(\d{1,5})(?!\d)")
_IP_TOKEN = re.compile(r"[0-9a-fA-F:.]{3,45}")
_TABLES = ("ports", "addresses")


class AllocationError(Exception):
    """An allocation cannot be honoured; the message is shown to the operator."""


@dataclass(frozen=True)
class Plan:
    """What step 3 allocated: the binds and ``{container: {family: literal address}}``."""

    binds: tuple[HostBind, ...] = ()
    addresses: dict[str, dict[str, str]] = field(default_factory=dict)
    attachments: tuple[extra.Attachment, ...] = ()  # extra-network attachments, addresses literal


def _network_options(options: Any) -> dict[str, Any]:
    group = (options or {}).get("network")
    return group if isinstance(group, dict) else {}


def _edge_ports(m: AppManifest, settings: Any, tcp: Mapping[str, int] | None = None
                ) -> dict[tuple[str, int, str], int]:  # fmt: skip
    if m.id != "traefik" or m.group != "builtin":
        return {}
    ports = {("main", 80, "tcp"): settings.edge.http_port, ("main", 443, "tcp"): settings.edge.https_port}
    return ports | {("main", p, "tcp"): p for p in (tcp or {}).values()}  # TCP entrypoints: same number


def publish_default(settings: Any, family: str) -> str | None:
    """Return the operator's publish address for ``family`` (``network.publish_ip_<family>``), or ``None``."""
    ip = getattr(settings.network, f"publish_ip_{family}", None)
    return str(ip) if ip is not None else None


def bind_ip(family: str, text: Any, default: str | None = None) -> str:
    """Return the host IP of a bind (``default``, else the family's wildcard, when unset); ``PortError`` when invalid."""
    if text in (None, ""):
        return default or WILDCARD[family]
    try:
        ip = ipaddress.ip_address(str(text).strip())
    except ValueError:
        raise PortError(f"{text!r} is not an IP address") from None
    if ip.version != int(family[1]):
        raise PortError(f"{ip} is not an {family} host IP")
    return str(ip)


def _families(settings: Any) -> list[str]:
    """Return the address families the network binds: both, or v4 only when ``v6_mode`` is off."""
    return list(_FAMILIES) if settings.network.v6_mode != "off" else ["v4"]


def lan_web_key(m: AppManifest) -> tuple[str, int, str] | None:
    """Return the bind key of the lan web port, or ``None`` when the app has none or the manifest numbers it itself.

    The lan web port is the web port published on the same number on a ``lan`` app. A manifest ``ports``
    row with a ``default_host`` for it is a manifest default instead, and is not this key.
    """
    web = m.http_port
    main = m.all_containers.get("main")
    if not web or main is None:
        return None
    if any(p.container == web and p.proto == "tcp" and p.default_host is not None for p in main.ports):
        return None
    return ("main", web, "tcp")


P2P_BIND = "a p2p port is reached through the VPN's forwarded port, never a host bind"


def p2p_ports(m: AppManifest) -> set[tuple[str, int, str]]:
    """Return the ``(container, port, proto)`` of every ``p2p`` port ``m`` declares."""
    return {(k, p.container, p.proto) for k, c in m.all_containers.items() for p in c.ports if p.p2p}


def forward_ports(m: AppManifest) -> set[tuple[str, int, str]]:
    """Return the ``(container, port, proto)`` of every port the manifest declares with a router ``forward``."""
    return {(k, p.container, p.proto) for k, c in m.all_containers.items() for p in c.ports if p.forward}


def default_ports(m: AppManifest, exposure: str,
                  edge: Mapping[tuple[str, int, str], int] | None = None, *,
                  publish_legacy: bool = False, on_shared_vpn: bool = False) -> dict[tuple[str, int, str], int]:  # fmt: skip
    """Return ``{(container, container_port, proto): host_port}`` the app gets before any operator bind.

    The manifest ``default_host`` ports (an ``edge`` entry replaces one), then the lan web port, which keeps
    the same number on the host. A ``default_host: null`` port seeds nothing until the operator binds it.
    An ``internal`` app publishes nothing unless it is grandfathered (``publish_legacy``): then it
    gets exactly the list the earlier rule gave it, which is what migration 2140 preserved.
    A ``p2p`` port is never seeded on the shared VPN (``on_shared_vpn``): the tunnel's own address carries it.
    """
    edge = edge or {}
    gate = exposure == "internal" and not publish_legacy
    out: dict[tuple[str, int, str], int] = {}
    for key, spec in m.all_containers.items():
        for p in spec.ports:
            host = edge.get((key, p.container, p.proto), p.default_host)
            if p.p2p and on_shared_vpn:
                continue
            if host is None or (gate and (key, p.container, p.proto) not in edge):
                continue  # nothing published at internal: no manifest default and no edge port (Traefik is never internal)
            out[(key, p.container, p.proto)] = host
        web = m.http_port
        if key == "main" and exposure == "lan" and web and (key, web, "tcp") not in out:
            out[(key, web, "tcp")] = web  # the same number
    return out


def desired_binds(m: AppManifest, options: Any, exposure: str, settings: Any,
                  tcp: Mapping[str, int] | None = None, *, publish_legacy: bool = False,
                  on_shared_vpn: bool | None = None) -> list[HostBind]:  # fmt: skip
    """Return every host bind the app should have.

    Order: manifest defaults, the lan web port, the edge ports (Traefik's ``tcp`` entrypoints in
    use included), then the operator's ``network.binds`` (which replace a default for
    that port). An ``auto`` entry (a lan web port a first install moved) applies only while the app is on
    ``lan``: off it, the web port is reached through the edge and a host port would bypass SSO.

    Host ports follow the exposure: an ``internal`` app publishes nothing, neither a
    manifest default nor an operator bind, unless ``publish_legacy`` says migration 2140 grandfathered the install.

    A ``p2p`` port is never published while the app is on the shared VPN, and an operator bind of one is refused.
    ``on_shared_vpn=None`` derives it from the app's stored ``vpn`` group.
    """
    if on_shared_vpn is None:
        group = (options or {}).get("vpn") if isinstance(options, Mapping) else None
        on_shared_vpn = vpn.is_shared(group if isinstance(group, Mapping) else None)
    families = _families(settings)
    edge = _edge_ports(m, settings, tcp)
    web = lan_web_key(m)
    gate = exposure == "internal" and not publish_legacy
    p2p = p2p_ports(m)
    wanted: dict[tuple[str, int, str], tuple[int, list[str], dict[str, str]]] = {}
    for k, host in default_ports(m, exposure, edge, publish_legacy=publish_legacy, on_shared_vpn=on_shared_vpn).items():
        wanted[k] = (host, families, {})
    for k, host in edge.items():  # edge ports no manifest declares (the TCP entrypoints)
        wanted.setdefault(k, (host, families, {}))
    for entry in _network_options(options).get("binds") or []:
        if gate:
            continue  # internal publishes no operator bind either; the entry stays stored for a later move
        key, cport, proto = entry.get("container") or "main", entry["container_port"], entry["proto"]
        if (key, cport, proto) in p2p:
            continue  # a stored bind of a p2p port is ignored, not fatal: new ones are refused by _check_binds
        if (key, cport, proto) in edge:
            raise PortError("the edge ports are set with edge.http_port / edge.https_port")
        fam = entry.get("family") or "both"
        if fam not in (*_FAMILIES, "both"):
            raise PortError(f"unknown bind family {fam!r}")
        if fam != "both" and fam not in families:
            raise PortError("an IPv6 bind needs IPv6 enabled on the network (v6_mode is off)")
        if entry.get("auto") is True and exposure != "lan" and (key, cport, proto) == web:
            continue  # a moved lan web port is only published on lan; back on lan the same port returns
        hosts = {f: entry.get(f"host_ip_{f}") for f in _FAMILIES}
        wanted[(key, cport, proto)] = (entry["host_port"], families if fam == "both" else [fam], hosts)
    # on the shared VPN main listens on its fixed alternate ports; the host side keeps the number
    mv = vpn.moves(m, options if isinstance(options, Mapping) else None)
    # the edge and a router-forwarded port keep the wildcard: the forward targets them and the DNS proof reads them
    exempt = set(edge) | forward_ports(m)
    out = []
    for (key, cport, proto), (host, fams, ips) in sorted(wanted.items()):
        if not 1 <= int(host) <= 65535:
            raise PortError(f"host port {host} is out of range")
        target = mv.get(cport, cport) if key == "main" else cport
        keep = (key, cport, proto) in exempt
        out += [HostBind(proto, int(host), f, bind_ip(f, ips.get(f), None if keep else publish_default(settings, f)),
                         key, target) for f in fams]
    return out


def lan_web_port(settings: Any, m: AppManifest, options: Any) -> int | None:
    """Return the host port the app's web port has on ``lan`` for these options; ``None`` when they give none.

    It is the effective bind of the web port: a port a first install moved, an operator's bind or a v1 migration's,
    else the manifest's number. The links the panel and the hooks show read it, so they never name the old port.
    """
    if not m.http_port:
        return None
    try:
        binds = desired_binds(m, options, "lan", settings)
    except (PortError, KeyError, TypeError, ValueError, AttributeError):
        return None  # a malformed stored entry: the caller shows the manifest's number
    mv = vpn.moves(m, options if isinstance(options, Mapping) else None)
    target = mv.get(m.http_port, m.http_port)
    return next((b.host_port for b in binds if (b.container, b.proto, b.container_port) == ("main", "tcp", target)), None)


def requested_addresses(options: Any) -> dict[tuple[str, str], str]:
    """Return ``{(container, family): "auto" | literal}`` from ``network.static_v4/static_v6``.

    A bare value is for ``main``; a mapping gives one value per container.
    """
    group, out = _network_options(options), {}
    for fam in _FAMILIES:
        value = group.get(f"static_{fam}")
        pairs = value.items() if isinstance(value, dict) else [("main", value)]
        out |= {(c, fam): str(v) for c, v in pairs if v}
    return out


def _static_net(rt: Any, m: AppManifest) -> tuple[str, Any]:
    """Return ``(name, network)`` an app's static addresses live on: its stack network, else the core network.

    The stack network is used only where ``stack_net.app_network`` says the app runs on it (a ``stack_net.view`` of
    its row, so an address validates before the Docker network exists); every other app, a host with no row and the
    built-in app keep the core ``settings.network`` exactly as before.
    """
    name = stack_net.app_network(rt.db, m)
    row = stack_net.get_by_name(rt.db, name) if name else None
    if row is None:
        return rt.settings.network.name, rt.settings.network
    return row["network"], stack_net.view(row)


def _legacy_flag(rt: Any, m: AppManifest) -> bool:
    """Return whether the app's row is a grandfathered internal install; no row is not."""
    rec = records.get_app(rt.db, m.id)
    return bool(rec is not None and rec.publish_legacy)


def rendered_plan(rt: Any, m: AppManifest, options: Any, exposure: str) -> Plan:
    """Return the ``Plan`` a redeploy would build for these options, from the persisted rows; never writes.

    ``allocate_app`` reuses a persisted address for ``auto`` (a redeploy never moves one), so the dry render
    (``options._hash``) must read the same ``addresses`` rows: without them it renders no address at all and
    reports a redeploy pending forever. The binds are the same ``desired_binds`` call.
    """
    bind = desired_binds(m, options, exposure, rt.settings, _tcp_in_use(rt) if m.id == "traefik" else None,
                         publish_legacy=_legacy_flag(rt, m))  # fmt: skip
    rows = {(r["network"], r["container"], r["family"]): r["address"]
            for r in rt.db.connection().execute(
                "SELECT network, container, family, address FROM addresses WHERE app_id = ?", (m.id,))}  # fmt: skip
    net, _ = _static_net(rt, m)
    addresses: dict[str, dict[str, str]] = {}
    for (container, fam), req in sorted(requested_addresses(options).items()):
        if addr := _literal_or_persisted(req, rows.get((net, container, fam))):
            addresses.setdefault(container, {})[fam] = addr
    attachments = tuple(
        replace(a, ipv4=_literal_or_persisted(a.ipv4, rows.get((a.network, a.container, "v4"))),
                ipv6=_literal_or_persisted(a.ipv6, rows.get((a.network, a.container, "v6"))))
        for a in extra.attachments_of(options))  # fmt: skip
    return Plan(binds=tuple(bind), addresses=addresses, attachments=attachments)


def _literal_or_persisted(req: str | None, persisted: str | None) -> str | None:
    """Return the address a redeploy renders for a request: a given one normalized, or its persisted ``auto``."""
    if not req:
        return None
    if req == "auto":
        return persisted
    try:
        return str(ipaddress.ip_address(str(req).strip()))  # the form ipam.allocate_address returns
    except ValueError:
        return str(req)


def without_bind(options: Any, container: str, container_port: int, proto: str) -> dict[str, Any]:
    """Return ``options`` minus the operator's bind for that port (``bind --remove``).

    The next ``desired_binds`` then yields the manifest ``default_host`` row, or none.
    """
    out = dict(options or {})
    group = dict(_network_options(options))
    group["binds"] = [
        e for e in group.get("binds") or []
        if ((e.get("container") or "main"), e.get("container_port"), e.get("proto"))
        != (container, container_port, proto)
    ]  # fmt: skip
    out["network"] = group
    return out


def _entry_key(entry: Any) -> tuple[Any, Any, Any]:
    return ((entry.get("container") or "main"), entry.get("container_port"), entry.get("proto"))


def _is_auto_web(entry: Any, web: tuple[str, int, str] | None) -> bool:
    """Tell whether a stored bind is the one a first install made for the lan web port (``auto``)."""
    return isinstance(entry, dict) and entry.get("auto") is True and web is not None and _entry_key(entry) == web


def auto_default_ports(rt: Any, m: AppManifest, options: Any, exposure: str, *,
                       allocator: PortAllocator | None = None, snap: Snapshot | None = None
                       ) -> tuple[dict[str, Any], list[str]]:  # fmt: skip
    """Move a taken lan web port of a first install to the next free one; return ``(options, log lines)``.

    Only the lan web port moves (two LAN apps that both serve 8080 dead-ended a stack plan). A manifest
    ``default_host`` port never does: it is often fixed by its protocol (RustDesk's 21115-21117, a peer port, a tcp/udp
    pair) and keeps failing with its hint. Nor does an operator's bind, or an edge port (Traefik is left alone). A web
    port that clashes with another app's row, a Docker container or a host listener goes to the lowest port from
    ``max(port + 1, 1024)`` that is free for every family and that no other bind of the app wants. The move is an
    ``options.network.binds`` entry marked ``auto`` (it applies on ``lan`` only, and every redeploy keeps it).
    An ``auto`` entry of an earlier try (a retry, or a reinstall after a remove) is not the operator's: it is dropped
    and the port picked again, so a port that has been taken since moves on and one that has been freed is used. When
    no port is free, or Docker cannot be asked, nothing changes and ``allocate_app`` reports the clash as before.
    Nothing is written; Docker and the host are probed here, so call it outside any DB transaction. The caller
    decides it is a first install (an installed app never moves a port). ``allocator``/``snap`` let a caller that
    already read the host (the install preview over a whole stack) share one probe instead of taking another.
    """
    unchanged = dict(options or {})
    settings = rt.settings
    web = lan_web_key(m)
    if exposure != "lan" or web is None or _edge_ports(m, settings):
        return unchanged, []
    group = _network_options(options)
    stored = list(group.get("binds") or [])
    if any(isinstance(e, dict) and _entry_key(e) == web and not _is_auto_web(e, web) for e in stored):
        return unchanged, []  # the operator's own bind of the web port
    kept = [e for e in stored if not _is_auto_web(e, web)]
    net = {k: v for k, v in group.items() if k != "binds"} | ({"binds": kept} if kept else {})
    base = {k: v for k, v in unchanged.items() if k != "network"} | ({"network": net} if net else {})
    try:
        binds = desired_binds(m, base, exposure, settings)
    except PortError:
        return unchanged, []  # allocate_app reports it
    allocator = allocator or PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    if snap is None:
        try:
            snap = allocator.snapshot()
        except DockerUnavailable:
            return unchanged, []  # the redeploy that follows reports it
    host = web[1]
    target = vpn.moves(m, base).get(host, host)
    if len(kept) < len(stored):  # an `auto` entry of an earlier try (or one the operator edited in the panel)
        try:
            mine = [b for b in desired_binds(m, unchanged, exposure, settings)
                    if (b.container, b.container_port, b.proto) == ("main", target, "tcp")]  # fmt: skip
        except PortError:
            mine = []
        if mine and not allocator.check(mine, m.id, snap):
            return unchanged, []  # its port is still free: keep it, so a retry never moves a working port
    hit = next((c for c in allocator.check(binds, m.id, snap)
                if (c.bind.container, c.bind.container_port, c.bind.proto, c.bind.host_port)
                == ("main", target, "tcp", host)), None)  # fmt: skip
    # the edge ports belong to Traefik whether it runs yet or not (net.privileged_ports): a LAN web port on 80 would
    # hold the edge's port and fail every later preflight (ntfy and Audiobookshelf serve 80, VM gate 2026-11-30)
    edge = {settings.edge.http_port, settings.edge.https_port}
    holder = hit.holder if hit is not None else ("traefik (the edge port)" if host in edge else None)
    if holder is None:
        return base, []  # free (an `auto` entry of an earlier try is dropped; the caller stores the change)
    used = {(b.proto, b.host_port) for b in binds}
    for port in range(max(host + 1, 1024), 65536):
        if ("tcp", port) in used or port in edge:
            continue
        keep = web in forward_ports(m)  # a router-forwarded web port stays on the wildcard, like desired_binds
        cands = [HostBind("tcp", port, f, bind_ip(f, None, None if keep else publish_default(settings, f)), "main", target)
                 for f in _families(settings)]  # fmt: skip
        if not allocator.check(cands, m.id, snap):
            break
    else:
        return unchanged, []  # no free port: leave it, the allocation fails with its message
    # a default covers every family of the network, so the entry does too
    entry = {"container": "main", "container_port": host, "proto": "tcp", "host_port": port, "family": "both",
             "auto": True}  # fmt: skip
    line = f"{m.id}: {host}/tcp host port {host} is taken by {holder}; using {port}"
    return {**base, "network": {**net, "binds": [*kept, entry]}}, [line]


def auto_web_port(options: Any, m: AppManifest) -> int | None:
    """Return the host port an ``auto`` move stored for the lan web port, or ``None``.

    The install preview reads it to say where a clashing web port is about to move.
    """
    web = lan_web_key(m)
    if web is None:
        return None
    for entry in _network_options(options).get("binds") or []:
        if _is_auto_web(entry, web):
            return int(entry["host_port"])
    return None


_SQL = {
    "ports": (
        "SELECT * FROM ports WHERE app_id = ?",
        "DELETE FROM ports WHERE app_id = ?",
        "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port,"
        " created_at) VALUES (:app_id, :container, :container_port, :proto, :family, :host_ip,"
        " :host_port, :created_at)",
    ),
    "addresses": (
        "SELECT * FROM addresses WHERE app_id = ?",
        "DELETE FROM addresses WHERE app_id = ?",
        "INSERT INTO addresses(app_id, container, network, family, address, created_at)"
        " VALUES (:app_id, :container, :network, :family, :address, :created_at)",
    ),
}


def _rows(conn: Any, table: str, app_id: str) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(_SQL[table][0], (app_id,))]


def save_rows(db: Database, app_id: str) -> dict[str, list[dict[str, Any]]]:
    """Return the app's current ``ports`` and ``addresses`` rows (for ``restore_rows``)."""
    conn = db.connection()
    return {t: _rows(conn, t, app_id) for t in _TABLES}


def restore_rows(db: Database, app_id: str, saved: dict[str, list[dict[str, Any]]]) -> None:
    """Put the app's rows back to ``saved`` in one transaction (an empty save releases them)."""
    with db.transaction() as conn:
        for table in _TABLES:
            conn.execute(_SQL[table][1], (app_id,))
            for row in saved[table]:
                conn.execute(_SQL[table][2], row)


def release_app(db: Database, app_id: str) -> int:
    """Delete the app's rows from both tables; return how many (remove step 3)."""
    n = sum(len(rows) for rows in save_rows(db, app_id).values())
    restore_rows(db, app_id, {t: [] for t in _TABLES})
    return n


def _resolve_addresses(rt: Any, m: AppManifest, want: dict[tuple[str, str], str],
                       inspect: dict[str, Any], conn: Any) -> dict[str, dict[str, str]]:  # fmt: skip
    name, net = _static_net(rt, m)
    mine = {(r["container"], r["family"]): r["address"]
            for r in _rows(conn, "addresses", m.id) if r["network"] == name}  # fmt: skip
    others = [r for r in conn.execute("SELECT * FROM addresses WHERE app_id != ? AND network = ?",
                                      (m.id, name))]  # fmt: skip
    ignore = [f"cs-{m.id if k == 'main' else f'{m.id}-{k}'}" for k in m.all_containers]
    out: dict[str, dict[str, str]] = {}
    for (container, fam), req in sorted(want.items()):
        if container not in m.all_containers:
            raise AllocationError(f"{m.id} has no container {container!r} for a static {fam} address")
        space = ipam.address_space(net, fam, others, inspect, ignore)
        if space is None:
            raise AllocationError(f"static {fam} address requested but the network has no {fam} subnet")
        who = f"{m.id}/{container}"
        old = mine.get((container, fam))
        try:
            if req == "auto" and old and not ipam.validate_static_address(space, fam, old, owner=who):
                addr = str(ipaddress.ip_address(old))  # a redeploy never moves an address
            else:
                addr = ipam.allocate_address(space, fam, m.id, container, req, owner=who)
        except ValueError as exc:
            raise AllocationError(f"{who}: {exc}") from None
        out.setdefault(container, {})[fam] = addr
        others.append({"app_id": m.id, "container": container, "family": fam, "address": addr})
    return out


def _resolve_attachments(rt: Any, m: AppManifest, atts: list[extra.Attachment],
                         inspects: dict[str, Any], conn: Any) -> tuple[extra.Attachment, ...]:  # fmt: skip
    """Turn each attachment's ``auto``/static requests into literals (same transaction as the rest)."""
    extras = {e.name: e for e in rt.settings.network.extra_networks}
    ignore = [f"cs-{m.id if k == 'main' else f'{m.id}-{k}'}" for k in m.all_containers]
    mine = {(r["container"], r["network"], r["family"]): r["address"] for r in _rows(conn, "addresses", m.id)}
    others = [dict(r) for r in conn.execute("SELECT * FROM addresses WHERE app_id != ?", (m.id,))]
    out = []
    for a in atts:
        if (ex := extras.get(a.network)) is None or a.container not in m.all_containers:
            raise AllocationError(f"{m.id}: cannot attach {a.container!r} to {a.network!r}")
        lits: dict[str, str | None] = {"v4": None, "v6": None}
        for fam in _FAMILIES:
            if not (req := a.address(fam)):
                continue
            rows = [r for r in others if r["network"] == a.network]
            space = extra.space_of(ex, fam, rows, inspects.get(a.network), ignore)
            who, old = f"{m.id}/{a.container}", mine.get((a.container, a.network, fam))
            if space is None:
                raise AllocationError(f"{who}: {a.network} has no {fam} subnet")
            try:
                if req == "auto" and old and not ipam.validate_static_address(space, fam, old, owner=who):
                    lits[fam] = str(ipaddress.ip_address(old))  # a redeploy never moves an address
                else:
                    lits[fam] = ipam.allocate_address(space, fam, m.id, a.container, req, owner=who)
            except ValueError as exc:
                raise AllocationError(f"{who} on {a.network}: {exc}") from None
            others.append({"app_id": m.id, "container": a.container, "network": a.network,
                           "family": fam, "address": lits[fam]})  # fmt: skip
        out.append(replace(a, ipv4=lits["v4"], ipv6=lits["v6"]))
    return tuple(out)


def _tcp_in_use(rt: Any) -> dict[str, int]:
    from stackhull.lifecycle.edge import edge_apps  # edge imports install, which imports this

    return tcp_in_use(rt.settings, edge_apps(rt))


def _entrypoint_binds(m: AppManifest, exposure: str, settings: Any) -> list[HostBind]:
    """Return the Traefik host ports a routed app's ``routes.tcp`` and ``raw_tcp`` need (its install preflight)."""
    if exposure != "domain" or m.id == "traefik":
        return []
    ports = {settings.edge.tcp_entrypoints[r.entrypoint] for r in m.routes.tcp
             if r.entrypoint in settings.edge.tcp_entrypoints}  # fmt: skip
    if settings.edge.raw_tcp:  # the raw route's own entrypoint: an edge.tcp_entrypoints override, else host_port
        ports |= {settings.edge.tcp_entrypoints.get(f"{m.id}-{r.name}", r.host_port) for r in m.raw_tcp}
    fams = _FAMILIES if settings.network.v6_mode != "off" else _FAMILIES[:1]
    return [HostBind("tcp", p, f, WILDCARD[f], "main", p) for p in sorted(ports) for f in fams]


def allocate_app(rt: Any, m: AppManifest, options: Any, exposure: str, *, edge_preflight: bool = True) -> Plan:
    """Allocate the app's binds and static addresses in one transaction; return the ``Plan``.

    Raises ``AllocationError`` (a clash names the port or address; a port clash carries the next
    free port above the default as a suggestion). Nothing is written on failure.
    ``edge_preflight=False`` skips the check of Traefik's ``routes.tcp`` entrypoint ports: the
    migration's step 5 passes it while v1's edge still holds them, and step 6 allocates them for
    Traefik itself after v1's edge stops.
    """
    settings = rt.settings
    try:
        binds = desired_binds(m, options, exposure, settings, _tcp_in_use(rt) if m.id == "traefik" else None,
                              publish_legacy=_legacy_flag(rt, m))  # fmt: skip
    except PortError as exc:
        raise AllocationError(str(exc)) from None
    alloc = PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    # Probe Docker and the host before BEGIN IMMEDIATE, and build the conflict text (which probes
    # again for a suggestion) after it: a slow daemon must never hold the DB write lock. The one exception is
    # the VPN sidecar network's subnet pick: it must read and store in one transaction.
    snap = alloc.snapshot()
    entry = _entrypoint_binds(m, exposure, settings)
    if edge_preflight and entry and (clash := alloc.check(entry, "traefik", snap)):
        raise AllocationError(f"{m.id}: " + _conflict_text(alloc, PortConflict(clash)))
    want = requested_addresses(options)
    static_name, _ = _static_net(rt, m)
    inspect = (rt.docker.network_inspect(static_name) or {}) if want else {}
    atts = extra.attachments_of(options)
    inspects = {a.network: rt.docker.network_inspect(a.network) or {} for a in atts}
    try:
        with rt.db.transaction() as conn:
            inner = _pick_vpn_subnets(rt, m, options)  # the pick and its insert are one transaction
            alloc.allocate(m.id, binds, snap)
            addresses = _resolve_addresses(rt, m, want, inspect, conn)
            attached = _resolve_attachments(rt, m, atts, inspects, conn)
            conn.execute("DELETE FROM addresses WHERE app_id = ?", (m.id,))
            for a in attached:
                for fam in _FAMILIES:
                    if addr := a.address(fam):
                        conn.execute(
                            "INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                            " VALUES (?,?,?,?,?,?)", (m.id, a.container, a.network, fam, addr, now_iso()))  # fmt: skip
            for fam, subnet in inner.items():  # the sidecar network's subnets: persisted, so they are stable
                conn.execute(
                    "INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (m.id, vpn.SIDECAR_NET_CONTAINER, vpn.sidecar_network(m.id), fam, subnet, now_iso()))  # fmt: skip
            for container, fams in addresses.items():
                for fam, addr in fams.items():
                    conn.execute(
                        "INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                        " VALUES (?,?,?,?,?,?)",
                        (m.id, container, static_name, fam, addr, now_iso()),
                    )
    except PortConflict as exc:
        raise AllocationError(_conflict_text(alloc, exc)) from None
    return Plan(tuple(binds), addresses, attached)


def vpn_subnets(db: Database, app_id: str) -> tuple[str, ...]:
    """Return the stored subnets of the app's internal sidecar network, v4 first."""
    rows = db.connection().execute(
        "SELECT address FROM addresses WHERE app_id = ? AND container = ? ORDER BY family",
        (app_id, vpn.SIDECAR_NET_CONTAINER))  # fmt: skip
    return tuple(r["address"] for r in rows)


def _pick_vpn_subnets(rt: Any, m: AppManifest, options: Any) -> dict[str, str]:
    """Return ``{family: subnet}`` for the sidecar network of an app on the VPN; ``{}`` when it has none.

    A ``cs-<app>-vpn`` that StackHull made and that still exists wins per family: Compose reuses an existing network by
    name whatever its subnets, so its subnets are what the app really runs on (a VPN off/on cycle drops
    the rows while a network still in use survives, and a fresh pick, clear of every Docker network, always
    differed from it). Then the stored subnets are kept; a missing family is picked by ``ipam.allocate`` from the
    same pool as the StackHull network, clear of the host's routes and interfaces, every Docker network, every stored
    subnet and ``network.ipam_exclude``. Runs in the caller's transaction (``allocate_app``).
    """
    group = (options or {}).get("vpn") if isinstance(options, Mapping) else None
    if not (m.vpn_sidecars and isinstance(group, Mapping) and vpn.is_on(group.get("enabled"))):
        return {}
    want = ["v4"] + (["v6"] if rt.settings.network.v6_mode != "off" else [])
    live = _existing_sidecar_subnets(rt, m.id)
    if all(f in live for f in want):
        return {f: live[f] for f in want}
    try:  # a stored pick that clashes is dropped and picked again while the network does not exist
        got = ipam.allocate(rt, "sidecar", m.id, v6_mode="ula" if "v6" in want else "off")  # ULA /80, never routed
    except RuntimeError as exc:
        raise AllocationError(f"{m.id}: no free subnet for its VPN sidecar network: {exc}") from None
    picked = {"v4": str(got.v4), "v6": str(got.v6)}
    return {f: live.get(f, picked[f]) for f in want}


def _existing_sidecar_subnets(rt: Any, app_id: str) -> dict[str, str]:
    """Return ``{family: subnet}`` of an existing ``cs-<app>-vpn`` that StackHull made; ``{}`` when there is none.

    Only a network with StackHull's label or the app's Compose project label counts; a daemon that cannot be asked
    counts as no network (the stored rows then decide, as before).
    """
    name = vpn.sidecar_network(app_id)
    try:
        net = rt.docker.network_inspect(name) or {}
    except DockerUnavailable:
        return {}
    labels = net.get("Labels") or {}
    if not (managed_labels(labels) or labels.get("com.docker.compose.project") == f"cs-{app_id}"):
        return {}
    out: dict[str, str] = {}
    for c in (net.get("IPAM") or {}).get("Config") or []:
        if sub := str(c.get("Subnet") or ""):
            out.setdefault("v6" if ":" in sub else "v4", sub)
    return out


def _with_hint(alloc: PortAllocator, c: Any) -> str:
    b = c.bind
    hint = alloc.suggest(b.proto, b.host_port, b.family, b.host_ip)
    return c.message + (f"; the next free port is {hint}" if hint else "")


def _conflict_text(alloc: PortAllocator, exc: PortConflict) -> str:
    return "; ".join(_with_hint(alloc, c) for c in exc.conflicts)


def explain_up_failure(text: str, plan: Plan) -> str | None:
    """Map a ``compose up`` "port is already allocated" error back to the row it is about.

    Returns ``None`` when the error is something else.
    """
    if not _BUSY.search(text):
        return None
    ports = {int(p) for p in _PORT_AT.findall(text)}
    for b in plan.binds:
        if b.host_port in ports:
            return f"{b.label} is already in use on the host ({b.container} port {b.container_port})"
    seen = set()
    for tok in _IP_TOKEN.findall(text):
        try:
            seen.add(ipaddress.ip_address(tok.strip(":.")))
        except ValueError:
            continue
    for container, fams in plan.addresses.items():
        for fam, addr in fams.items():
            if ipaddress.ip_address(addr) in seen:
                return f"the static {fam} address {addr} of {container} is already in use"
    return None


# -- the ``network`` options group: one validator for the API, the CLI and the general options route


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _spaces(rt: Any, m: AppManifest) -> dict[str, Any]:
    """Return the address space of each family, with this app's own rows and containers set aside."""
    name, net = _static_net(rt, m)
    try:
        inspect = rt.docker.network_inspect(name) or {}
    except DockerUnavailable:
        inspect = {}  # live endpoints can't be seen; the DB rows still count
    others = [dict(r) for r in rt.db.connection().execute(
        "SELECT * FROM addresses WHERE app_id != ? AND network = ?", (m.id, name))]  # fmt: skip
    ignore = [f"cs-{m.id if k == 'main' else f'{m.id}-{k}'}" for k in m.all_containers]
    return {f: ipam.address_space(net, f, others, inspect, ignore) for f in _FAMILIES}


def _check_addresses(rt: Any, m: AppManifest, group: dict[str, Any], bad: Any) -> None:
    spaces: dict[str, Any] | None = None
    for fam in _FAMILIES:
        key, value = f"static_{fam}", group.get(f"static_{fam}")
        if value is None:
            continue
        if not isinstance(value, (str, dict)):
            bad(f"network.{key}", 'must be null, "auto", an address or a per-container mapping')
            continue
        pairs = value.items() if isinstance(value, dict) else [("main", value)]
        seen: dict[Any, str] = {}
        for container, req in pairs:
            path = f"network.{key}.{container}" if isinstance(value, dict) else f"network.{key}"
            if container not in m.all_containers:
                bad(path, f"{m.id} has no container {container!r}")
            elif req is None or req == "auto":
                continue
            elif not isinstance(req, str):
                bad(path, 'must be null, "auto" or an address')
            else:
                spaces = spaces or _spaces(rt, m)
                if spaces[fam] is None:
                    bad(path, f"the network has no {fam} subnet")
                    continue
                errors = ipam.validate_static_address(spaces[fam], fam, req, owner=f"{m.id}/{container}")
                for e in errors:
                    bad(path, e)
                if not errors:
                    ip = ipaddress.ip_address(req.strip())
                    if ip in seen:
                        bad(path, f"{ip} is also requested for {seen[ip]}")
                    seen[ip] = container


def _check_binds(m: AppManifest, entries: Any, settings: Any, bad: Any) -> None:
    if entries is None:
        return
    if not isinstance(entries, list):
        bad("network.binds", "must be a list")
        return
    edge = _edge_ports(m, settings)
    declared = {(k, p.container, p.proto) for k, c in m.all_containers.items() for p in c.ports}
    p2p = p2p_ports(m)
    web = lan_web_key(m)  # only a first install's `auto` entry may bind it: an operator's still needs a manifest row
    v6_off, seen = settings.network.v6_mode == "off", set()
    for i, e in enumerate(entries):
        path = f"network.binds[{i}]"
        if not isinstance(e, dict):
            bad(path, "must be an object")
            continue
        for k in sorted(set(e) - _BIND_KEYS):
            bad(f"{path}.{k}", "unknown field")
        if "auto" in e and not isinstance(e["auto"], bool):
            bad(f"{path}.auto", "must be true or false")
        container, cport, proto = e.get("container") or "main", e.get("container_port"), e.get("proto")
        host, fam = e.get("host_port"), e.get("family") or "both"
        ok = True
        for field_, good, why in (
            ("container", container in m.all_containers, f"{m.id} has no container {container!r}"),
            ("container_port", _is_int(cport), "must be an integer"),
            ("proto", proto in ("tcp", "udp"), "must be tcp or udp"),
            ("host_port", _is_int(host) and 1 <= host <= 65535, "must be an integer from 1 to 65535"),
            ("family", fam in (*_FAMILIES, "both"), "must be v4, v6 or both"),
        ):  # fmt: skip
            if not good:
                bad(f"{path}.{field_}", why)
                ok = False
        if fam == "v6" and v6_off:
            bad(f"{path}.family", "an IPv6 bind needs IPv6 enabled on the network (v6_mode is off)")
        for f in _FAMILIES:
            ip = e.get(f"host_ip_{f}")
            if ip in (None, ""):
                continue
            try:
                bind_ip(f, ip)
            except PortError as exc:
                bad(f"{path}.host_ip_{f}", str(exc))
            else:
                if f == "v6" and v6_off:
                    bad(f"{path}.host_ip_v6", "IPv6 is off (v6_mode is off)")
        if not ok:
            continue
        key = (container, cport, proto)
        if key in edge:
            bad(path, "the edge ports are set with edge.http_port / edge.https_port")
        elif key in p2p:
            bad(path, P2P_BIND)
        elif key not in declared and not (key == web and e.get("auto") is True):
            bad(path, f"{m.id} does not declare {cport}/{proto} on {container}")
        elif key in seen:
            bad(path, f"{cport}/{proto} on {container} is bound twice")
        seen.add(key)


def exposure_of(rt: Any, m: AppManifest) -> str:
    """Return the app's exposure: its row, else what a first install would take.

    That is the manifest default, or the LAN fallback on a host with no domain; an app that needs a domain keeps
    its manifest default here (its install is refused before it uses this).
    """
    app = records.get_app(rt.db, m.id)
    return app.exposure if app else (exposure_default.install_exposure(m, rt.settings) or m.exposure.default)


def _with_network(rt: Any, m: AppManifest, group: Any) -> tuple[dict[str, Any], bool]:
    """Return ``(options, publish_legacy)`` the app would run with: the new ``network`` group over its stored ``vpn``.

    On the shared VPN main listens on its moved ports, so the binds are judged on those. The flag is the
    row's, so a preview of a grandfathered internal app shows the ports it really keeps.
    """
    app = records.get_app(rt.db, m.id)
    stored = (app.options if app else None) or {}
    out: dict[str, Any] = {"network": group}
    if isinstance(stored.get("vpn"), Mapping):
        out["vpn"] = stored["vpn"]
    return out, bool(app is not None and app.publish_legacy)


def validate_network_options(rt: Any, m: AppManifest, group: Any) -> dict[str, list[str]]:
    """Check a ``network`` options group; return ``{field path: [errors]}`` (empty when valid).

    Addresses go through ``ipam.validate_static_address`` and binds through
    ``PortAllocator.check`` (DB, Docker, host listeners), with a suggestion on a clash. Nothing
    is written. Callers (the options API now, the general options route later) run it outside any
    DB transaction.
    """
    errors: dict[str, list[str]] = {}

    def bad(path: str, msg: str) -> None:
        errors.setdefault(path, []).append(msg)

    if not isinstance(group, dict):
        return {"network": ["must be an object"]}
    for k in sorted(set(group) - {"static_v4", "static_v6", "binds", "attach"}):
        bad(f"network.{k}", "unknown field")
    _check_addresses(rt, m, group, bad)
    _check_binds(m, group.get("binds"), rt.settings, bad)
    if group.get("attach") is not None:
        app = records.get_app(rt.db, m.id)
        try:
            found = extra.validate_attachments(rt, m, group["attach"], app.options if app else {})
        except DockerUnavailable:
            return {"network": ["Docker is not reachable, so the attachments can't be checked"]}
        for f in (f for f in found if f.status == "fail"):
            bad(f.path, f.text)
    if errors:
        return errors
    options, legacy = _with_network(rt, m, group)
    try:
        binds = desired_binds(m, options, exposure_of(rt, m), rt.settings, publish_legacy=legacy)
    except PortError as exc:
        return {"network.binds": [str(exc)]}
    alloc = PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    try:
        found = alloc.check(binds, m.id, alloc.snapshot())
    except DockerUnavailable:
        return {"network": ["Docker is not reachable, so host ports can't be checked"]}
    entries = group.get("binds") or []
    for c in found:
        at = next((i for i, e in enumerate(entries)
                   if ((e.get("container") or "main"), e["container_port"], e["proto"])
                   == (c.bind.container, c.bind.container_port, c.bind.proto)), None)  # fmt: skip
        bad("network.binds" if at is None else f"network.binds[{at}].host_port", _with_hint(alloc, c))
    return errors


def _bind_text(container: str, cport: int, proto: str, ip: str, port: int, family: str) -> str:
    return f"{container} {cport}/{proto} -> {ip}:{port} ({family})"


def preview_lines(rt: Any, m: AppManifest, group: dict[str, Any]) -> list[str]:
    """Return ``- before`` / ``+ after`` lines for the binds and addresses a valid group changes."""
    conn = rt.db.connection()
    old = {_bind_text(r["container"], r["container_port"], r["proto"], r["host_ip"], r["host_port"], r["family"])
           for r in conn.execute("SELECT * FROM ports WHERE app_id = ?", (m.id,))}  # fmt: skip
    options, legacy = _with_network(rt, m, group)
    new = {_bind_text(b.container, b.container_port, b.proto, b.host_ip, b.host_port, b.family)
           for b in desired_binds(m, options, exposure_of(rt, m), rt.settings, publish_legacy=legacy)}  # fmt: skip
    mine = {(r["container"], r["family"]): r["address"]
            for r in _rows(conn, "addresses", m.id) if r["network"] == _static_net(rt, m)[0]}  # fmt: skip
    old_a = {f"{c} {f}: {a}" for (c, f), a in mine.items()}
    new_a = {f"{c} {f}: {mine[(c, f)] if req == 'auto' and (c, f) in mine else req}"
             for (c, f), req in requested_addresses({"network": group}).items()}  # fmt: skip
    lines = [f"- bind {x}" for x in sorted(old - new)] + [f"+ bind {x}" for x in sorted(new - old)]
    lines += [f"- address {x}" for x in sorted(old_a - new_a)]
    lines += [f"+ address {x}" for x in sorted(new_a - old_a)]
    app = records.get_app(rt.db, m.id)
    before = {(a.container, a.network, a.gw_priority) for a in extra.attachments_of(app.options if app else {})}
    atts = extra.attachments_of({"network": group})
    after = {(a.container, a.network, a.gw_priority) for a in atts}
    lines += [f"- attach {c} on {n} (gw_priority {g})" for c, n, g in sorted(before - after, key=str)]
    lines += [f"+ attach {c} on {n} (gw_priority {g})" for c, n, g in sorted(after - before, key=str)]
    lines += [f"! {x}" for x in extra.route_lines(atts)]
    if atts:
        try:
            found = extra.validate_attachments(rt, m, group["attach"], {})
        except DockerUnavailable:  # supports_gw_priority asks the daemon
            found = [extra.Finding("warn", "docker_unavailable", "Docker is not reachable, so the attachments can't be checked")]  # fmt: skip
        lines += [f"warning: {f.text}" for f in found if f.status == "warn"]
    return lines or ["no change to the binds or static addresses"]


def backfill_startup(rt: Any) -> None:
    """Daemon start: record the ports and addresses of installed apps that have no rows (once).

    One ``network.backfill`` activity row per app that gained rows; a failure is a warning.
    """
    alloc = PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    for app_id in records.installed_apps(rt.db):
        try:
            if n := alloc.backfill(app_id):
                activity.record(rt.db, actor="system", action="network.backfill", target=app_id,
                                detail={"rows": n})  # fmt: skip
        except Exception as exc:
            log.warning("port backfill for %s skipped: %s", app_id, type(exc).__name__)
