"""The network map: one read-only picture of who is on which network (WP-335, design D-7).

The map is **configured intent**, computed from the database and the registry, never an inspection of Docker: it says
which networks each installed app is meant to be on, which of those joins are live (outside compose, so a recreate
loses them until the reconcile re-applies them), and which timed grants are active. Whether a container is actually
attached is the doctor's job (``net.*``); an observed overlay is a later, cached addition.

Every source is read in its own ``try`` block: a failure empties that section and adds one fixed ``errors`` entry
(the exception, redacted, goes to the log once) so the route always answers 200. No lock is taken, nothing is
written and nothing calls ``rt.docker``.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from stackhull.apps import linknet, stacknet
from stackhull.core.db import now_iso
from stackhull.core.redaction import redact
from stackhull.lifecycle import alloc, net_grants, records, segment, shared_vpn, stack_net, status

log = logging.getLogger(__name__)
LAST_ERROR_MAX = 300  # the longest ``segmentation.apps[].last_error`` the map carries (after redaction)


class _Registry:
    """The registry with ``all()`` listed once per build (``stack_net.providers`` lists it for every app)."""

    def __init__(self, registry: Any) -> None:
        self._registry = registry
        self._all: list[Any] | None = None

    def all(self) -> list[Any]:
        if self._all is None:
            self._all = list(self._registry.all())
        return self._all

    def __getattr__(self, name: str) -> Any:
        return getattr(self._registry, name)


class _Snapshot:
    """The runtime with ``settings`` loaded and the registry listed once per build (both are costly per access)."""

    def __init__(self, rt: Any) -> None:
        self._rt = rt
        self.settings = rt.settings
        self.registry = _Registry(rt.registry)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._rt, name)


def build(rt: Any, *, now: str | None = None) -> dict[str, Any]:
    """Return the configured network map (networks, apps, grants, VPN, segmentation, host and errors)."""
    rt = _Snapshot(rt)  # one settings reload per build
    net_settings = rt.settings.network
    core = str(net_settings.name)
    errors: list[dict[str, str]] = []
    stamp = now or now_iso()

    phase = _read(lambda: stack_net.phase(rt.db), "segmentation", errors, default=stack_net.DEFAULT_PHASE)
    stack_rows = _read(lambda: stack_net.rows(rt.db.connection()), "networks", errors, default=[])
    port_rows = _read(lambda: status.network_rows(rt.db)["binds"], "ports", errors, default=[])
    states = _read(lambda: stack_net.app_states(rt.db), "segmentation", errors, default=[])
    grant_rows = _read(lambda: net_grants.active(rt.db, stamp), "grants", errors, default=[])

    by_app: dict[str, list[dict[str, Any]]] = {}
    for row in port_rows:
        by_app.setdefault(str(row["app_id"]), []).append(row)
    by_tool: dict[str, list[dict[str, Any]]] = {}
    for row in grant_rows:
        by_tool.setdefault(str(row["tool"]), []).append(row)

    ids = _read(lambda: records.installed_apps(rt.db), "apps", errors, default=[])
    apps = _apps(rt, ids, core, by_app, by_tool, errors)
    networks = _networks(rt, net_settings, ids, stack_rows, errors)
    _attach(networks, apps)

    grants = _read(lambda: [net_grants.view(rt, r) for r in grant_rows], "grants", errors, default=[])
    vpn_block = _vpn(rt, errors)
    job_active = _read(lambda: segment.active(rt), "segmentation", errors, default=False)
    host = {"publish_ip_v4": _text(net_settings.publish_ip_v4), "publish_ip_v6": _text(net_settings.publish_ip_v6)}
    return {
        "generated_at": stamp,
        "core": core,
        "phase": phase,
        "networks": networks,
        "apps": apps,
        "grants": grants,
        "vpn": vpn_block,
        "segmentation": {"phase": phase, "job_active": job_active,
                         "apps": [_state(r) for r in states]},  # fmt: skip
        "host": host,
        "errors": errors,
    }


# -- errors -------------------------------------------------------------------------------------


def _fail(errors: list[dict[str, str]], source: str, exc: BaseException) -> None:
    """Log the failure once (redacted) and record the fixed message for ``source`` (one entry per source)."""
    log.warning("network map: %s unavailable: %s", source, redact(f"{type(exc).__name__}: {exc}"))
    if not any(e["source"] == source for e in errors):
        errors.append({"source": source, "message": f"could not read {source}"})


def _read(call: Any, source: str, errors: list[dict[str, str]], *, default: Any) -> Any:
    """Run one source; on any failure record it and return ``default`` (the section stays empty)."""
    try:
        return call()
    except Exception as exc:  # one broken source never fails the whole map
        _fail(errors, source, exc)
        return default


# -- the 323b / 323c seam -----------------------------------------------------------------------


def _p2p(m: Any) -> set[tuple[Any, ...]]:
    """Return the app's declared peer-to-peer ports (WP-323b's ``alloc.p2p_ports``), computed once per app."""
    return set(alloc.p2p_ports(m))


def _text(value: Any) -> str | None:
    return None if value is None else str(value)


# -- networks -----------------------------------------------------------------------------------


def _networks(rt: Any, net_settings: Any, ids: list[str], stack_rows: list[dict[str, Any]],
              errors: list[dict[str, str]]) -> list[dict[str, Any]]:  # fmt: skip
    """Return the network nodes: core, every stored stack network, every declared link net and every extra."""
    out: dict[str, dict[str, Any]] = {}

    def add(name: str, kind: str, stack: str | None, v4: str | None, v6: str | None) -> None:
        out.setdefault(name, {"name": name, "kind": kind, "stack": stack, "v4_subnet": v4, "v6_subnet": v6,
                              "home_apps": [], "visitors": []})  # fmt: skip

    add(str(net_settings.name), "core", None, None, None)
    link_names = {linknet.docker_name(n) for n in linknet.NAMES}
    for row in stack_rows:
        name = str(row["network"])
        kind = "link" if name in link_names else "custom" if row.get("stack") == stacknet.CUSTOM else "stack"
        add(name, kind, _text(row.get("stack")),
            _text(row.get("v4_subnet")), _text(row.get("v6_subnet")))  # fmt: skip
    for name in _declared_links(rt, ids, errors):
        add(linknet.docker_name(name), "link", None, None, None)
    for e in net_settings.extra_networks:
        add(e.name, "extra", None, _text(e.v4_subnet), _text(e.v6_subnet))
    return sorted(out.values(), key=lambda n: str(n["name"]))


def _declared_links(rt: Any, ids: list[str], errors: list[dict[str, str]]) -> list[str]:
    """Return the link networks an INSTALLED app declares (the only ones that exist on a configured host)."""
    names: set[str] = set()
    for app_id in ids:
        try:
            names.update(linknet.declared(rt.registry.get(app_id)))
        except Exception:  # an app gone from the catalog declares nothing; _apps reports it
            continue
    return [n for n in linknet.NAMES if n in names]


def _attach(networks: list[dict[str, Any]], apps: list[dict[str, Any]]) -> None:
    """Fill ``home_apps`` (whose home this is) and ``visitors`` (joined by anything but home) for every node."""
    for net in networks:
        name = str(net["name"])
        net["home_apps"] = sorted(a["id"] for a in apps if a["home"] == name)
        net["visitors"] = sorted(
            a["id"] for a in apps
            if a["home"] != name and any(mb["network"] == name for mb in a["memberships"]))  # fmt: skip


# -- apps ---------------------------------------------------------------------------------------


def _apps(rt: Any, ids: list[str], core: str, by_app: dict[str, list[dict[str, Any]]],
          by_tool: dict[str, list[dict[str, Any]]], errors: list[dict[str, str]]) -> list[dict[str, Any]]:  # fmt: skip
    """Return one entry per installed app; an app whose manifest or derivation raises is skipped with one error."""
    out = []
    for app_id in ids:
        try:
            out.append(_app(rt, app_id, core, by_app.get(app_id, []), by_tool.get(app_id, [])))
        except Exception as exc:  # one unreadable app is skipped; the rest of the map stays
            _fail(errors, f"app:{app_id}", exc)
    return out


def _app(rt: Any, app_id: str, core: str, ports: list[dict[str, Any]],
         grants: list[dict[str, Any]]) -> dict[str, Any]:  # fmt: skip
    m = rt.registry.get(app_id)
    rec = records.get_app(rt.db, app_id)
    if rec is None:  # an installed id without a row cannot happen through records; treat it as unreadable
        raise LookupError(f"{app_id} has no app record")
    home = stack_net.home(rt.db, m, core)
    state = stack_net.app_state(rt.db, app_id)
    member = shared_vpn.is_member(rt, app_id)
    declared = _p2p(m) if ports else set()
    rows = sorted((_port(r, declared) for r in ports),
                  key=lambda p: (p["host_port"], p["proto"], p["family"]))  # fmt: skip
    return {
        "id": app_id,
        "stack": stacknet.stack_of(m) or None,
        "exposure": rec.exposure,
        "home": home,
        "segment": None if state is None else str(state["status"]),
        "vpn": member,
        "memberships": _memberships(rt, m, rec, core, home, member, grants),
        "ports": rows,
        "wildcard_published": any(p["wildcard"] for p in rows),
        "publish_legacy": bool(rec.publish_legacy),
    }


def _membership(network: str, via: str, *, live: bool = False, provider: str | None = None,
                grant_id: int | None = None, expires_at: str | None = None,
                seconds_left: int | None = None) -> dict[str, Any]:  # fmt: skip
    return {"network": network, "via": via, "live": live, "provider": provider, "grant_id": grant_id,
            "expires_at": expires_at, "seconds_left": seconds_left}  # fmt: skip


def _memberships(rt: Any, m: Any, rec: Any, core: str, home: str, member: bool,
                 grants: list[dict[str, Any]]) -> list[dict[str, Any]]:  # fmt: skip
    """Return the app's joins, each computed with the helper the renderer or the reconciler uses."""
    out = [_membership(home, "home")]
    for key in m.all_containers:
        for name in linknet.container_networks(m, key, rec.exposure):
            net = linknet.docker_name(name)
            if name != linknet.CS and net != home:  # Stackhull marker = home; an observe app's link net IS its home
                out.append(_membership(net, "link_net"))
    for name in stack_net.extra_host_nets(rt, m):
        out.append(_membership(name, "extra_hosts"))
    for name in stack_net.edge_nets(rt.db, m):
        out.append(_membership(name, "edge"))
    if member:
        for name in stack_net.vpn_nets(rt, m):
            out.append(_membership(name, "tunnel"))
    for p in () if member else stack_net.providers(rt, m):  # a tunnel member's main has no network of its own
        net = stack_net.home(rt.db, p, core)
        if net != home:
            out.append(_membership(net, "provider", live=True, provider=p.id))
    for r in () if member else grants:  # grants refuse VPN tools, so a member never has a live grant join
        if str(r["network"]) != home:
            out.append(_membership(str(r["network"]), "grant", live=True, grant_id=int(r["id"]),
                                   expires_at=str(r["expires_at"]),
                                   seconds_left=net_grants.seconds_left(r)))  # fmt: skip
    unique = {(mb["network"], mb["via"]): mb for mb in out}
    return sorted(unique.values(), key=lambda mb: (mb["network"], mb["via"]))


def _port(row: dict[str, Any], declared: set[tuple[Any, ...]]) -> dict[str, Any]:
    """Shape one stored ``ports`` row; ``wildcard`` is Docker's DNAT-bypasses-ufw fact, ``p2p`` is 323b's."""
    return {
        "container": row["container"],
        "container_port": row["container_port"],
        "proto": row["proto"],
        "family": row["family"],
        "host_ip": row["host_ip"],
        "host_port": row["host_port"],
        "wildcard": _wildcard(row["host_ip"]),
        "p2p": (row["container"], row["container_port"], row["proto"]) in declared,
    }


def _wildcard(host_ip: Any) -> bool:
    """Say whether a stored host IP is ``0.0.0.0`` / ``::`` (never raises: an unparsable row is not a wildcard)."""
    try:
        return ipaddress.ip_address(str(host_ip)).is_unspecified
    except ValueError:
        return False


def _state(row: dict[str, Any]) -> dict[str, Any]:
    """Shape one ``net_segmentation`` row like ``SegmentAppOut``; the error text is redacted and cut."""
    error = row.get("last_error")
    return {"app_id": row["app_id"], "status": row["status"], "attempts": row["attempts"],
            "last_error": None if error is None else redact(str(error))[:LAST_ERROR_MAX]}  # fmt: skip


# -- grants and the VPN -------------------------------------------------------------------------


def _vpn(rt: Any, errors: list[dict[str, str]]) -> dict[str, Any]:
    """Return the shared tunnel's members, what its last render carried and every network it joins."""
    default = {"deployed": False, "members": [], "deployed_members": [], "networks": [],
               "port_forwarding": False}  # fmt: skip

    def block() -> dict[str, Any]:
        members = shared_vpn.members(rt)
        nets: set[str] = set()
        for app_id in members:
            try:
                m = rt.registry.get(app_id)
            except Exception:  # a member gone from the catalog joins nothing
                continue
            nets.update(stack_net.vpn_nets(rt, m))
        carried = shared_vpn.deployed(rt)
        return {"deployed": bool(carried), "members": members, "deployed_members": carried,
                "networks": sorted(nets), "port_forwarding": shared_vpn.forwarding_on(rt)}  # fmt: skip

    return _read(block, "vpn", errors, default=default)
