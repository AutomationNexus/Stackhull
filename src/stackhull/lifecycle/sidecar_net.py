"""The internal sidecar network of a shared-VPN member, as it runs.

A member's sidecars live on ``cs-<app>-vpn``, which ``cs-vpn-gluetun`` joins; an app off the VPN keeps them on
the default StackHull network. These reads say whether the running containers and the network match that, by name only.
They never change anything: ``shared_vpn`` creates and removes the network, a redeploy moves the sidecars.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from stackhull.apps import vpn
from stackhull.core import naming
from stackhull.lifecycle.health import container_name, on_shared


def attached(net: dict[str, Any] | None) -> list[str]:
    """Return the names of the containers a network inspect lists as attached (sorted)."""
    return sorted(str(c.get("Name") or cid) for cid, c in ((net or {}).get("Containers") or {}).items())


def users(rt: Any, app_id: str, net: dict[str, Any] | None) -> list[str]:
    """Return every container configured on ``cs-<app>-vpn`` in any state (sorted), not only the running ones.

    A network inspect lists running endpoints only, but the daemon refuses to remove a network a stopped or
    created container is still configured on, and removing it under a stopped one breaks its next start. So the
    app's own containers (its Compose project, main and sidecars) and ``cs-vpn-gluetun`` are inspected too.
    """
    name, found = vpn.sidecar_network(app_id), set(attached(net))
    names = {container_name(app_id, "main"), vpn.SHARED_CONTAINER}
    try:
        names |= {container_name(app_id, k) for k in (rt.registry.get(app_id).vpn_sidecars or {})}
    except Exception:  # an app without a manifest: its project's containers still count
        pass
    for project in (naming.project(app_id), naming.VPN_PROJECT):
        names |= {c.name for c in rt.docker.list_containers({"com.docker.compose.project": project}, all=True)}
    for c in sorted(names - found):
        info = rt.docker.inspect_container(c) or {}
        if name in (((info.get("NetworkSettings") or {}).get("Networks")) or {})                 or ((info.get("HostConfig") or {}).get("NetworkMode") == name):
            found.add(c)
    return sorted(found)


SUBNETS = "other subnets than the stored ones"  # the one drift a redeploy heals: it adopts them


def want_v6(rt: Any) -> bool:
    """Say whether a sidecar network is created with IPv6 (it follows the StackHull network's mode)."""
    return rt.settings.network.v6_mode != "off"


def _norm(subnets: Any) -> set[str]:
    out = set()
    for s in subnets:
        try:
            out.add(str(ipaddress.ip_network(str(s), strict=False)))
        except ValueError:
            out.add(str(s))
    return out


def _is_v6(subnet: str) -> bool:
    return ":" in str(subnet)


def wanted_subnets(rt: Any, app_id: str) -> list[str]:
    """Return the stored subnets a sidecar network is created with: v4 always, v6 only while IPv6 is wanted.

    The same family filter as the allocation (``alloc._pick_vpn_subnets``): a v6 row kept from an earlier mode is
    not passed to a v4-only network.
    """
    from stackhull.lifecycle.alloc import vpn_subnets  # alloc -> net.extra -> net.preflight imports this

    if getattr(rt, "db", None) is None:
        return []
    return [s for s in vpn_subnets(rt.db, app_id) if want_v6(rt) or not _is_v6(s)]


def drift(rt: Any, app_id: str, net: dict[str, Any]) -> list[str]:
    """Return how an existing ``cs-<app>-vpn`` differs from what ``ensure_sidecar_networks`` creates; [] when not.

    Internal flag, IPv6 and (when the app has stored ones) its subnets of the wanted families. IPv6 and a v6 subnet
    on a network that does not want them are ignored (a daemon default may add them; the network is internal, so
    they carry no egress), so such a network never drifts for good and never recreates gluetun each reconcile.
    No address is ever named.
    """
    out = []
    if net.get("Internal") is not True:
        out.append("not internal")
    if want_v6(rt) and not net.get("EnableIPv6"):
        out.append("IPv6 off")
    want = _norm(wanted_subnets(rt, app_id))
    have = _norm(c.get("Subnet") for c in ((net.get("IPAM") or {}).get("Config") or []) if c.get("Subnet"))
    if not want_v6(rt):
        have = {s for s in have if not _is_v6(s)}
    if want and want != have:
        out.append(SUBNETS)
    return out


def problems(rt: Any, m: Any) -> list[tuple[str, str]]:
    """Return ``(sidecar key, why)`` for each existing sidecar whose networks do not match the app's VPN state.

    The recorded member list decides (``health.on_shared``), as for main: a member's sidecar is on ``cs-<app>-vpn``
    and not on the default network; any other app's sidecar is on the default network and not on ``cs-<app>-vpn``.
    A sidecar that does not exist yet, or runs in another container's or the host's network, is not judged.
    """
    if not m.vpn_sidecars:
        return []
    from stackhull.lifecycle import stack_net  # stack_net imports the lifecycle tree

    # a non-member sidecar's fallback network is the app's own home (stack net while segmented, else core)
    member, inner, default = on_shared(rt, m.id), vpn.sidecar_network(m.id), stack_net.home(rt.db, m, rt.settings.network.name)
    out = []
    for key in sorted(m.vpn_sidecars):
        if getattr(m.vpn_sidecars[key], "network_mode", None):  # host networking: on no StackHull network at all
            continue
        info = rt.docker.inspect_container(container_name(m.id, key))
        mode = str(((info or {}).get("HostConfig") or {}).get("NetworkMode") or "")
        if info is None or mode in ("host", "none") or mode.startswith(("container:", "service:")):
            continue
        nets = set((info.get("NetworkSettings") or {}).get("Networks") or {})
        if member and inner not in nets:
            out.append((key, f"is not on {inner} (its app is on the shared VPN)"))
        elif member and default in nets:
            out.append((key, f"is still on the default network {default} (its app is on the shared VPN)"))
        elif not member and inner in nets:
            out.append((key, f"is still on {inner} (its app is off the shared VPN)"))
        elif not member and default not in nets:
            out.append((key, f"is not on the default network {default} (its app is off the shared VPN)"))
    return out
