"""The link networks as they were judged: ``cs-<name>`` read-only helpers (ADR-093, WP-261d; created by WP-287's owner).

``apps/linknet`` says who is on which network. Since D50 the networks themselves are created by
``lifecycle/stack_net`` (``ensure_app`` / ``ensure_all``; a stack network is never dropped with an app), so this
module keeps only the pieces the doctor and the preflight read (``problems``, ``attached_unexpected``, ``users``,
``drift``, ``vanished``, ``awaits_redeploy``), the legacy subnet pick and the ``network`` lock. None of them
changes anything (WP-290 rewrites the doctor side).

A legacy link network is a plain bridge: not internal, no IPv6, no static addresses. Its subnet is picked clear of
the host and of every Docker network when it is created, and is neither stored nor compared afterwards.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterator
from typing import Any

from stackhull.apps import linknet
from stackhull.core import locks
from stackhull.lifecycle.health import container_name
from stackhull.net import ipam

LOCK = "network"
LOCK_TIMEOUT_S = 120.0
# the two ``problems`` items an app's redeploy fixes when an update gave it link networks (``awaits_redeploy``)
_MISSING = re.compile(r"^\S+ is missing \(cs redeploy \S+\)$")
_NOT_ON_LINK = re.compile(r"^\S+ is not on (?!the Stackhull network )\S+ \(cs redeploy \S+\)$")
_held = locks.held  # a seam for the tests


class LinkNetworkConflict(RuntimeError):
    """A network with a link network's name exists and is not one Stackhull made for it."""


def _conflict(name: str) -> LinkNetworkConflict:
    return LinkNetworkConflict(f"a network named {name} exists and is not managed; remove or rename it")


@contextlib.contextmanager
def _network_lock(rt: Any, *, create: bool = True) -> Iterator[None]:
    """Hold the ``network`` lock: a job that holds it already keeps it; one that holds none takes it.

    A caller that holds other locks but not ``network`` cannot take it out of canonical order (``core/locks``) and
    never goes on as if it were serialized (WP-321): with ``create=True`` it gets ``LockOrderError`` naming what it
    holds. ``create=False`` (``stack_net.ensure_app``, which accepts the network another job made first) allows an
    app-only scope and acquires nothing.
    """
    held = _held()
    if LOCK in held:
        yield
        return
    if held:
        if not create:
            yield
            return
        raise locks.LockOrderError(f"the {LOCK} lock is needed before {', '.join(held)}; it cannot be taken now")
    with locks.acquire(LOCK, timeout=LOCK_TIMEOUT_S, owner="link_net", paths=rt.paths):
        yield


def _pick_subnet(rt: Any, name: str = "observe") -> str:
    """Return a free IPv4 /24 for a new link network (``ipam.allocate``: it reads every stored subnet, WP-320)."""
    v4 = ipam.allocate(rt, "link", name).v4
    assert v4 is not None  # noqa: S101 - allocate always picks a v4 for a link
    return str(v4)


def drift(net: dict[str, Any]) -> list[str]:
    """Return how an existing, labelled link network differs from what ``ensure`` creates; [] when not."""
    out = []
    if net.get("Internal"):
        out.append("internal")
    if net.get("EnableIPv6"):
        out.append("IPv6 on")
    if str(net.get("Driver") or "bridge") != "bridge":
        out.append(f"driver {net.get('Driver')}")
    return out


def _members(rt: Any, n: str) -> list[Any]:
    try:
        return linknet.members(rt.registry, n)
    except Exception:  # only a log line, or nothing expected
        return []


def _member_ids(rt: Any, n: str) -> list[str]:
    return [x.id for x in _members(rt, n)]


def users(rt: Any, n: str, net: dict[str, Any] | None, *, name_prefix: str = linknet.PREFIX) -> list[str]:
    """Return every container configured on link network ``n`` in any state (sorted), not only the running ones.

    A network inspect lists running endpoints only, and the daemon refuses to remove a network a stopped
    container is configured on (or that container's next start fails). So every member's Compose project is
    inspected too (``sidecar_net.users`` does the same for ``cs-<app>-vpn``).
    """
    name = linknet.docker_name(n, name_prefix)
    found = {str(c.get("Name") or cid) for cid, c in ((net or {}).get("Containers") or {}).items()}
    names: set[str] = set()
    for mid in _member_ids(rt, n):
        names.add(container_name(mid, "main"))
        names |= {c.name for c in rt.docker.list_containers({"com.docker.compose.project": f"cs-{mid}"}, all=True)}
    for c in sorted(names - found):
        info = rt.docker.inspect_container(c) or {}
        if name in (((info.get("NetworkSettings") or {}).get("Networks")) or {}):
            found.add(c)
    return sorted(found)


def vanished(text: str, m: Any, *, name_prefix: str = linknet.PREFIX) -> bool:
    """Say whether a failed ``up``'s output says one of ``m``'s link networks was not found (a concurrent drop)."""
    for n in linknet.declared(m):
        name = re.escape(linknet.docker_name(n, name_prefix))
        if re.search(rf"network {name}\b[^\n]*(?:could not be found|not found)", text or ""):
            return True
    return False


def link_keys(m: Any, n: str | None = None) -> list[str]:
    """Return the container keys of ``m`` on a link network (``n``, else any), main first: a sidecar's too (WP-267)."""
    return [k for k, c in m.all_containers.items() if (n in c.link_networks if n else c.link_networks)]


def problems(rt: Any, m: Any, exposure: str, *, name_prefix: str = linknet.PREFIX) -> list[str]:
    """Return what is wrong with installed app ``m``'s link networks and its containers' attachments (read-only).

    A missing or unmanaged network; a container that runs but is not on a network it declares (main, and an
    allowlisted sidecar: WP-267); a sidecar on a link network that is off the Stackhull network; and the isolation
    drift: a main the render keeps off the Stackhull network (``on_default_network: false``, exposure ``internal``)
    that is attached to it. A container that does not exist (yet) is judged on its networks only.
    """
    out: list[str] = []
    names = linknet.declared(m)
    if not names:
        return out
    for n in names:
        name = linknet.docker_name(n, name_prefix)
        net = rt.docker.network_inspect(name)
        if net is None:
            out.append(f"{name} is missing (cs redeploy {m.id})")
        elif not linknet.is_ours(net, n):
            out.append(f"a network named {name} exists and is not managed; remove or rename it")
    from stackhull.lifecycle import stack_net  # stack_net imports this module

    cs_net = stack_net.home(rt.db, m, rt.settings.network.name)  # WP-289: the app's own home net (core while legacy)
    for key in dict.fromkeys(["main", *link_keys(m)]):
        who = container_name(m.id, key)
        info = rt.docker.inspect_container(who)
        if info is None:
            continue
        nets = set(((info.get("NetworkSettings") or {}).get("Networks")) or {})
        own = m.all_containers[key].link_networks
        for n in own:
            name = linknet.docker_name(n, name_prefix)
            if name not in nets and not any(name in p for p in out):
                out.append(f"{who} is not on {name} (cs redeploy {m.id})")
        if not linknet.on_cs(m, key, exposure) and cs_net in nets:
            only = ", ".join(linknet.docker_name(n, name_prefix) for n in own)
            out.append(f"{who} is on the Stackhull network {cs_net} but must be on {only} only "
                       f"(isolation drift; cs redeploy {m.id})")  # fmt: skip
        elif key != "main" and own and cs_net not in nets:
            out.append(f"{who} is not on the Stackhull network {cs_net}, so it cannot reach {m.id} (cs redeploy {m.id})")
    return out


def awaits_redeploy(why: str) -> bool:
    """Say whether a :func:`problems` item is one an older render leaves behind until the app's redeploy (D49).

    Only a link network that is missing and a container that is not on its link network: what an app deployed
    before a Stackhull update gave it ``link_networks`` looks like. A same-name unmanaged network, a sidecar off the Stackhull
    network and the isolation drift (a container on the Stackhull network it must be off, ADR-093) are never that.
    """
    if "isolation drift" in why:
        return False
    return bool(_MISSING.search(why) or _NOT_ON_LINK.search(why))


def attached_unexpected(rt: Any, n: str, *, name_prefix: str = linknet.PREFIX) -> list[str]:
    """Return the containers attached to link network ``n`` that no member declares (its main, or its sidecar)."""
    net = rt.docker.network_inspect(linknet.docker_name(n, name_prefix))
    expected = {container_name(x.id, k) for x in _members(rt, n) for k in link_keys(x, n)}
    found = {str(c.get("Name") or cid) for cid, c in ((net or {}).get("Containers") or {}).items()}
    return sorted(found - expected)
