"""Stack networks: one private bridge per app stack, joined by a consumer while it is linked (Phase NetSeg).

Pure: no Docker, no disk. Every app stack (``apps/stacks.py``) gets ``cs-<stack>``; custom apps share ``cs-custom``;
the core ``stackhull`` bridge stays for Traefik, gluetun and the manager. An app is on its own stack network;
a consumer also joins a provider's stack network while it has a link to an app there that it did not turn off
(``memberships``). A link network (``apps/linknet``) is a second, declared attachment beside it. The
manager creates each one with ``spec``; nothing wires the membership live yet (this module is the pure model and the
Docker primitives).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from typing import Any

from stackhull.apps import linknet
from stackhull.docker.controller import label_value, managed_labels
from stackhull.links import kept
from stackhull.net.ipam import gateway_for
from stackhull.net.network import GATEWAY_MODE_OPTION, _gateway_mode, _lower_half

CORE = ""  # the core network in the sets below; its real name is ``settings.network.name`` (never built here)
CUSTOM = "custom"  # every operator-defined app shares this one network
BUILTIN = "builtin"  # the Traefik app's group: it lives on the core network and joins every stack network
PREFIX = linknet.PREFIX  # ``cs-``
# ``cs-observe`` was a link network before it became the observe stack network: one network, not two.
# Until ``lifecycle/stack_net`` replaces ``link_net`` and the migration recreates it with the stack label,
# an existing network may still carry the link label, so ``is_ours`` accepts either for that stack.
LEGACY_NETWORK_LABELS: dict[str, str] = {"observe": "link:observe"}
# the gw_priority a segmented container puts on every StackHull-managed attachment that is not its home network,
# so the home stack network keeps the default route (Docker: highest wins, default 0, ties by network name). One
# definition, used by the render (``render.compose``) and the live join (``lifecycle.stack_net.connect``).
JOIN_GW_PRIORITY = -1


def stack_of(manifest: Any) -> str:
    """Return the stack an app belongs to: its manifest ``group``, ``CORE`` for the built-in app, else ``custom``.

    Never raises: an app without a group (a loose or partial manifest) is custom, and the built-in app (Traefik,
    group ``builtin``) is on the core network — there is no ``cs-builtin`` to create or join.
    """
    group = getattr(manifest, "group", None)
    return CORE if group == BUILTIN else group or CUSTOM


def name(stack: str, prefix: str = PREFIX) -> str:
    """Return the Docker network name of stack ``stack``: ``cs-<stack>``.

    ``CORE`` is returned unchanged: it is the StackHull network, whose real name is the operator's setting, so a caller
    passes that name where it needs the core network (the same prefix seam as ``linknet.docker_name``).
    """
    return stack if stack == CORE else f"{prefix}{stack}"


def labels(stack: str) -> dict[str, str]:
    """Return the labels StackHull puts on stack network ``stack``; both mark it as one StackHull made for that stack."""
    return {linknet.MANAGED_LABEL: "true", linknet.NETWORK_LABEL: f"stack:{stack}"}


def is_ours(net: Mapping[str, Any] | None, stack: str) -> bool:
    """Say whether a network inspect carries the labels of stack network ``stack``.

    The stack label is ``stack:<stack>``. A network made earlier for the observe stack still carries the link
    label ``link:observe`` (``LEGACY_NETWORK_LABELS``): it is the same one network, so it is accepted too.
    """
    have = (net or {}).get("Labels") or {}
    if not managed_labels(have):
        return False
    accepted = {f"stack:{stack}"}
    if stack in LEGACY_NETWORK_LABELS:
        accepted.add(LEGACY_NETWORK_LABELS[stack])
    return label_value(have, linknet.NETWORK_LABEL) in accepted


def spec(stack: str, *, v4_subnet: Any, v6_subnet: Any, v6_mode: str) -> dict[str, Any]:
    """Return the ``network_create`` keyword arguments of stack network ``stack`` (pure, golden-testable).

    A plain bridge, not ``internal``, dual-stack following the host's v6 mode (``off`` leaves v6 out). Each pool's
    ``ip_range`` is the lower half of its subnet, so static addresses above it stay free; the gateway is the first
    host address (``.1`` / ``::1``). Like the core network (``net.network.network_spec``), the v6 gateway mode is
    carried as an option so a ``routed`` host routes a stack's v6 traffic instead of NATing it.
    ``v6_subnet`` is required unless ``v6_mode`` is ``off``.
    """
    v4 = _net(v4_subnet)
    ipam = [_pool(v4)]
    options: dict[str, str] = {}
    if v6_mode != "off":
        if v6_subnet is None:
            raise ValueError(f"v6 mode {v6_mode!r} needs a v6 subnet")
        ipam.append(_pool(_net(v6_subnet)))
        options[GATEWAY_MODE_OPTION] = _gateway_mode(v6_mode)
    return {"driver": "bridge", "enable_ipv6": v6_mode != "off", "internal": False,
            "ipam": ipam, "labels": labels(stack), "options": options}  # fmt: skip


def memberships(apps: Mapping[str, Any], links: Iterable[Any]) -> dict[str, frozenset[str]]:
    """Return, per app id, the stacks it joins by link beyond its own.

    A ``links`` row (``0210_links.sql``) joins its consumer to the provider's stack as soon as it says the consumer
    wants the provider — ``mode != 'off'`` and ``status != 'inactive'`` — whether the hook has run yet or not: a
    ``pending`` row is exactly when the first hook runs, and a ``manual`` link keeps that status for good. An
    ``error``/``conflict``/``exists-unmanaged`` row is still an intent, so it joins too; only ``inactive`` (the
    operator turned it off), ``off`` and a row kept only to report the entries a failed unlink left
    (``links.kept.is_kept``: the consumer moved away from that provider, and its ``off`` retry needs no join, the
    manager reaches the consumer itself) do not. A custom provider contributes no join, neither does a provider in
    the consumer's own stack, and the built-in app (``CORE``) has no stack network to join. Every app in ``apps``
    is keyed, with an empty set when it joins nothing.
    """
    out: dict[str, set[str]] = {app_id: set() for app_id in apps}
    for row in links:
        consumer, provider = row["consumer"], row["provider"]
        if consumer not in out or row["mode"] == "off" or row["status"] == "inactive" or kept.is_kept(row):
            continue
        manifest = apps.get(provider)
        if manifest is None:  # removed from the catalog: nothing to join
            continue
        stack = stack_of(manifest)
        own = stack_of(apps[consumer])
        if stack not in (own, CORE, CUSTOM) and own != CUSTOM:
            out[consumer].add(stack)
    return {app_id: frozenset(stacks) for app_id, stacks in out.items()}


def _net(value: Any) -> Any:
    """Return ``value`` as an ``ipaddress`` network (a string subnet is accepted)."""
    return value if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)) \
        else ipaddress.ip_network(str(value), strict=False)


def _pool(subnet: Any) -> dict[str, str]:
    """Return the IPAM pool of ``subnet``: the gateway first host, the dynamic range its lower half."""
    return {"subnet": str(subnet), "gateway": str(gateway_for(subnet)), "ip_range": str(_lower_half(subnet))}
