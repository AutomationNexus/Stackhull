"""Install, start and stop ordering and removal blockers."""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection, Iterable
from graphlib import TopologicalSorter

from stackhull.apps.registry import Registry, RegistryError

log = logging.getLogger(__name__)


def install_plan(registry: Registry, app_id: str, installed: Collection[str]) -> list[str]:
    """List the missing ``requires`` in install order, then the app itself."""
    return [i for i in registry.install_order([app_id]) if i == app_id or i not in installed]


def start_order(registry: Registry, ids: Iterable[str], installed: Collection[str]) -> list[str]:
    """``ids`` providers-first: hard ``requires`` edges, then soft edges to link providers.

    A soft edge that would close a cycle is dropped (and logged).
    """
    wanted = set(ids)
    needs: dict[str, set[str]] = {i: set(registry.get(i).requires) & wanted for i in wanted}
    for app_id in sorted(wanted):
        for c in registry.get(app_id).consumes:
            for prov in registry.providers_of(c.capability):
                if prov == app_id or prov not in wanted or prov not in installed:
                    continue
                if _reaches(needs, prov, app_id):
                    log.warning("start order: dropping soft edge %s -> %s (cycle)", app_id, prov)
                else:
                    needs[app_id].add(prov)
    sorter = TopologicalSorter(needs)
    sorter.prepare()
    order: list[str] = []
    while sorter.is_active():
        ready = sorted(sorter.get_ready())
        order.extend(ready)
        sorter.done(*ready)
    return order


def _reaches(needs: dict[str, set[str]], start: str, goal: str) -> bool:
    """Return True when ``goal`` is reachable from ``start`` along ``needs`` edges."""
    seen, todo = set(), [start]
    while todo:
        node = todo.pop()
        if node == goal:
            return True
        if node not in seen:
            seen.add(node)
            todo.extend(needs.get(node, ()))
    return False


def cascade_order(registry: Registry, ids: Iterable[str], warn: Callable[[str], None] = log.warning) -> list[str]:
    """``ids`` providers-first over ``requires``, ``mounts_from`` and ``consumes`` edges; ties by id.

    ``requires``, ``mounts_from`` and a ``need: required`` consume always hold. An optional consume that would
    close a cycle is dropped, as in ``start_order`` (qbittorrent's optional webhook-sink use of crossseed must
    not undo crossseed's required torrent client). The apps of a cycle that remains go alphabetically among
    themselves, as one step of the order, and ``warn`` hears of each such cycle once. An app without a
    manifest has no edges.
    """
    wanted = sorted(set(ids))
    soft: dict[str, list[str]] = {}
    needs = {i: _needs(registry, i, soft) & set(wanted) - {i} for i in wanted}
    for i in wanted:
        for prov in soft[i]:
            if prov in wanted and prov != i and prov not in needs[i]:
                if _reaches(needs, prov, i):
                    log.debug("cascade order: dropping soft edge %s -> %s (cycle)", i, prov)
                else:
                    needs[i].add(prov)
    group = {i: tuple(j for j in wanted if _reaches(needs, i, j) and _reaches(needs, j, i)) for i in wanted}
    for ring in sorted({g for g in group.values() if len(g) > 1}):
        warn(f"the shared-VPN members {', '.join(ring)} depend on each other: they restart in alphabetical order")
    sorter = TopologicalSorter({g: {group[d] for i in g for d in needs[i]} - {g} for g in group.values()})
    sorter.prepare()  # the groups' graph has no cycle left
    order: list[str] = []
    while sorter.is_active():
        ready = sorted(sorter.get_ready())  # a group sorts by its smallest id (its first)
        order.extend(i for g in ready for i in g)
        sorter.done(*ready)
    return order


def _needs(registry: Registry, app_id: str, soft: dict[str, list[str]]) -> set[str]:
    """Return the apps ``app_id`` must have running first; ``soft[app_id]`` gets its optional providers."""
    soft[app_id] = []
    try:
        m = registry.get(app_id)
    except RegistryError:
        return set()
    hard = {*m.requires, *m.mounts_from_apps()}
    for c in m.consumes:
        (hard.update if c.need == "required" else soft[app_id].extend)(registry.providers_of(c.capability))
    return hard


def stop_order(registry: Registry, ids: Iterable[str], installed: Collection[str]) -> list[str]:
    """Reverse of ``start_order``: dependents first."""
    return start_order(registry, ids, installed)[::-1]


def removal_blockers(registry: Registry, app_id: str, installed: Collection[str]) -> list[str]:
    """Installed apps that depend on ``app_id`` (``requires`` or ``mounts_from``)."""
    return [d for d in registry.dependents(app_id) if d in installed]
