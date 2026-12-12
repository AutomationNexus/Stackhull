"""The safety rails applied to a plan before any write: each one only moves ``auto`` items to ``review``."""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any

from stackhull.dns.facts import Facts, prefix64
from stackhull.dns.plan import AUTO, REVIEW, Plan, PlanItem

WRITE_ACTIONS = ("create", "update")


def _hold(item: PlanItem, why: str) -> PlanItem:
    return replace(item, cls=REVIEW, reason=f"{item.reason}; held: {why}")


def _changes(item: PlanItem) -> bool:
    return item.action == "update" and item.live is not None and item.live.record.content != item.record.content


def _v6(text: str) -> ipaddress.IPv6Address | None:
    try:
        return ipaddress.IPv6Address(text)
    except ValueError:
        return None


def explained(item: PlanItem, facts: Facts) -> bool:
    """Whether an address update follows a fact recorded this run: the fresh public v4, or a moved v6 prefix."""
    new, old = item.record.content, item.live.record.content if item.live else ""
    if item.record.type == "A":
        return facts.public_v4.fresh and new == facts.public_v4.value
    if item.record.type == "AAAA" and facts.host_v6 is not None:
        a, b = _v6(old), _v6(new)
        if a is None or b is None:
            return False
        here = prefix64(facts.host_v6)
        moved = b in here and a not in here
        same_suffix = int(a) & ((1 << 64) - 1) == int(b) & ((1 << 64) - 1)
        return moved and (same_suffix or b == facts.host_v6)
    return False


def apply(plan: Plan, *, settings: Any, facts: Facts) -> Plan:
    """Return the plan after the rails: stale facts, family wipe, the write cap, then the mode.

    ``settings`` is the ``dns`` group (``mode``, ``write_cap``). ``off`` and ``review`` hold every auto item.
    """
    items = list(plan.items)

    def each(test: Any, why: str) -> None:
        for n, i in enumerate(items):
            if i.cls == AUTO and test(i):
                items[n] = _hold(i, why)

    # stale facts: an address StackHull cannot vouch for this run is never written on its own
    if not facts.public_v4.fresh:
        each(lambda i: i.record.type == "A" and i.action in WRITE_ACTIONS, "the public IPv4 is stale or unknown")
    if facts.host_v6 is None:
        each(lambda i: i.record.type == "AAAA" and i.action in WRITE_ACTIONS, "the host IPv6 is unknown")
    # family wipe: moving more than half of a family's addresses at once needs a fact that explains it
    for fam in ("A", "AAAA"):
        moving = [i for i in items if i.cls == AUTO and i.record.type == fam and _changes(i)]
        if moving and len(moving) * 2 > plan.cs_counts.get(fam, 0):
            odd = {i.id for i in moving if not explained(i, facts)}
            each(lambda i, odd=odd: i.id in odd, f"it changes more than half of the {fam} records")
    # write cap: an unusually large run goes to review as a whole
    if sum(i.cls == AUTO for i in items) > settings.write_cap:
        each(lambda i: True, "over write cap")
    if settings.mode != "auto":
        each(lambda i: True, f"{settings.mode} mode")
    return replace(plan, items=items)
