"""Switchable app groups: the groups table and pure lookups over a registry."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from stackhull.apps.manifest import SwitchFrom
    from stackhull.apps.registry import Registry


@dataclass(frozen=True)
class SwitchGroup:
    """One switchable group; ``name`` is the group's own DNS label (``None`` = internal only)."""

    title: str
    exclusive: bool
    name: str | None = None


GROUPS: dict[str, SwitchGroup] = {
    "remote-desktop": SwitchGroup("Remote desktop server", exclusive=True, name="desk"),
    "cf-solver": SwitchGroup("Cloudflare solver", exclusive=False),
}


def members(registry: Registry, group: str) -> tuple[str, ...]:
    """Sorted ids of the apps whose ``switch.group`` is ``group``."""
    return tuple(m.id for m in registry.all() if m.switch is not None and m.switch.group == group)


def recipe(registry: Registry, from_id: str, to_id: str) -> SwitchFrom | None:
    """Return the target's recipe for switching from ``from_id``; ``None`` when there is none."""
    sw = registry.get(to_id).switch
    return None if sw is None else sw.from_.get(from_id)


@dataclass(frozen=True)
class Conflict:
    """An exclusive group already holds ``installed`` (installed or parked), so ``app_id`` cannot be installed."""

    group: str
    installed: str
    parked: bool = False
    interrupted: bool = False  # a switch away from ``installed`` stopped half way

    @property
    def message(self) -> str:
        """The refusal, naming the member that holds the group."""
        if self.interrupted:
            return (f"a switch from {self.installed} in the {GROUPS[self.group].title} group was interrupted; "
                    f"roll it back before installing another member")  # fmt: skip
        held = "parked by a switch" if self.parked else "installed"
        return (f"{self.installed} is {held} in the {GROUPS[self.group].title} group; "
                f"switch from {self.installed} instead of installing a second member")  # fmt: skip

    @property
    def detail(self) -> dict[str, str]:
        """The error body's ``detail``."""
        return {"group": self.group, "installed": self.installed}


def group_conflict(rt: Any, app_id: str, also_installed: Iterable[str] = ()) -> Conflict | None:
    """Return what blocks installing ``app_id``, or ``None``.

    An already installed ``app_id`` is never refused (redeploy, start, update). ``also_installed`` adds apps
    about to be installed (a wizard batch).
    """
    sw = rt.registry.get(app_id).switch
    if sw is None or not sw.exclusive:
        return None
    from stackhull.lifecycle import records, switch_state  # inside: registry imports this module

    installed = set(records.installed_apps(rt.db))
    if app_id in installed:
        return None
    for other in members(rt.registry, sw.group):
        if other != app_id and (other in installed or other in also_installed):
            return Conflict(sw.group, other)
    for other in switch_state.parked_members(rt.db, sw.group):
        if other != app_id:
            return Conflict(sw.group, other, parked=True)
    for other in switch_state.interrupted_members(rt.db, sw.group):
        if other != app_id:
            return Conflict(sw.group, other, interrupted=True)
    return None


def summary(rt: Any, app_id: str, installed: set[str] | None = None) -> dict[str, Any] | None:
    """``AppSummary.switch`` for ``app_id``; ``None`` when it is in no group."""
    sw = rt.registry.get(app_id).switch
    if sw is None:
        return None
    from stackhull.lifecycle import records, switch_state  # inside: registry imports this module

    installed = set(records.installed_apps(rt.db)) if installed is None else installed
    mem = members(rt.registry, sw.group)
    held = [m for m in mem if m in installed]
    parked = [m for m in switch_state.parked_members(rt.db, sw.group) if m != app_id]
    g = GROUPS.get(sw.group)
    return {"group": sw.group, "title": g.title if g else sw.group, "exclusive": sw.exclusive,
            "members": list(mem), "installed_member": held[0] if held else None,
            "parked_by": parked[0] if parked else None,
            "can_switch_from": [m for m in held if m != app_id and m in sw.from_]}  # fmt: skip
