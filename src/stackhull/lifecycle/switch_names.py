"""Names of a switch group: the stable ``desk.<zone>`` label and the temporary aliases.

An installed member of a group that has a ``name`` is also reached on that label, and on every alias the
operator has not yet removed (a switch adds one). Nothing here removes an alias except
``release_alias_for``: an app that installs under an alias's own label takes it back.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.apps.switch import GROUPS
from stackhull.core import activity
from stackhull.lifecycle import records, switch_state
from stackhull.render.traefik import app_hosts


def group_hosts(rt: Any, app_id: str) -> list[str]:
    """Return ``[name, *alias labels]`` for an installed member of a named group, else ``[]``.

    A label the app already serves under its own manifest is left out (one name, one rule entry).
    """
    if rt.db is None:
        return []
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        return []
    try:
        m = rt.registry.get(app_id)
    except RegistryError:
        return []
    sw = m.switch
    group = GROUPS.get(sw.group) if sw is not None else None
    if sw is None or group is None or not group.name:
        return []
    own = set(app_hosts(m))
    labels = [group.name, *(a.host_label for a in switch_state.aliases(rt.db, sw.group))]
    return [h for i, h in enumerate(labels) if h not in own and h not in labels[:i]]


def held_hosts(rt: Any, releasing: Iterable[str] = ()) -> dict[str, str]:
    """Return ``{label: owner}`` for every group name and alias (owner ``the group <id>``).

    An alias whose label is in ``releasing`` (the installing app's own labels) is not held.
    """
    free = set(releasing)
    owners: dict[str, str] = {}
    if rt.db is None:
        return owners
    for gid, g in GROUPS.items():
        if g.name:
            owners.setdefault(g.name, f"the group {gid}")
        for a in switch_state.aliases(rt.db, gid):
            if a.host_label not in free:
                owners.setdefault(a.host_label, f"the group {gid}")
    return owners


def release_alias_for(rt: Any, app_id: str) -> list[str]:
    """Remove each alias whose label is one of ``app_id``'s own host labels; return the released labels."""
    if rt.db is None:
        return []
    released = []
    for label in app_hosts(rt.registry.get(app_id)):
        if switch_state.remove_alias(rt.db, label):
            released.append(label)
            activity.record(rt.db, actor="system", action="switch.alias_released", target=app_id,
                            detail={"host_label": label})  # fmt: skip
    return released
