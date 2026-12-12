"""Data-tree names an app needs: the one place a ``media.categories``/``media.libraries`` change is applied.

``PUT /api/settings/media`` and an install of an app whose manifest has a ``media`` block both end here. A change
creates the missing ``torrents/<category>/`` and ``media/<library>/`` folders (``storage.layout.create_layout``, the same
ownership code as the layout job) and queues a ``links.sync`` for the ``torrent-client`` capability, so every
torrent-client consumer gets the new category. Nothing is ever deleted.

An install only appends: a name the operator already has stays where it is, and one the operator removed on purpose
comes back only for an app that asks for it again. A host that installed Lidarr before it joined the defaults
(``media.categories`` and ``media.libraries`` only reach a fresh install) gets ``lidarr`` and ``music`` this way.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from stackhull.links import reconcile
from stackhull.storage.layout import LayoutReport, MountUnavailableError, create_layout, validate_segment
from stackhull.storage.ownership import Chown, PathEscapeError

_log = logging.getLogger(__name__)

Create = Callable[..., LayoutReport]


class MediaApplyError(Exception):
    """The folders could not be created; the lists are back to what they were."""


def apply_change(rt: Any, old: Any, *, create: Create = create_layout, chown: Chown | None = None,
                 actor: str = "operator") -> dict[str, list[str]]:  # fmt: skip
    """Create the folders of the new categories/libraries and queue the torrent-client sync; never delete.

    ``old`` is the ``media`` group before the change; the new lists are already stored. A folder that cannot be created
    puts ``old``'s lists back and raises ``MediaApplyError``. Returns ``created`` and ``left_in_place`` (names the change
    dropped, whose folders stay).
    """
    try:
        report = create(rt.settings, chown=chown)
    except (OSError, PathEscapeError, ValueError) as exc:
        rt.store.update("media", {"categories": old.categories, "libraries": old.libraries}, actor=actor)
        raise MediaApplyError(f"could not create the folders, settings unchanged: {exc}") from None
    for entry in report.mode_fixed:
        _log.info("media settings: set mode 0775 (was %04o): %s", entry["mode"], entry["path"])
    new = rt.settings.media
    left = [f"torrents/{c}" for c in old.categories if c not in new.categories]
    left += [f"media/{x}" for x in old.libraries if x not in new.libraries]
    reconcile.request_sync(rt, {"capability": "torrent-client"}, actor=actor)
    return {"created": report.created, "left_in_place": left}


def missing(rt: Any, m: Any) -> tuple[list[str], list[str]]:
    """Return the ``(categories, libraries)`` of ``m.media`` that the stored settings do not list yet, in manifest order."""
    have = rt.settings.media
    return ([c for c in m.media.categories if c not in have.categories],
            [x for x in m.media.libraries if x not in have.libraries])  # fmt: skip


def ensure(rt: Any, m: Any, *, create: Create = create_layout, chown: Chown | None = None,
           actor: str = "system") -> dict[str, list[str]] | None:  # fmt: skip
    """Append what ``m``'s ``media`` block names and the stored lists lack, then run the settings follow-up.

    Returns ``None`` when nothing was missing (no write, no folder, no sync). Append-only: an existing entry keeps its
    place and nothing is removed.

    Raises
    ------
    MediaApplyError
        The folders could not be created (or a required mount is absent); the stored lists are put back first.
    """
    cats, libs = missing(rt, m)
    if not (cats or libs):
        return None
    for name in (*cats, *libs):
        validate_segment(name)  # the manifest pattern already says the same; a bad name never reaches the store
    old = rt.store.get("media")
    rt.store.update("media", {"categories": [*old.categories, *cats], "libraries": [*old.libraries, *libs]}, actor=actor)
    try:
        return apply_change(rt, old, create=create, chown=chown, actor=actor)
    except MountUnavailableError as exc:  # an absent required mount: nothing was created, so the lists go back too
        rt.store.update("media", {"categories": old.categories, "libraries": old.libraries}, actor=actor)
        raise MediaApplyError(f"could not create the folders, settings unchanged: {exc}") from None
