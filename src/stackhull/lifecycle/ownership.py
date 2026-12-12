"""The owner a deploy owns an app's managed config directories as (one rule for every caller).

A fresh install creates the config directories (``storage.layout.ensure_app_config_dirs``) as the app's
owner, and a switch copies files in as the target's owner (``lifecycle.transfer``). The rule is:

* the manifest's explicit ``containers.main.owner`` (``"UID:GID"``) when set: the uid:gid of the app's own
  image when it runs non-root (e.g. Stalwart's generation-1 image, uid 2000), which the old ``runs_as``
  heuristic cannot express;
* else ``(0, 0)`` for a ``runs_as: image`` main (the image runs as its own uid, often root; StackHull keeps its
  dirs root-owned and the image writes them as itself only when it can);
* else the media ``(puid, pgid)`` for ``runs_as: uid`` / ``lsio``.

The manifest refuses ``owner`` unless the main container runs ``runs_as: image`` (sidecars never carry it).
``redeploy`` decides from the installed generation's manifest; ``switch`` and ``app_import`` decide from the
generation-0 manifest (``registry.get``), and hook file writes stay on the media ids. ``media_owned`` is the
same rule seen from the ownership scan (``records.app_config_dirs``): only dirs whose owner is the media ids
are walked, so the scan never chowns an explicitly owned store back.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from stackhull.apps.manifest import AppManifest
    from stackhull.core.settings import Settings


def owner_rule(runs_as: str, owner: str | None, puid: int, pgid: int) -> tuple[int, int]:
    """Return the ``(uid, gid)`` a managed config dir/file gets, from the raw manifest fields.

    ``owner`` is the validated ``"UID:GID"`` string (``ContainerSpec.owner``) or ``None``.
    """
    if owner is not None:
        uid, gid = owner.split(":")
        return int(uid), int(gid)
    return (0, 0) if runs_as == "image" else (int(puid), int(pgid))


def config_owner(manifest: AppManifest, settings: Settings) -> tuple[int, int]:
    """Return the owner ``manifest``'s managed config directories are created/copied as."""
    main = manifest.containers.main
    return owner_rule(main.runs_as, main.owner, settings.media.puid, settings.media.pgid)


def media_owned(manifest: AppManifest) -> bool:
    """Return whether ``manifest``'s config dirs belong to the media ``puid:pgid`` (the ownership scan's set).

    True exactly when ``owner_rule`` falls through to the media ids: no explicit ``owner`` and a main
    container that runs as ``uid`` or ``lsio``.
    """
    main = manifest.containers.main
    return main.owner is None and main.runs_as in ("lsio", "uid")
