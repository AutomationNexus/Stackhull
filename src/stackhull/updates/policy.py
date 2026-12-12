"""Auto-update policy (ARCH sections 6 and 15): the install default and the effective toggle."""

from __future__ import annotations

from typing import Any

from stackhull.apps.generations import manifest_for
from stackhull.apps.manifest import AppManifest
from stackhull.core.settings import Settings
from stackhull.docker.images import HELPER_IMAGES
from stackhull.docker.registry_client import RegistryError, parse_image_ref, split_ref
from stackhull.lifecycle import records
from stackhull.updates import versions


PROFILES = ("pinned", "notify", "safe", "manual")
ANNOUNCING = ("safe", "notify")  # profiles whose offers reach notifications and the Attention inbox


def profile_of(rt: Any, app_id: str) -> str:
    """Return the app's update profile; an unset one derives safe (toggle on) or notify (toggle off)."""
    app = records.get_app(rt.db, app_id)
    if app is None:
        return "notify"
    return app.update_profile or ("safe" if app.auto_update else "notify")


def install_default(manifest: AppManifest, settings: Settings) -> bool:
    """Return the first-install value of ``apps.auto_update`` (WP-212, D26): off unless the operator opted in.

    ``updates.notify_only_default`` is true by default, so a manifest ``auto_update.default: true`` can no longer
    turn it on. With the setting turned off the manifest default applies; a manifest can still force off.
    """
    return False if settings.updates.notify_only_default else manifest.auto_update.default


def _key(image: str) -> tuple[str, str]:
    """``(normalised repository, tag)``; the tag is empty when the ref names none."""
    name = image.partition("@")[0]
    repo, tag = split_ref(name) if ":" in name.rpartition("/")[2] else (name, "")
    ref = parse_image_ref(repo)
    return f"{ref.authority}/{ref.repository}", tag


def follows_release(image: str) -> bool:
    """Return True for a helper image (Traefik, lego, probes): it moves with the manager release (S15)."""
    try:
        repo, tag = _key(image)
        for helper in HELPER_IMAGES.values():
            h_repo, h_tag = _key(helper.ref)
            if repo == h_repo and (tag == h_tag or not h_tag):
                return True
    except RegistryError:
        return False
    return False


def update_source(rt: Any, app_id: str, key: str, ref: dict[str, Any]) -> tuple[str, str]:
    """Return the ``(repo, tag)`` an update checks and pulls for one container ref.

    A ref still on its adopted v1 image (``v1``, WP-116) may name v1's repository (an old org, Docker Hub); the
    first update moves it to the manifest's repository and tag. Every other ref checks its own repo and tag.
    """
    if ref.get("v1"):
        try:
            spec = manifest_for(rt, app_id).all_containers[key]
            return spec.image, spec.tag
        except (ValueError, KeyError):  # an app or container no longer in the catalog keeps its ref
            pass
    return ref["repo"], ref["tag"]


def ceiling_of(rt: Any, app_id: str, key: str) -> tuple[int, ...] | None:
    """Return the parsed tested ceiling of one container (WP-349), read from its manifest each time.

    ``None`` when the container has no ``update:`` block, no ceiling (exempt, custom, dormant) or an unknown app.
    """
    try:
        spec = manifest_for(rt, app_id).all_containers[key]
    except (ValueError, KeyError):
        return None
    if spec.update is None or not spec.update.ceiling:
        return None
    return versions.parse_ceiling(spec.update.ceiling, spec.update.scheme)


def above_ceiling(rt: Any, app_id: str, key: str, tag: str | None) -> bool:
    """Return True when ``tag`` parses in the container's series and lies above its tested ceiling (WP-349)."""
    ceiling = ceiling_of(rt, app_id, key)
    if ceiling is None or not tag:
        return False
    u = manifest_for(rt, app_id).all_containers[key].update
    ver = versions.parse(tag, u.scheme, u.series)
    return ver is not None and not versions.within_ceiling(ver, ceiling)


def container_auto_update(rt: Any, app_id: str, container: str) -> bool:
    """Return the container's own manifest flag, whatever the app toggle says (WP-24).

    A sidecar inherits the app toggle unless its manifest sets ``auto_update: false`` (immich's database and ml
    sidecars, paperless's Gotenberg). False for an unknown app or container.
    """
    try:
        return manifest_for(rt, app_id).all_containers[container].auto_update
    except (ValueError, KeyError):
        return False


def effective_auto_update(rt: Any, app_id: str, container: str) -> bool:
    """Return the app toggle AND the container's manifest flag AND not a helper image."""
    app = records.get_app(rt.db, app_id)
    if app is None or not app.auto_update or not container_auto_update(rt, app_id, container):
        return False
    spec = manifest_for(rt, app_id).all_containers[container]
    return not follows_release(f"{spec.image}:{spec.tag}")
