"""The read-only Docker API an allowlisted bundled app may use.

An app whose main container sets ``docker_api: read`` never sees ``/var/run/docker.sock``. StackHull renders a
GET-only socket proxy beside it (``cs-<app>-dockerapi``): no network, the host socket mounted read-only, and
a unix-socket listener on a volume only the app's main mounts. This module holds the names and the allow
regex both the renderer and the lifecycle checks share; the proxy is part of the app's project, not a
manifest sidecar, so it has no ``containers`` entry, no image digest in the deployment and no manifest key.

The regex is per app: every app gets the base read set (ping, the container list, the network list)
and only the container sub-endpoints named in ``registry.DOCKER_API_ENDPOINTS``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from stackhull.core import naming

if TYPE_CHECKING:
    from stackhull.apps.manifest import AppManifest

__all__ = [
    "ALLOW_GET",
    "BASE_PATHS",
    "CONTAINER_ENDPOINTS",
    "DOCKER_HOST",
    "HELPER",
    "KEY",
    "MEM_LIMIT",
    "SOCKET",
    "SOCKET_DIR",
    "SOCKET_MODE",
    "VOLUME_KEY",
    "WATCHDOG_SECONDS",
    "allow_get",
    "allow_get_for",
    "enabled",
    "endpoints_for",
    "service",
    "volume_name",
]

HELPER = "docker-api-proxy"  # the HELPER_IMAGES entry
KEY = naming.DOCKERAPI_KEY  # the service suffix: ``<app>-dockerapi``, container ``cs-<app>-dockerapi``; no sidecar may use it
VOLUME_KEY = naming.DOCKERAPI_KEY  # the top-level compose volume key; its real name is ``volume_name(app)``
SOCKET_DIR = "/run/cs-dockerapi"  # where both containers see the private volume
SOCKET = f"{SOCKET_DIR}/docker.sock"
DOCKER_HOST = f"unix://{SOCKET}"  # what the app's main sees as ``DOCKER_HOST``
MEM_LIMIT = "64m"  # the proxy idles at about 3 MiB
PIDS_LIMIT = 256  # a small fixed Go proxy
# 0666: the volume is private to this one app, and the app image may run as any uid (0660 refuses a non-root client)
SOCKET_MODE = 0o666
# How often the proxy checks that the host socket still accepts a connection. After a Docker engine update the
# connection may break (upstream's own note); the proxy then stops (``-stoponwatchdog``) and the restart policy starts
# it on the new socket. The check is one local connect, so 30 s costs nothing.
WATCHDOG_SECONDS = 30

# The base read set every ``docker_api: read`` app gets: the liveness ping, the container list (status, names,
# labels) and the network list. Neither carries a container's ``Config.Env``.
BASE_PATHS = ("/_ping", "/containers/json", "/networks")
# The closed vocabulary of container sub-endpoints an app may add on top. ``stats``
# carries cpu/memory/network counters only; ``json`` is inspect and returns every container's ``Config.Env``;
# ``logs`` streams a container's log. No other path can be named here.
CONTAINER_ENDPOINTS = frozenset({"json", "logs", "stats"})


def allow_get(endpoints: tuple[str, ...]) -> str:
    """Return the proxy's allow regex: the base read set plus ``endpoints`` on one container, by full 64-hex id.

    The proxy matches ``^`` + regex + ``$`` but does not group alternation, so the alternation is wrapped in
    ``(?:...)``; the anchors are repeated here on purpose. The proxy matches the request *path* only (it hands
    its matcher ``r.URL.Path``), so the query string is never tested: it is unrestricted, but it cannot change which
    endpoint is reached. The optional query group at the end therefore never matches anything in practice; it is
    kept so the regex, and with it every rendered proxy command, stays byte for byte what it was.
    ``endpoints`` is a subset of ``CONTAINER_ENDPOINTS``; an empty tuple adds no container sub-path at all.
    """
    unknown = set(endpoints) - CONTAINER_ENDPOINTS
    if unknown:
        raise ValueError(f"unknown Docker API container endpoint(s): {sorted(unknown)}")
    paths = list(BASE_PATHS)
    if endpoints:  # only then: an empty ``(?:)`` would match the bare ``/containers/<id>/``
        paths.append(f"/containers/[0-9a-f]{{64}}/(?:{'|'.join(endpoints)})")
    return (
        r"^(?:/v[0-9]+\.[0-9]+)?"
        f"(?:{'|'.join(paths)})"
        r"(\?[A-Za-z0-9%=&._~:+,-]*)?$"
    )


# Alloy's regex: ping, the container list, the network list, one container's inspect and its log stream.
# Written out as the builder's output on purpose: a per-app change must leave it byte-identical, or Alloy's
# golden fixture would move. Inspect is required (Alloy reads no log without it) and returns ``Config.Env``:
# in other words, that container's environment is readable.
ALLOW_GET = allow_get(("json", "logs"))


def endpoints_for(app_id: str, key: str = "main") -> tuple[str, ...]:
    """Return the container sub-endpoints the allowlist gives ``app_id``'s ``key`` container (base set if none).

    The map lives in ``registry`` beside ``DOCKER_API_ALLOWED``; the import is deferred because ``manifest``
    imports this module and ``registry`` imports ``manifest`` (a module-level import here would be a cycle).
    """
    from stackhull.apps.registry import DOCKER_API_ENDPOINTS

    return DOCKER_API_ENDPOINTS.get((app_id, key), ())


def allow_get_for(manifest: AppManifest) -> str:
    """Return the allow regex for ``manifest``'s main container's proxy."""
    return allow_get(endpoints_for(manifest.id, "main"))


def enabled(manifest: AppManifest) -> bool:
    """Say whether ``manifest``'s main reads the Docker API through the proxy."""
    return manifest.containers.main.docker_api == "read"


def service(app_id: str) -> str:
    """Return the compose service name of an app's proxy."""
    return f"{app_id}-{KEY}"


def volume_name(app_id: str) -> str:
    """Return the Docker name of the volume that carries an app's proxy socket."""
    return naming.dockerapi_volume(app_id)
