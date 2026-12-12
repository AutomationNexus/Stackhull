"""The guardrails of a custom app: what hands the container the host, and the risk to show.

Paths are judged with POSIX semantics on every OS. A path is checked twice, lexically and
as the resolver (real: ``os.path.realpath``) sees it, and the stricter answer wins.
"""

from __future__ import annotations

import os
import posixpath
from typing import Any, Protocol

from pydantic import BaseModel

SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")
RISKS = {
    "privileged": "the container gets every device and capability on the host",
    "host_network": "the container shares the host network stack, bypasses the bridge and any port isolation",
    "docker_sock": "Docker socket access is root on the host",
    "cap_add": "added capabilities widen what the container can do on the host",
    "host_path_outside_roots": "the container can read or change host files outside StackHull's directories",
}


class Guardrail(BaseModel):
    """One triggered guardrail; ``id`` is API contract."""

    id: str
    detail: str
    risk: str


class PathResolver(Protocol):
    """Maps a host path to where it really points (symlinks followed)."""

    def resolve(self, path: str) -> str:
        """Return ``path`` with symlinks followed."""
        ...


class RealResolver:
    """``os.path.realpath`` on a POSIX host; plain normalisation elsewhere (nothing real to follow)."""

    def resolve(self, path: str) -> str:
        """Return the real path."""
        return os.path.realpath(path) if os.name == "posix" else canon(path)


def canon(path: str) -> str:
    """Normalise ``..``, duplicate and trailing slashes; always one leading ``/``."""
    return posixpath.normpath("/" + path.lstrip("/"))


def inside(path: str, root: str) -> bool:
    """``commonpath``, never ``startswith``: ``/data-other`` is not inside ``/data``."""
    return posixpath.commonpath([path, root]) == root


def _forms(resolver: PathResolver, path: str) -> set[str]:
    return {canon(path), canon(resolver.resolve(path))}


def _mounts(definition: Any) -> list[str]:
    return [m.source for m in definition.mounts if m.kind == "host"]


def _classify(definition: Any, settings: Any, resolver: PathResolver) -> tuple[list[str], list[str], list[str]]:
    """Return the host mounts reaching the Docker socket, those outside the roots, and the warnings."""
    paths = settings.paths
    roots = {r for p in (paths.config_root, paths.data_root) for r in _forms(resolver, p)}
    data = _forms(resolver, paths.data_root)
    sock: set[str] = set()
    outside: set[str] = set()
    warn: list[str] = []
    for src in _mounts(definition):
        forms = _forms(resolver, src)
        if any(inside(s, f) for f in forms for s in SOCKETS):  # the socket itself or a directory holding it
            sock.add(src)
        if any(not any(inside(f, r) for r in roots) for f in forms):
            outside.add(src)
        elif all(any(inside(f, r) and f != r for r in data) for f in forms):
            warn.append(f"{src} is inside the data root: use the data mount so hardlinks keep working")
    return sorted(sock), sorted(outside), warn


def evaluate(definition: Any, settings: Any, resolver: PathResolver | None = None) -> list[Guardrail]:
    """Return every guardrail the definition triggers, in a fixed order; the host mounts are judged by path."""
    sock, outside, _ = _classify(definition, settings, resolver or RealResolver())
    found = [
        ("privileged", "privileged: true") if definition.privileged else None,
        ("host_network", "network_mode: host") if definition.network_mode else None,
        ("docker_sock", ", ".join(sock)) if sock else None,
        ("cap_add", ", ".join(definition.cap_add)) if definition.cap_add else None,
        ("host_path_outside_roots", ", ".join(outside)) if outside else None,
    ]
    return [Guardrail(id=i, detail=d, risk=RISKS[i]) for i, d in filter(None, found)]


def warnings(definition: Any, settings: Any, resolver: PathResolver | None = None) -> list[str]:
    """Return the non-blocking notes (a host mount inside the data root)."""
    return _classify(definition, settings, resolver or RealResolver())[2]
