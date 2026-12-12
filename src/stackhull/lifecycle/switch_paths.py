"""Where a switch recipe path lives on the host and in the container.

A recipe path (``switch.from.<source>.files[].src`` and ``.dst``) is relative to the **app root**
``<config_root>/<Name>``: ``AppManifest._switch_problems`` requires each ``dst`` to start with the ``subpath`` of
one of the target's ``config`` mounts (or to sit under a subpath-less one). The container reads that path
through the mount whose subpath is its longest prefix, so the host file is that mount's source
(``render.compose.config_mount_source``: ``<config_root>/<Name>[/<subpath>]``, or the app's stored
``options.mount_sources`` override) plus the rest of the path. A path no config mount covers stays under the
app root, which is also what backups snapshot (``backups.run._app_base``).

Every switch phase that turns a recipe path into a host path (record, transfer, verify, the preview, the
rollback's retained check) goes through :func:`resolve`; nothing joins a recipe path onto a mount source itself.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.lifecycle import records
from stackhull.render.compose import config_mount_source


@dataclass(frozen=True)
class Resolved:
    """One recipe path of one app: where it is on the host and where the container reads it.

    ``path == base / tail``; the transfer pins ``base`` and walks ``tail`` with ``O_NOFOLLOW``. ``container``,
    ``target`` and ``source`` name the mount that maps it (all ``None`` when no config mount covers it).
    """

    rel: str
    path: Path
    base: Path
    tail: str
    container: str | None = None
    target: str | None = None  # the in-container path the app reads
    source: Path | None = None  # that mount's host source
    others: tuple[Path, ...] = ()  # another container's differing source for the same subpath (an override on one)


def _options(rt: Any, app_id: str) -> dict[str, Any]:
    rec = records.get_app(rt.db, app_id)  # a removed app keeps its options (and its mount_sources)
    return (rec.options if rec else None) or {}


def app_root_of(manifest: Any, config_root: str) -> Path:
    """Return ``<config_root>/<Name>``: the app root recipe paths are relative to (and what backups snapshot)."""
    return Path(f"{config_root}/{manifest.name}")


def app_root(rt: Any, app_id: str) -> Path:
    """Return ``app_id``'s app root under the current ``paths.config_root``."""
    return app_root_of(rt.registry.get(app_id), rt.settings.paths.config_root)


def config_mounts(manifest: Any, config_root: str, options: dict[str, Any] | None = None) -> list[tuple[str, Any, Path]]:
    """Return ``(container key, mount, host source)`` for each ``config`` mount, main first (the render order)."""
    overrides = (options or {}).get("mount_sources") or {}
    return [(key, m, Path(config_mount_source(manifest, key, m, config_root, overrides)))
            for key, c in manifest.all_containers.items() for m in c.mounts if m.kind == "config"]  # fmt: skip


def _covers(sub: str | None, rel: str) -> bool:
    return not sub or rel == sub or rel.startswith(sub + "/")


def resolve_in(manifest: Any, config_root: str, options: dict[str, Any] | None, rel: str) -> Resolved:
    """Return where the recipe path ``rel`` of ``manifest`` lives (the pure form of :func:`resolve`).

    The config mount whose ``subpath`` is the longest prefix of ``rel`` wins (a subpath-less mount covers every
    path, with the shortest prefix); on a tie the first container in render order (main) wins. Without an
    override the mount source is ``<app root>/<subpath>``, so the host path is ``<app root>/<rel>`` and the base
    stays the app root (one pinned root for the whole recipe). An override maps the rest of the path below its
    own source. No covering mount: ``<app root>/<rel>``.
    """
    root = app_root_of(manifest, config_root)
    best: tuple[int, str, Any, Path] | None = None
    for key, m, source in config_mounts(manifest, config_root, options):
        if _covers(m.subpath, rel) and (best is None or len(m.subpath or "") > best[0]):
            best = (len(m.subpath or ""), key, m, source)
    if best is None:
        return Resolved(rel, root / rel, root, rel)
    _, key, m, source = best
    others = tuple(dict.fromkeys(s for _, o, s in config_mounts(manifest, config_root, options)
                                 if (o.subpath or None) == (m.subpath or None) and s != source))  # fmt: skip
    rest = rel[len(m.subpath) + 1:] if m.subpath else rel  # "" when rel is the mount itself
    target = f"{m.target.rstrip('/')}/{rest}" if rest else m.target
    if source == (root / m.subpath if m.subpath else root):  # the default source: everything stays under the root
        return Resolved(rel, root / rel, root, rel, key, target, source, others)
    base, tail = (source, rest) if rest else (source.parent, source.name)
    return Resolved(rel, base / tail, base, tail, key, target, source, others)


def resolve(rt: Any, app_id: str, rel: str) -> Resolved:
    """Return where ``app_id`` keeps the recipe path ``rel``, honouring its stored ``mount_sources``."""
    return resolve_in(rt.registry.get(app_id), rt.settings.paths.config_root, _options(rt, app_id), rel)


def sources(rt: Any, app_id: str) -> list[Path]:
    """Return the host source of each of ``app_id``'s config mounts (deduplicated, render order)."""
    out: list[Path] = []
    m = rt.registry.get(app_id)
    for _, _, source in config_mounts(m, rt.settings.paths.config_root, _options(rt, app_id)):
        if source not in out:
            out.append(source)
    return out


def inside(path: str | os.PathLike[str], top: str | os.PathLike[str]) -> bool:
    """Whether ``path`` is ``top`` or below it (lexically, after ``abspath``; case-folded where the OS folds)."""
    p = os.path.normcase(os.path.abspath(path))
    t = os.path.normcase(os.path.abspath(top))
    return p == t or p.startswith(t.rstrip(os.sep) + os.sep)


def mounted(r: Resolved, mount_sources: list[Path]) -> bool:
    """Whether ``r``'s host path is under one of ``mount_sources`` (what a container of the app reads)."""
    return any(inside(r.path, s) for s in mount_sources)


def outside_root(rt: Any, app_id: str) -> list[Path]:
    """Return ``app_id``'s config mount sources outside its app root: operator ``mount_sources`` overrides."""
    root = app_root(rt, app_id)
    return [s for s in sources(rt, app_id) if not inside(s, root)]
