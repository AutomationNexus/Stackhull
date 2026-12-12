"""Doctor check ``apps.crossseed_dirs``: crossseed's ``dataDirs`` and ``linkDirs`` are there and usable.

Notes
-----
An adopted v1 ``config.js`` keeps v1's own ``dataDirs`` and ``linkDirs`` in the managed block, and nothing
checked that they still exist on the host. This check reads the block (or, while the file has no block, v1's
literal lists), maps each container path through crossseed's own mounts to its host path and reports, read-only,
an entry that is outside every mount, missing, not a directory, or that the app's uid/gid cannot use: a ``dataDirs``
entry needs read and search, a ``linkDirs`` entry write and search on a writable mount, and every directory from
the mount source down needs search. It never creates or changes anything; the fix is the operator's.
"""

from __future__ import annotations

import os
import posixpath
import stat
from pathlib import Path
from typing import Any

import stackhull.links.crossseed as cfg
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.lifecycle import records
from stackhull.render.compose import config_dir, config_mount_source

CHECK = "apps.crossseed_dirs"
APP = "crossseed"
KEYS = ("dataDirs", "linkDirs")
STAT = os.stat  # a test seam: the host's stat


def _binds(ctx: CheckContext, m: Any, options: dict[str, Any]) -> list[tuple[str, str, bool]]:
    """Return main's host binds as ``(target, source, read_only)``, as the renderer builds them."""
    paths = ctx.settings.paths
    overrides = options.get("mount_sources") or {}
    out: list[tuple[str, str, bool]] = []
    for mnt in m.containers.main.mounts:
        if mnt.kind == "data":
            out.append((mnt.target, paths.data_root, mnt.read_only))
        elif mnt.kind == "config":
            out.append((mnt.target, config_mount_source(m, "main", mnt, paths.config_root, overrides), mnt.read_only))
        elif mnt.kind == "host":
            out.append((mnt.target, mnt.source, mnt.read_only))
    for mf in m.containers.main.mounts_from:
        try:
            name = ctx.registry.get(mf.app).name
        except (ValueError, KeyError):
            continue
        out.append((mf.target, posixpath.normpath(f"{paths.config_root}/{name}/{mf.subpath}"), True))
    return out


def _host_chain(path: str, binds: list[tuple[str, str, bool]]) -> tuple[list[str], bool] | None:
    """Return the host directories from the mount source down to ``path``, and the mount's ``read_only``."""
    if not path.startswith("/"):
        return None
    path = posixpath.normpath(path)
    hits = [b for b in binds if path == b[0] or path.startswith(b[0].rstrip("/") + "/")]
    if not hits:
        return None
    target, source, read_only = max(hits, key=lambda b: len(b[0]))
    chain = [source]
    for part in [p for p in path[len(target):].split("/") if p]:
        chain.append(os.path.join(chain[-1], part))
    return chain, read_only


def can(st: Any, uid: int, gid: int, need: int) -> bool:
    """Say whether ``uid:gid`` has the ``need`` bits (``stat.S_IROTH``-style, 0-7) on ``st``; uid 0 always has."""
    if uid == 0:
        return True
    shift = 6 if st.st_uid == uid else 3 if st.st_gid == gid else 0
    return (st.st_mode >> shift) & need == need


def _problem(key: str, chain: list[str], read_only: bool, owner: tuple[int, int] | None) -> str | None:
    """Return why the last directory of ``chain`` is not usable for ``key``, else ``None``."""
    try:
        sts = [STAT(p) for p in chain]
    except FileNotFoundError:
        return "missing on the host"
    except OSError as exc:
        return f"cannot be read on the host ({type(exc).__name__})"
    if not stat.S_ISDIR(sts[-1].st_mode):
        return "not a directory"
    if key == "linkDirs" and read_only:
        return "on a read-only mount"
    if owner is None:  # the image's own user: unknown on the host, so only existence is checked
        return None
    uid, gid = owner
    if not all(can(st, uid, gid, 1) for st in sts[:-1]):
        return f"a parent directory cannot be entered by {uid}:{gid}"
    if key == "linkDirs" and not can(sts[-1], uid, gid, 3):
        return f"not writable by {uid}:{gid}"
    if key == "dataDirs" and not can(sts[-1], uid, gid, 5):
        return f"not readable by {uid}:{gid}"
    return None


def _dirs(text: str) -> dict[str, list[str]]:
    """Return the lists in effect: the managed block's (it shadows ``user``), else v1's literal lists."""
    block = cfg.parse(text)
    found = {k: block.get(k) for k in KEYS} if block is not None else cfg.adopted_dirs(text)
    return {k: [d for d in (found.get(k) or []) if isinstance(d, str)] for k in KEYS}


def check_crossseed_dirs(ctx: CheckContext) -> CheckResult | None:
    """Doctor check ``apps.crossseed_dirs``: warn on a crossseed ``dataDirs``/``linkDirs`` entry it cannot use."""
    if ctx.db is None or ctx.registry is None or ctx.settings is None or APP not in records.installed_apps(ctx.db):
        return None
    app = records.get_app(ctx.db, APP)
    try:
        m = ctx.registry.get(APP)
    except (ValueError, KeyError):
        return None
    options = dict(app.options) if app else {}
    where = config_dir(m, ctx.settings.paths.config_root, options)
    try:
        text = (Path(where) / "config.js").read_bytes().decode("utf-8", "replace") if where else ""
    except OSError:
        return None
    dirs = _dirs(text)
    if not any(dirs.values()):
        return None
    media = ctx.settings.media
    owner = None if m.containers.main.runs_as == "image" else (int(media.puid), int(media.pgid))
    binds, bad = _binds(ctx, m, options), []
    for key in KEYS:
        for path in dirs[key]:
            found = _host_chain(path, binds)
            why = "outside crossseed's mounts" if found is None else _problem(key, found[0], found[1], owner)
            if why:
                bad.append({"key": key, "path": path, "host": found[0][-1] if found else None, "problem": why})
    n = sum(len(v) for v in dirs.values())
    if not bad:
        return CheckResult(CHECK, "ok", f"crossseed's {n} data and link directories exist and are usable",
                           data={"dirs": []})  # fmt: skip
    summary = "crossseed cannot use: " + "; ".join(
        f"{b['key']} {b['path']}" + (f" ({b['host']})" if b["host"] else "") + f": {b['problem']}" for b in bad)  # fmt: skip
    who = f"{owner[0]}:{owner[1]}" if owner else "the app's user"
    hint = (f"create each directory on the host so {who} can use it (a link directory must be writable), on the "
            "same filesystem as the data, then `cs restart crossseed`; StackHull only reports this")  # fmt: skip
    return CheckResult(CHECK, "warn", summary, hint, {"dirs": bad})


register_check(CHECK, check_crossseed_dirs, order=62, phases=["doctor"])
