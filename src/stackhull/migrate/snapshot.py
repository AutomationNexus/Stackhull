"""The v1 snapshot (MIGRATION section 5, step 0): everything rollback needs, kept at 0700/0600.

It lives in ``<run>/v1/`` and holds values (the state root, ``docker inspect`` with env, each compose
project's live ``.env``), so it is never read into the ledger or a log. Live files are the truth
(WP-69, RISKS R62): compose and ``.env`` files are copied byte-for-byte and v1 is never re-rendered. Plain archives (ADR-014): a v1 rollback must not depend on a
backup key that Stackhull manages. The ledger gets only the image digests. v1's cert dumper output dir is copied
too (``cert_output``, WP-183): a rollback writes it back after the recreated dumper has dumped again.
"""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from stackhull.backups.archive import archive_dir, measure
from stackhull.core.atomic import atomic_write
from stackhull.core.paths import ensure_dir
from stackhull.core.safecopy import copy_tree
from stackhull.migrate import cert_output
from stackhull.migrate.ledger import Ledger, migration_root

V1_PROJECT = "cognitivesystems"
MAX_HOPS = 8  # snapshot copies followed back to v1's file (a copy of a copy, WP-130)


@dataclass
class SnapshotIndex:
    """What was captured; names, sizes and paths only (also stored as ``v1/index.json``)."""

    root: Path
    images: dict[str, str] = field(default_factory=dict)  # app id -> repo@sha256 (or image id)
    project_dir: str | None = None
    compose: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    configs: dict[str, list[str]] = field(default_factory=dict)  # app id -> archive file names
    env_files: dict[str, str] = field(default_factory=dict)  # compose working dir -> copy in compose/
    compose_sources: dict[str, str] = field(default_factory=dict)  # copy in compose/ -> the v1 file (WP-127)
    cert_output: dict[str, Any] = field(default_factory=dict)  # the dumper output dirs copied (WP-183), no entries
    bytes: int = 0


def config_archive(app_id: str, key: str) -> str:
    """Return the file name, under ``<run>/v1/configs/``, of the archive of one v1 config mount (``key`` its target)."""
    return f"{app_id}-{key.split(':', 1)[-1].strip('/').replace('/', '_') or 'root'}.tar.gz"


def _tighten(root: Path) -> None:
    """Make every dir under ``root`` 0700 and every file 0600."""
    for base, dirs, files in os.walk(root):
        os.chmod(base, 0o700)
        for name in files:
            p = Path(base, name)
            if not p.is_symlink():
                os.chmod(p, 0o600)
        for name in dirs:
            if Path(base, name).is_symlink():
                dirs.remove(name)


def _dump(path: Path, obj: Any) -> None:
    atomic_write(path, json.dumps(obj, indent=1, sort_keys=True, default=str).encode(), 0o600)


def _excludes(registry: Any, app_id: str) -> tuple[list[str], list[str]]:
    try:
        spec = registry.get(app_id).snapshot
    except Exception:  # an app without a manifest still gets its tarball
        return [], []
    return list(spec.exclude), list(spec.sqlite)


def _manifest_name(registry: Any, app_id: str) -> str | None:
    try:
        return str(registry.get(app_id).name)
    except Exception:  # as _excludes
        return None


def glob_base(src: str | Path, config_root: str | None, name: str | None) -> str:
    """Return ``src``'s path below the app's own config dir, the root its manifest globs are written against.

    ``snapshot.exclude`` and ``snapshot.sqlite`` are relative to ``<config_root>/<manifest.name>``, while
    v1 mounts dirs below it (``<config_root>/<App>/config``), so the globs are rebased before they are
    matched (WP-129). The top dir must be the manifest's name, compared case-insensitively because v1
    spells some differently. Otherwise ``""`` is returned, which keeps the globs relative to the mount itself.
    """
    if not config_root or not name:
        return ""
    try:
        parts = Path(os.path.abspath(src)).relative_to(os.path.abspath(config_root)).parts
    except ValueError:
        return ""
    if not parts or parts[0].casefold() != name.casefold():
        return ""
    return "/".join(parts[1:])


def config_jobs(app: dict[str, Any], config_root: str | None,
                registry: Any) -> list[tuple[str, Path, list[str], list[str], str]]:  # fmt: skip
    """Return ``(key, source, excludes, sqlite globs, glob base)`` for each config mount of a plan app, in order."""
    exclude, sqlite = _excludes(registry, app["app_id"])
    name = _manifest_name(registry, app["app_id"])
    return [(key, Path(src), exclude, sqlite, glob_base(src, config_root, name))
            for key, src in sorted((app.get("config_mounts") or {}).items())]  # fmt: skip


def live_labels(docker: Any) -> list[dict[str, str]]:
    """Return every container's labels, from any compose project."""
    return [dict(c.labels or {}) for c in docker.list_containers({}, all=True)]


def _label_paths(labels: list[dict[str, str]]) -> list[str]:
    out = []
    for lab in labels:
        wdir = lab.get("com.docker.compose.project.working_dir")
        out += [wdir] if wdir else []
        out += [str(compose_source(wdir, f.strip()))
                for f in str(lab.get("com.docker.compose.project.config_files") or "").split(",") if f.strip()]  # fmt: skip
    return [os.path.realpath(p) for p in out]


def reclaimable(root: Path, labels: list[dict[str, str]] | Callable[[], list[dict[str, str]]], *,
                current: Path | None = None) -> list[tuple[Path, int]]:  # fmt: skip
    """Return the ``v1/`` snapshot of each rolled-back run that nothing uses any more, with its size.

    Rollback never restores from these snapshots, and a new run takes its own. A snapshot is kept when
    a container's compose labels (``config_files``, ``working_dir``) still point into it, because a
    container that rollback recreated runs from ``<run>/v1/compose/``. ``current`` (this run) is never
    included. Nothing is removed here. ``labels`` may be a callable: it is called only once a candidate
    is found, so step 0 does not read Docker before its backup when there is nothing to prune.
    """
    refs: list[str] | None = None
    try:
        runs = sorted(p for p in migration_root(root).iterdir() if p.is_dir())
    except OSError:
        return []
    out = []
    for run_dir in runs:
        snap = run_dir / "v1"
        if (current is not None and run_dir.name == Path(current).name) or snap.is_symlink() or not snap.is_dir():
            continue
        try:
            if Ledger.load(run_dir).state != "rolled_back":
                continue
        except ValueError:
            continue
        if refs is None:
            refs = _label_paths(labels() if callable(labels) else labels)
        top = os.path.realpath(snap)
        if any(r == top or r.startswith(top.rstrip(os.sep) + os.sep) for r in refs):
            continue
        out.append((snap, measure(snap)[0]))
    return out


def prune(found: list[tuple[Path, int]], log: Callable[[str], None] | None = None) -> int:
    """Remove the snapshots ``reclaimable`` found; return the bytes freed."""
    say = log or (lambda _m: None)
    for snap, size in found:
        shutil.rmtree(snap, ignore_errors=True)
        say(f"removed the snapshot of rolled-back run {snap.parent.name} ({size} bytes)")
    return sum(n for _, n in found)


def compose_source(wdir: str | None, f: str) -> Path:
    """Return the v1 compose file a ``config_files`` label entry names (relative entries are under ``wdir``)."""
    return Path(f) if os.path.isabs(f) or not wdir else Path(wdir, f)


def defines(path: Path, service: str | None) -> bool:
    """Whether ``path`` is a readable compose file that defines ``service`` (any service when it is unknown)."""
    try:
        doc = yaml.safe_load(Path(path).read_text("utf-8")) or {}
    except (OSError, ValueError, yaml.YAMLError):
        return False
    svc = doc.get("services") if isinstance(doc, dict) else None
    return isinstance(svc, dict) and bool(svc) and (service is None or service in svc)


def run_copy(path: Path | str) -> tuple[Path, str] | None:
    """Return ``(<run>/v1, copy name)`` when ``path`` is a snapshot copy in ``<state>/migration/<run>/v1/compose/``.

    A v1 container a rollback recreated from that copy (before WP-130) carries it in its ``config_files`` label.
    """
    p = Path(os.path.normpath(path))
    if len(p.parts) >= 5 and p.parts[-5] == "migration" and p.parts[-3:-1] == ("v1", "compose"):
        return p.parent.parent, p.name
    return None


def original_compose(src: Path, wdir: str | None, service: str | None) -> Path | None:
    """Return the v1 compose file a label entry stands for; never a snapshot copy (WP-130).

    ``src`` itself unless it is a snapshot copy. A copy is mapped back through its run's ``index.json``
    ``compose_sources`` (followed through a copy of a copy), else to ``<wdir>/docker-compose.yml`` when that
    defines ``service``; ``None`` when no v1 original is left.
    """
    hops = 0
    while (copy := run_copy(src)) is not None and hops < MAX_HOPS:
        hops += 1
        try:
            nxt = (json.loads((copy[0] / "index.json").read_text("utf-8")).get("compose_sources") or {}).get(copy[1])
        except (OSError, ValueError, AttributeError):
            nxt = None
        if not nxt:
            break
        src = Path(nxt)
    if run_copy(src) is None and defines(src, service):
        return src
    alt = Path(wdir, "docker-compose.yml") if wdir else None
    return alt if alt is not None and run_copy(alt) is None and defines(alt, service) else None


def _sources(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the plan's apps, their sidecars, then the removals (a leftover's compose file is its own, WP-127)."""
    rows = [e for a in plan.get("apps", []) for e in (a, *a.get("sidecars", []))]
    return rows + list((plan.get("removals") or {}).get("containers") or [])


def _working_dirs(plan: dict[str, Any]) -> list[str]:
    """Every compose working dir the plan's apps, sidecars and removals came from, in plan order."""
    return [str(w) for e in _sources(plan) if (w := e.get("compose_working_dir"))]


def cert_consumer_containers(plan: dict[str, Any]) -> set[str]:
    """Return the v1 containers (main and sidecars) of the dry-run's cert consumers (``plan.edge.cert_consumers``)."""
    ids = set((plan.get("edge") or {}).get("cert_consumers") or [])
    return {str(e["v1_container"]) for a in plan.get("apps") or [] if a.get("app_id") in ids
            for e in (a, *a.get("sidecars", [])) if e.get("v1_container")}  # fmt: skip


def take_snapshot(
    plan: dict[str, Any], run_dir: Path, *, docker: Any, registry: Any = None,
    log: Callable[[str], None] | None = None,
) -> SnapshotIndex:  # fmt: skip
    """Capture v1 into ``<run_dir>/v1/``; files are only read from v1, never written."""
    say = log or (lambda _m: None)
    root = Path(run_dir) / "v1"
    if root.exists():  # a retried step 0: nothing has changed v1 yet, so capture it afresh
        shutil.rmtree(root)
    ensure_dir(root)
    idx = SnapshotIndex(root)
    state_path = plan.get("v1_state_path") or ""
    state_root = Path(state_path).parent if state_path else None
    if state_root is not None and state_root.is_dir():
        # bytes and symlinks only: v1's state root is setgid (02775), and a copystat of that mode is EPERM
        # under the unit's RestrictSUIDSGID=yes (WP-113); rollback never restores from this copy
        copy_tree(state_root, root / "state", keep_attrs=False)
        say("copied the v1 state root")
    comp = ensure_dir(root / "compose")
    for app in plan.get("apps", []):
        idx.images[app["app_id"]] = str(app.get("image") or "")
        idx.project_dir = idx.project_dir or app.get("compose_working_dir")
    for e in _sources(plan):
        wdir = e.get("compose_working_dir")
        for f in e.get("compose_files") or []:
            src = compose_source(wdir, f)
            if run_copy(src) is not None:  # a label a rollback left: copy v1's own file, never the copy (WP-130)
                orig = original_compose(src, wdir, e.get("compose_service"))
                say(f"{e.get('v1_container') or e.get('container')}: compose label names a snapshot copy; "
                    + (f"copying v1's {'/'.join(orig.parts[-2:])}" if orig else "no v1 original left, not copied"))
                if orig is None:
                    continue
                src = orig
            key = src.as_posix()
            if key in idx.compose_sources.values() or not src.is_file():
                continue
            name = f"{len(idx.compose) + 1:02d}-{src.name}"
            shutil.copyfile(src, comp / name)
            idx.compose.append(name)
            idx.compose_sources[name] = key
    for wdir in dict.fromkeys(_working_dirs(plan)):
        src = Path(wdir, ".env")
        if src.is_file() and not src.is_symlink():
            name = f"env-{len(idx.env_files) + 1:02d}.env"
            shutil.copyfile(src, comp / name)
            idx.env_files[wdir] = name
    insp = ensure_dir(root / "inspect")
    inspects: dict[str, dict[str, Any]] = {}
    for c in docker.list_containers({"com.docker.compose.project": V1_PROJECT}, all=True):
        info = docker.inspect_container(c.name, include_env=True)
        if info is not None:
            _dump(insp / f"container-{c.name}.json", info)
            idx.containers.append(c.name)
            inspects[c.name] = info
    idx.cert_output = cert_output.capture(root, inspects, say, parent_ok=cert_consumer_containers(plan),
                                          forbidden=[(plan.get("settings") or {}).get("data_root")])  # before _tighten  # fmt: skip
    idx.bytes += sum(int(f.get("bytes") or 0) for f in idx.cert_output["folders"] if f.get("status") == "saved")
    nets = {plan.get("network", {}).get("name")} | {n for a in plan.get("apps", []) for n in a.get("extra_networks", [])}
    for name in sorted(n for n in nets if n):
        if (live := docker.network_inspect(name)) is not None:
            _dump(insp / f"network-{name}.json", live)
            idx.networks.append(name)
    apps_dir = ensure_dir(root / "configs")
    config_root = (plan.get("settings") or {}).get("config_root")
    for app in plan.get("apps", []):
        for key, src, exclude, sqlite, base in config_jobs(app, config_root, registry):
            if not src.is_dir():
                continue
            out = apps_dir / config_archive(app["app_id"], key)
            res = archive_dir(src, out, excludes=exclude, sqlite_globs=sqlite, stop=None, log=say, glob_base=base)
            idx.configs.setdefault(app["app_id"], []).append(out.name)
            idx.bytes += int(getattr(res, "size", 0) or 0)
    _tighten(root)
    _dump(root / "index.json", {
        "images": idx.images, "project_dir": idx.project_dir, "compose": idx.compose,
        "containers": idx.containers, "networks": idx.networks, "configs": idx.configs,
        "env_files": idx.env_files, "compose_sources": idx.compose_sources, "cert_output": idx.cert_output,
    })  # fmt: skip
    os.chmod(root / "index.json", 0o600)
    say(f"snapshot: {len(idx.containers)} containers, {len(idx.networks)} networks, "
        f"{sum(map(len, idx.configs.values()))} config archives, {len(idx.env_files)} .env files")  # fmt: skip
    return idx
