"""The v1 migration dry-run: report model, plan and sections (WP-16, MIGRATION.md section 3).

Notes
-----
Strictly read-only against v1 (RISKS R14): Docker goes through ``ReadOnlyDocker``, commands
through ``run_readonly`` and files through ``read_file``. No secret value is ever held (S1):
only names and present flags reach the report. Sections 3, 5, 6 and 7 read app configs through ``v1_probes``.
The live files are the truth (RISKS R62): a drifted host is reported as it is, and nothing here
renders, repairs or starts anything of v1's.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import time
import tomllib
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stackhull.apps.registry import Registry, RegistryError
from stackhull.certs.store import covers
from stackhull.core.settings import CertsSettings, EdgeSettings, Settings
from stackhull.docker.versions import check_versions
from stackhull.migrate import cert_output, cert_settings, mount_policy, space, v1_file_routes, v1_health, v1_probes
from stackhull.migrate.readonly import ReadOnlyDocker, dryrun_tempdir, read_file
from stackhull.migrate.snapshot import compose_source, original_compose, reclaimable, run_copy
from stackhull.migrate.v1_names import (
    DEFAULT_RANK,
    LEFTOVERS,
    OUT_OF_SET,
    PROVIDER_RANK,
    SIDECARS,
    V1_NAMES,
    V1_PROJECT,
    classify,
)
from stackhull.migrate.v1_reader import (
    HostEnv,
    V1Snapshot,
    dashboard,
    find_acme,
    install_layout,
    listeners,
    read_acme,
    read_units,
    read_v1,
    secret_plan,
)
from stackhull.net.ipam import ULA_WARNING
from stackhull.net.network import NetworkAssertionError, adopt_network, trusted_cidrs
from stackhull.render.compose import mount_source_problems, paths_inside_config_root
from stackhull.storage.ownership import SAMPLE_LIMIT, SQUASH_HINT, Budget, scan
from stackhull.storage.preflight import mount_for

log = logging.getLogger(__name__)

REPORT_VERSION = 1
SECTION_NAMES = (
    "Host & preconditions", "Apps", "Path continuity", "Network", "Edge & certs",
    "Secrets & keys", "Links", "Ownership", "Removals", "Downtime and order",
)  # fmt: skip
OPERATOR_PRECONDITION = (
    "a snapshot or full backup of the production VM",
    "an off-host copy of the v1 config and state (it holds secrets, so keep it private)",
    "a snapshot of the NAS export behind data_root, if the NAS supports one",
    "the v1 update timer stopped on every host that runs one, so no v1 update changes an "
    "image between the copies and the apply",
)
STORED_HINT = "not stored: set up the manager first (cs setup), then run the dry-run again"
TARGET_OWNER = (911, 911)  # D19
NFS = ("nfs", "nfs4")
EXPECTED_SQUASH_UID = "65534"
CHOWN_ENTRIES_PER_S = 5000  # an estimate, shown as one
STOP_S, EDGE_SWAP_S, DEFAULT_HEALTH_S = 10, 30, 120
SCAN_SECONDS = 120.0
ARCHIVE_BYTES_PER_S = 25_000_000  # the host B clone: about 25 min for about 37 GB (WP-129), an estimate
_PROJECT_LABEL = "com.docker.compose.project"
CERT_WARN_DAYS = 14
_HOST = re.compile(r"Host\(`([^`]+)`\)")
_LEFT_BEHIND = ("transcode", "data/torrents/screenshots/Byparr")
_WDIR_LABEL, _FILES_LABEL = "com.docker.compose.project.working_dir", "com.docker.compose.project.config_files"
_COMPOSE_GLOBS = ("docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml")
_SHARED_KEY = "passwords.container_service"
_KNOWN_IDS = frozenset({*(k.lower() for k in V1_NAMES), *V1_NAMES.values(), *SIDECARS.values(), *OUT_OF_SET, *LEFTOVERS})
_UPDATER = "cognitivesystems-update"


@dataclass
class Section:
    """One report section; ``data`` is structured, ``lines`` is the human summary."""

    n: int
    name: str
    status: str = "ok"
    deferred_to: str | None = None
    error: str | None = None
    lines: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Plan:
    """Everything WP-40 acts on; volatile measurements stay outside it."""

    apps: list[dict[str, Any]] = field(default_factory=list)
    order: list[str] = field(default_factory=list)
    edge: dict[str, Any] = field(default_factory=dict)
    secrets: list[dict[str, Any]] = field(default_factory=list)
    removals: dict[str, Any] = field(default_factory=dict)
    v1_state_path: str = ""
    units: list[dict[str, str]] = field(default_factory=list)
    dashboard: dict[str, Any] = field(default_factory=dict)
    install_layout: dict[str, Any] = field(default_factory=dict)
    v1_version: str | None = None
    network: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    v1_values: dict[str, Any] = field(default_factory=dict)
    links: list[dict[str, Any]] = field(default_factory=list)
    mounts: dict[str, Any] = field(default_factory=dict)  # WP-70 declarations + foreign guards; WP-169 roots


@dataclass
class DryRunReport:
    """The MIGRATION section 3 report; ``to_dict`` is exactly what ``--json`` prints."""

    id: str
    generated_at: str
    v1_version: str | None
    plan: Plan
    plan_hash: str
    snapshot_estimate_bytes: int
    snapshot_estimate_overestimate: bool
    blockers: list[dict[str, str | int]]
    reminders: list[dict[str, str | int]]
    sections: list[Section]
    report_version: int = REPORT_VERSION
    stored: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return the report as plain JSON-ready data."""
        return asdict(self)


@dataclass
class Probes:
    """The host facts the dry-run measures; tests replace each one."""

    dev: Callable[[str], int] = lambda p: os.stat(p).st_dev  # noqa: E731
    statvfs: Callable[[str], Any] | None = getattr(os, "statvfs", None)
    clock: Callable[[], float] = time.monotonic
    now: Callable[[], datetime] = lambda: datetime.now(UTC)  # noqa: E731
    scan_seconds: float = SCAN_SECONDS
    http: Callable[..., tuple[int, bytes]] = lambda *a: v1_probes.urllib_get(*a)  # noqa: E731
    tcp: Callable[[str, int, float], bool] = lambda *a: v1_file_routes.tcp_connect(*a)  # noqa: E731 - WP-187
    resolve: Callable[[str, int, float], list[str]] = lambda *a: v1_file_routes.resolve(*a)  # noqa: E731 - WP-187


def owner_scan(roots: list[tuple], probes: Probes) -> list[dict[str, Any]]:
    """Count entries per root by ``uid:gid`` with WP-07's ``scan()`` and a time budget per root.

    Each item is ``(label, root)`` or ``(label, root, top)``; ``top=True`` counts the root dir
    itself too, as the apply chowns a per-app root itself (WP-115). ``(label, root, parts)``
    sums ``parts``, each ``(path, include_root, walk)``, into one row: an app's config top dir
    (itself only) and the trees below it that the apply walks (WP-125). One time budget per row.
    """
    if not hasattr(os, "O_DIRECTORY"):
        return []
    out = []
    for label, root, *rest in roots:
        parts = rest[0] if rest and isinstance(rest[0], list) else [(root, bool(rest and rest[0]), True)]
        row: dict[str, Any] = {"label": label, "root": str(root), "entries": 0, "wrong": 0, "wrong_bytes": 0,
                               "owners": {}, "samples": [], "truncated": False, "skipped_mounts": 0}  # fmt: skip
        end = probes.clock() + probes.scan_seconds
        for path, include, walk in parts:
            left = end - probes.clock()
            if left <= 0:
                row["truncated"] = True
                break
            rep = scan([path], *TARGET_OWNER, budget=Budget(entries=10**9, seconds=left), clock=probes.clock,
                       include_root=include, walk=walk)  # fmt: skip
            rs = rep.roots[0]
            row["entries"] += rs.entries
            row["wrong"] += rs.wrong
            row["wrong_bytes"] += rs.wrong_bytes
            for k, v in rs.owners.items():
                row["owners"][k] = row["owners"].get(k, 0) + v
            row["samples"] = (row["samples"] + rs.samples)[:SAMPLE_LIMIT]
            row["truncated"] = row["truncated"] or rep.truncated
            row["skipped_mounts"] += rep.skipped_mounts
        out.append(row)
    return out


def _posix(path: str | Path) -> str:
    return os.path.realpath(path).replace("\\", "/")


def _inside(path: str, base: str) -> bool:
    p, b = _posix(path), _posix(base)
    return p == b or p.startswith(b.rstrip("/") + "/")


def config_top(source: str, config_root: str | None) -> Path | None:
    """Return the resolved direct child of ``config_root`` holding bind source ``source``, else ``None``."""
    if not config_root or not source or not _inside(source, config_root):
        return None
    base = Path(os.path.realpath(config_root))
    rel = Path(os.path.realpath(source)).relative_to(base).parts
    return base / rel[0] if rel else None


def operator_tops(settings: dict[str, Any]) -> set[str]:
    """Return ``data_root`` and ``config_root``: their top dir keeps the operator's owner (WP-115)."""
    return {os.path.normpath(str(settings[k])) for k in ("data_root", "config_root") if settings.get(k)}


def pass_roots(entries: list[dict[str, Any]], settings: dict[str, Any], owned: bool = True) -> tuple[list[str], list[str]]:
    """Return one app's ownership pass roots as ``(trees, tops)``; the apply and section 8 both use it.

    ``entries`` are the plan entries of the app (main, then sidecars). ``trees`` are their ``config_mounts`` and
    ``mount_sources`` paths, chowned with everything below them (WP-115 scope 7). ``tops`` are the resolved
    ``config_root`` children holding the ``config_mounts``, chowned themselves only (WP-125). There are none when
    ``owned`` is False (main runs as the image default, ADR-052), and never ``data_root``, ``config_root`` or a dir
    that is a tree already.
    """
    trees = sorted({p for e in entries for p in [*e.get("config_mounts", {}).values(), *(e.get("mount_sources") or {}).values()]})
    if not owned:
        return trees, []
    keep = {os.path.realpath(p) for p in operator_tops(settings)}
    real = {os.path.realpath(t) for t in trees}
    tops: list[str] = []
    for src in (p for e in entries for p in e.get("config_mounts", {}).values()):
        top = config_top(src, settings.get("config_root"))
        if top is not None and str(top) not in keep and str(top) not in real and str(top) not in tops:
            tops.append(str(top))
    return trees, tops


def _du(path: Path, exclude: tuple[str, ...], deadline: float, clock: Callable[[], float]) -> tuple[int, bool]:
    """Total file bytes under ``path`` (no symlinks followed), honouring exclude globs."""
    total = 0
    for here, dirs, files in os.walk(path):
        rel = Path(here).relative_to(path).as_posix()
        dirs[:] = [
            d for d in dirs
            if not any(fnmatch.fnmatch(d if rel == "." else f"{rel}/{d}", g) for g in exclude)
        ]  # fmt: skip
        for name in files:
            try:
                st = os.lstat(os.path.join(here, name))
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
        if clock() >= deadline:
            return total, True
    return total, False


def _nets(values: list[str]) -> list[Any]:
    return [ipaddress.ip_network(v, strict=False) for v in values]


def _cidr_list(value: Any) -> list[str]:
    """v1's ``trusted_proxy_cidrs``: a comma string (as its profiles ship it) or a list."""
    if isinstance(value, str):
        items: list[Any] = value.split(",")
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        return []
    return [s for s in (str(i).strip() for i in items if i is not None) if s]


def _covered(v1: list[str], rendered: list[str]) -> tuple[bool, list[str]]:
    """Whether every v1 network lies inside the rendered set, and the entries the render adds."""
    try:
        old, new = _nets(v1), _nets(rendered)
    except ValueError:
        return False, []
    ok = all(any(o.version == n.version and o.subnet_of(n) for n in new) for o in old)
    return ok, [str(n) for n in new if n not in old]


class _Ctx:
    """Everything the collectors share; each expensive fact is computed once."""

    def __init__(self, snap: V1Snapshot, docker: ReadOnlyDocker, env: HostEnv, registry: Registry,
                 probes: Probes, state_dir: Path, manager_port: int, tmp: Path) -> None:  # fmt: skip
        self.snap, self.docker, self.env, self.registry = snap, docker, env, registry
        self.probes, self.state_dir, self.manager_port, self.tmp = probes, state_dir, manager_port, tmp
        paths = (snap.values.get("site") or {}).get("paths") or {}
        self.config_root = paths.get("config_root")
        self.storage_root = paths.get("storage_root")
        self.data_root = Path(self.storage_root, "data") if self.storage_root else None
        self.blockers: list[dict[str, str | int]] = []
        self.rows = self._inventory()
        self._cache: dict[str, Any] = {}
        self.plan: Plan | None = None
        self.backup_target: Path | None = None
        self.include_db = True

    def blocker(self, n: int, code: str, message: str, hint: str) -> None:
        """Record a blocker against section ``n``."""
        self.blockers.append({"code": code, "section": n, "message": message, "hint": hint})

    def _inventory(self) -> list[dict[str, Any]]:
        rows = []
        for c in self.docker.list_containers({}, True):
            kind, app = classify(c.name, c.labels.get(_PROJECT_LABEL))
            kind = "out_of_set" if kind == "unknown" else kind
            info = self.docker.inspect_container(c.name) or {}
            rows.append({"name": c.name, "kind": kind, "app": app, "state": c.state,
                         "image": c.image, "info": info})  # fmt: skip
            log.debug("dry-run container %s is %s", c.name, kind)
        return sorted(rows, key=lambda r: r["name"].lower())

    def cached(self, key: str, fn: Callable[[], Any]) -> Any:
        """Compute ``fn`` once; a failure is remembered and raised again."""
        if key not in self._cache:
            try:
                self._cache[key] = (fn(), None)
            except Exception as exc:  # each section reports its own failure
                self._cache[key] = (None, exc)
        value, exc = self._cache[key]
        if exc is not None:
            raise exc
        return value

    def manifest(self, app_id: str | None) -> Any:
        """Return the registry manifest for ``app_id``, or ``None`` while its pack has not landed."""
        try:
            return self.registry.get(app_id) if app_id else None
        except RegistryError:
            return None

    def mounts(self, row: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the container's bind and volume mounts as inspect reports them."""
        return list(row["info"].get("Mounts") or [])

    def config_tops(self, row: dict[str, Any]) -> list[Path]:
        """Direct children of ``config_root`` that hold this container's bind mounts."""
        out: list[Path] = []
        for m in self.mounts(row):
            top = config_top(m.get("Source") or "", self.config_root) if m.get("Type") == "bind" else None
            if top is not None and top not in out:
                out.append(top)
        return out

    def pass_entries(self) -> dict[str, list[dict[str, Any]]]:
        """Each planned app's pass sources (main, then sidecars), as ``_build_plan`` records them."""
        out: dict[str, list[dict[str, Any]]] = {}
        for kind in ("app", "sidecar"):
            for row in (r for r in self.rows if r["kind"] == kind and (kind == "app" or r["app"] in out)):
                ms = self.cached(f"mount_sources:{row['name']}", lambda r=row: _mount_sources(self, r))[0]
                out.setdefault(row["app"], []).append({"config_mounts": _config_mounts(self, row)[0], "mount_sources": ms})
        return out

    def owners(self) -> list[dict[str, Any]]:
        """Section 8's scan: ``data_root``, then each planned app's pass roots from ``pass_roots`` (WP-125).

        A row per config top dir (the dir itself when the apply chowns it, plus the trees below it) and per tree
        outside ``config_root``, so the counts are what steps 7a, the top-up and 7b change.
        """

        def scan() -> list[dict[str, Any]]:
            items: list[tuple] = []
            data = Path(os.path.realpath(self.data_root)) if self.data_root and self.data_root.is_dir() else None
            if data is not None:
                items.append(("data", data, False))
            settings = {"config_root": self.config_root, "data_root": str(self.data_root) if self.data_root else None}
            keep = operator_tops(settings)
            rows: dict[Path, tuple[str, list[tuple[str, bool, bool]]]] = {}
            for app, entries in self.pass_entries().items():
                man = self.manifest(app)
                trees, tops = pass_roots(entries, settings, owned=man is None or man.containers.main.runs_as != "image")
                for t in tops:
                    if os.path.isdir(t):
                        rows.setdefault(Path(t), (app, []))[1].append((t, True, False))
                for t in trees:
                    key = config_top(t, self.config_root) or Path(os.path.realpath(t))
                    if os.path.isdir(t) and key != data:
                        rows.setdefault(key, (app, []))[1].append((t, os.path.normpath(t) not in keep, True))
            for key, (app, parts) in rows.items():
                walked = [os.path.normpath(p) for p, _, w in parts if w]
                kept = [x for i, x in enumerate(parts) if x not in parts[:i] and not (x[2] and any(
                    w != os.path.normpath(x[0]) and _inside(x[0], w) for w in walked))]  # fmt: skip
                items.append((app, key, kept))
            return owner_scan(items, self.probes)

        return self.cached("owners", scan)

    def app_dirs(self) -> dict[str, list[Path]]:
        """Each mapped app's config top dirs."""
        out: dict[str, list[Path]] = {}
        for row in self.rows:
            if row["kind"] in ("app", "sidecar"):
                out.setdefault(row["app"], []).extend(
                    t for t in self.config_tops(row) if t not in out.get(row["app"], [])
                )
        return out

    def row(self, app: str) -> dict[str, Any] | None:
        """Return the app's own container row, if installed."""
        return next((r for r in self.rows if r["app"] == app and r["kind"] == "app"), None)

    def dirs(self, app: str) -> list[Path]:
        """Return the dirs to probe for the app's files: its bind sources under ``config_root``, then its top dirs.

        v1 mounts ``<config_root>/<App>/config`` (M2 gate), so the files sit below the top dir.
        """
        out: list[Path] = []
        for row in self.rows:
            if row["app"] != app or row["kind"] not in ("app", "sidecar") or not self.config_root:
                continue
            for m in self.mounts(row):
                src = m.get("Source")
                if (
                    m.get("Type") == "bind"
                    and src
                    and _inside(src, self.config_root)
                    and os.path.isdir(src)
                    and (p := Path(os.path.realpath(src))) not in out
                ):
                    out.append(p)
        return out + [t for t in self.app_dirs().get(app, []) if t not in out]

    def keys(self) -> dict[str, tuple[str, Any]]:
        """Each installed app's LINKS section 3 key as ``(status, Secret or None)``."""
        return self.cached("keys", lambda: {a: v1_probes.read_key(a, self.dirs(a), self.tmp)
                                            for a in sorted(v1_probes.KEY_APPS) if self.row(a)})  # fmt: skip

    def arr(self, app: str) -> dict[str, dict[str, Any]]:
        """Return the app's download clients, notifications, root folders (GET, else a DB copy)."""
        def read() -> dict[str, dict[str, Any]]:
            row = self.row(app)
            client = v1_probes.make_client(app, row["info"], self.keys().get(app, (0, None))[1], self.probes.http)
            return v1_probes.arr_data(app, self.dirs(app), self.tmp, client)

        return self.cached(f"arr:{app}", read)

    def estimate(self) -> tuple[int, bool, bool]:
        """Snapshot size as step 0 takes it (``space.snapshot_bytes``); ``overestimate``, ``cut`` flags."""
        snap, _, cut = self.space()
        over = any(self.manifest(a["app_id"]) is None for a in self.plan.apps) if self.plan else False
        return snap, over and not cut, cut

    def space(self) -> tuple[int, tuple[int, int], bool]:
        """Return the snapshot bytes, the two pinned backups' bytes and the time-budget flag, under one deadline."""
        def run() -> tuple[int, tuple[int, int], bool]:
            m = space.Measure(self.probes.clock() + self.probes.scan_seconds, self.probes.clock)
            plan = {"v1_state_path": str(self.snap.state_path), "settings": {"config_root": self.config_root},
                    "apps": self.plan.apps if self.plan else []}  # fmt: skip
            snap = space.snapshot_bytes(plan, self.registry, m)
            backups = space.backup_bytes(self.state_dir, plan, self.registry, self.include_db, m)
            return snap, backups, m.cut

        return self.cached("space", run)

    def mounts_text(self) -> str:
        """``/proc/mounts`` (empty when unreadable)."""
        try:
            return read_file(self.env.proc / "mounts").decode("utf-8", "replace")
        except OSError:
            return ""

    def fstype(self, path: str) -> str | None:
        """Return the filesystem type holding ``path`` from ``/proc/mounts``."""
        found = mount_for(_posix(path), self.mounts_text())
        return found[1] if found else None


# ---------------------------------------------------------------- the plan


def _config_mounts(ctx: _Ctx, row: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
    man = ctx.manifest(row["app"]) if row["kind"] == "app" else None
    targets = {m.target for m in man.containers.main.mounts if m.kind == "config"} if man else set()
    cfg, assumed = {}, []
    for m in ctx.mounts(row):
        src = m.get("Source")
        if m.get("Type") != "bind" or not src or not ctx.config_root or not _inside(src, ctx.config_root):
            continue
        dest = str(m.get("Destination"))
        key = f"main:{dest}" if dest in targets else f"{row['name']}:{dest}"
        if dest not in targets:
            assumed.append(key)
        cfg[key] = src
    return cfg, assumed


def _mount_sources(ctx: _Ctx, row: dict[str, Any]) -> tuple[dict[str, str], list[dict[str, str]]]:
    """Propose ``options.mount_sources`` for the app's config mounts that v1 keeps outside ``config_root``.

    A source that passes ``mount_source_problems`` is proposed (WP-40 writes it); one that does not is
    reported with its reason and Stackhull's default applies.
    """
    man = ctx.manifest(row["app"]) if row["kind"] == "app" else None
    if man is None or not ctx.config_root:
        return {}, []
    targets = {m.target for m in man.containers.main.mounts if m.kind == "config"}
    paths = (ctx.snap.values.get("site") or {}).get("paths") or {}
    avoid = tuple(str(p) for p in (paths.get("install_root"), paths.get("state_root"), ctx.snap.state_path.parent) if p)
    found: dict[str, str] = {}
    refused: list[dict[str, str]] = []
    for m in ctx.mounts(row):
        dest, src = str(m.get("Destination")), m.get("Source")
        if m.get("Type") != "bind" or not src or dest not in targets or _inside(src, ctx.config_root):
            continue
        key = f"main:{dest}"
        bad = mount_source_problems(
            man, {key: src}, state_root=ctx.state_dir.as_posix(), config_root=ctx.config_root,
            data_root=str(ctx.data_root) if ctx.data_root else "", avoid=avoid)  # fmt: skip
        if bad:
            refused.append({"key": key, "source": src, "reason": bad[key]})
        else:
            found[key] = src
    return found, refused


def _v1_named_paths(ctx: _Ctx) -> list[tuple[str, str]]:
    """Return the v1 state dir, install dirs and compose dirs, named, for the config-root guard (ADR-084)."""
    site = (ctx.snap.values.get("site") or {}).get("paths") or {}
    layout = ctx.cached("layout", lambda: install_layout(ctx.env))
    named = [("the v1 state dir", str(ctx.snap.state_path.parent)), ("the v1 install dir", str(site.get("install_root") or "")),
             ("the v1 state root", str(site.get("state_root") or "")), ("the v1 install venv", str(layout.get("venv") or ""))]  # fmt: skip
    named += [("the v1 compose dir", str(w)) for r in ctx.rows if (w := _labels(r).get(_WDIR_LABEL))]
    return [(w, p) for w, p in named if p and p != "/"]


def _workspace_configs_state(ctx: _Ctx, row: dict[str, Any]) -> tuple[bool, list[str]]:
    """Return ``(covered, why_not)``: v1's workspace covers the configs, and what keeps the option off."""
    if not _workspace_covers_configs(ctx, row):
        return False, []
    return True, paths_inside_config_root(ctx.config_root or "", _v1_named_paths(ctx))


def _workspace_covers_configs(ctx: _Ctx, row: dict[str, Any]) -> bool:
    """Say whether v1 code-server's workspace source equals or contains the config root (ADR-084)."""
    if row["kind"] != "app" or row["app"] != "code-server" or not ctx.config_root:
        return False
    return any(
        m.get("Type") == "bind" and m.get("Destination") == "/home/workspace" and m.get("Source")
        and _inside(ctx.config_root, str(m["Source"]))
        for m in ctx.mounts(row)
    )


def _entry(ctx: _Ctx, row: dict[str, Any]) -> dict[str, Any]:
    info = row["info"]
    conf = info.get("Config") or {}
    img = ctx.docker.inspect_image(conf.get("Image") or row["image"])
    digests = img.repo_digests if img else ()
    cfg, assumed = _config_mounts(ctx, row)
    proposed, refused = ctx.cached(f"mount_sources:{row['name']}", lambda: _mount_sources(ctx, row))
    labels = conf.get("Labels") or {}
    nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
    ports = ((info.get("HostConfig") or {}).get("PortBindings")) or {}
    files = str(labels.get("com.docker.compose.project.config_files") or "")
    return {
        "v1_container": row["name"],
        "image": digests[0] if digests else (img.id if img else row["image"]),
        "image_pinned": bool(digests),
        "was_running": row["state"] == "running",
        "config_mounts": cfg, "assumed_mounts": assumed,
        "mount_sources": proposed, "mount_sources_refused": refused,
        **({"workspace_configs": True} if (wc := _workspace_configs_state(ctx, row))[0] and not wc[1] else {}),
        "static_ips": {
            n: {k: v for k, v in (("ipv4", ip.get("IPv4Address")), ("ipv6", ip.get("IPv6Address"))) if v}
            for n, d in nets.items() if (ip := d.get("IPAMConfig"))
        },
        "ports": sorted(
            f"{b.get('HostIp') or '*'}:{b.get('HostPort')}->{p}"
            for p, binds in ports.items() for b in binds or []
        ),
        "volumes": [{"name": m["Name"], "external": True} for m in ctx.mounts(row)
                    if m.get("Type") == "volume" and m.get("Name")],
        "extra_networks": sorted(n for n in nets if n != V1_PROJECT),
        "compose_working_dir": labels.get("com.docker.compose.project.working_dir"),
        "compose_files": [f for f in files.split(",") if f],
        "compose_service": labels.get("com.docker.compose.service"),  # the snapshot's original-file check (WP-130)
    }  # fmt: skip


def _routers(ctx: _Ctx) -> dict[str, str]:
    out = {}
    for row in ctx.rows:
        for key in ((row["info"].get("Config") or {}).get("Labels") or {}):
            parts = key.split(".")
            if parts[:3] == ["traefik", "http", "routers"] and len(parts) > 4 and row["app"]:
                out[parts[3]] = row["app"]
    return dict(sorted(out.items()))


def _stalwart(ctx: _Ctx) -> list[str] | None:
    for row in ctx.rows:
        if row["app"] != "stalwart":
            continue
        for m in ctx.mounts(row):
            base = Path(str(m.get("Source", "")))
            for cand in (base, base / "config.toml", base / "etc" / "config.toml"):
                if cand.name != "config.toml" or not cand.is_file():
                    continue
                try:
                    data = tomllib.loads(read_file(cand).decode("utf-8"))
                except (OSError, ValueError):
                    return None
                vals = [(data.get("proxy") or {}).get("trusted-networks", data.get("proxy.trusted-networks"))]
                listeners = ((data.get("server") or {}).get("listener") or {}).values()
                vals += [(ls.get("proxy") or {}).get("trusted-networks") for ls in listeners if isinstance(ls, dict)]
                out: list[str] = []
                for val in vals:  # the v1 global key plus every listener's own (v0.15) key
                    if isinstance(val, str):
                        val = [v.strip() for v in val.split(",") if v.strip()]
                    if isinstance(val, dict) and val and all(k.isdigit() for k in val):  # Stalwart's ``key.0000`` form
                        val = [val[k] for k in sorted(val, key=int)]
                    out += [str(v) for v in val if str(v) not in out] if isinstance(val, list) else []
                return out
    return None


DUMPER_OUTPUT = cert_output.DUMPER_OUTPUT  # traefik-certs-dumper's output dir in v1's certdumper service


def _cert_covers_live(cert: dict, name: str, now: datetime) -> bool:
    """Return whether ``cert`` is a non-staging cert for ``name`` that is past the warning threshold (WP-142)."""
    if cert.get("staging") or not name or (datetime.fromisoformat(cert["not_after"]) - now).days < CERT_WARN_DAYS:
        return False
    return covers([cert["main"], *cert.get("sans", [])], name)


def cert_output_dirs(ctx: _Ctx) -> list[str]:
    """Return the host dirs v1's cert dumper binds on its output dir; step 0 copies them for a rollback (WP-183)."""
    return sorted({m["Source"] for r in ctx.rows if cert_output.is_dumper(r["name"])
                   for m in ctx.mounts(r) if m.get("Type") == "bind" and m.get("Source") and m.get("Destination") == DUMPER_OUTPUT})  # fmt: skip


def cert_consumers(ctx: _Ctx) -> list[str]:
    """Return the apps that read v1's dumped certificates and become ``certs.consumers`` (WP-128).

    An app counts when one of its v1 containers (main or sidecar) bind-mounts the cert dumper's output dir,
    the dir itself, a dir inside it or a dir that holds it (v1's SFTPGo mounts ``shared``), its main container
    runs (step 5 cuts it over), its manifest has the ``certs`` capability and it is not the edge. Without a
    dumper there were no cert files to read, so there is no consumer.
    """
    outs = set(cert_output_dirs(ctx))
    running = {r["app"] for r in ctx.rows if r["kind"] == "app" and r["state"] == "running"}
    found = set()
    for r in ctx.rows:
        if r["kind"] not in ("app", "sidecar") or r["app"] not in running or r["app"] == "traefik":
            continue
        srcs = [m["Source"] for m in ctx.mounts(r) if m.get("Type") == "bind" and m.get("Source")]
        if any(_inside(s, o) or _inside(o, s) for s in srcs for o in outs):
            man = ctx.manifest(r["app"])
            if man is not None and "certs" in man.capabilities:
                found.add(r["app"])
    return sorted(found)


def _build_plan(ctx: _Ctx, layout: dict[str, Any]) -> Plan:
    snap, plan = ctx.snap, Plan()
    side: dict[str, list[dict[str, Any]]] = {}
    for row in ctx.rows:
        if row["kind"] == "sidecar":
            side.setdefault(row["app"], []).append(_entry(ctx, row))
    for row in ctx.rows:
        if row["kind"] != "app":
            continue
        app = row["app"]
        plan.apps.append({
            "app_id": app, "project": f"cs-{app}", "container": f"cs-{app}",
            "aliases": [app, *([row["name"]] if row["name"] != app else [])],
            "manifest": "present" if ctx.manifest(app) else "missing",
            **_entry(ctx, row), "sidecars": side.get(app, []),
        })  # fmt: skip
    plan.order = [a["app_id"] for a in sorted(
        plan.apps, key=lambda a: (PROVIDER_RANK.get(a["app_id"], DEFAULT_RANK), a["app_id"]))]  # fmt: skip
    trow = next((r for r in ctx.rows if r["app"] == "traefik" and r["kind"] == "app"), None)
    acme = find_acme(ctx.mounts(trow)) if trow else None
    plan.edge = {"container": trow["name"] if trow else None, "routers": _routers(ctx),
                 "certs": read_acme(acme) if acme else [], "cert_consumers": cert_consumers(ctx),
                 "cert_output": cert_output_dirs(ctx)}  # fmt: skip
    plan.secrets = secret_plan(snap.secret_flags)
    plan.removals = {
        "containers": [
            {"container": r["name"], "kind": r["kind"],
             "kept_dirs": sorted(m["Source"] for m in ctx.mounts(r) if m.get("Type") == "bind" and m.get("Source")),
             **compose_ref(_labels(r))}  # where step 10's undo recreates it from (WP-127)
            for r in ctx.rows if r["kind"] in ("out_of_set", "leftover")
        ],
        "units": [u["name"] for u in read_units(ctx.env)],
        "records": _records(ctx),
    }  # fmt: skip
    plan.v1_state_path = str(snap.state_path)
    plan.units = read_units(ctx.env)
    site = snap.values.get("site") or {}
    dash = dashboard(ctx.env, int((site.get("dashboard") or {}).get("port") or 8800))
    plan.dashboard = {k: v for k, v in dash.items() if k != "pid"}  # volatile: section 1 keeps it
    plan.install_layout, plan.v1_version = layout, layout.get("version")
    live = ctx.docker.network_inspect(V1_PROJECT) or {}
    plan.network = {
        "name": V1_PROJECT, "enable_ipv6": bool(live.get("EnableIPv6")),
        "subnets": [p.get("Subnet") for p in (live.get("IPAM") or {}).get("Config") or []],
    }  # fmt: skip
    plan.settings = {"config_root": ctx.config_root,
                     "data_root": str(ctx.data_root) if ctx.data_root else None,
                     "domain": snap.values.get("domain")}  # fmt: skip
    plan.v1_values = {
        "trusted_proxy_cidrs": _cidr_list((site.get("network") or {}).get("trusted_proxy_cidrs")),
        "stalwart_trusted_networks": _stalwart(ctx),
    }
    return plan


# ---------------------------------------------------------------- sections


def _s1(ctx: _Ctx, s: Section) -> None:
    for b in ctx.snap.blockers:
        ctx.blocker(1, b["code"], b["message"], b["hint"])
    s.warnings.extend(ctx.snap.warnings)
    ver = check_versions(ctx.docker.version())
    info = ctx.docker.info()
    s.lines.append(f"docker: {ver.message}")
    s.data["docker"] = {"engine": ver.engine, "compose": ver.compose, "status": ver.status,
                        "server_version": info.server_version}  # fmt: skip
    if ver.status == "fail":
        ctx.blocker(1, "docker_version", ver.message, "upgrade Docker, then re-run the dry-run")
    elif ver.status == "warn":
        s.warnings.append(ver.message)
    layout = ctx.cached("layout", lambda: install_layout(ctx.env))
    s.lines.append(f"v1 version: {layout.get('version') or 'unknown'} ({layout.get('kind')} install)")
    _disk(ctx, s)
    _hardlinks(ctx, s)
    _squash(ctx, s)
    s.data["bridge_to_host"] = {"deferred_to": "apply"}
    s.lines.append("bridge to host reachability and the real hardlink test: deferred to the first apply step")
    site = ctx.snap.values.get("site") or {}
    s.data["dashboard"] = dash = dashboard(ctx.env, int((site.get("dashboard") or {}).get("port") or 8800))
    if dash["kind"] == "process":
        ctx.blocker(1, "v1_dashboard_process", f"the v1 dashboard runs as process {dash['pid']}, not a unit",
                    "run it under a unit or stop it")  # fmt: skip
    for port, pid in listeners(ctx.env):
        if port == ctx.manager_port:
            s.warnings.append(f"port {port} (the manager's) is held by pid {pid}; pick another with install.sh --port")


def _disk(ctx: _Ctx, s: Section) -> None:
    """Check the whole run's disk need (WP-129): the snapshot, both pinned backups and their headroom."""
    snap, backups, cut = ctx.space()
    if cut:
        s.warnings.append("disk estimate stopped at the time budget: it is a lower bound (step 0 measures in full)")
    if ctx.probes.statvfs is None:
        s.warnings.append("free space not measured on this host")
        return
    statvfs = ctx.probes.statvfs

    def free(path: str) -> int:
        vfs = statvfs(path)
        return int(vfs.f_bavail * vfs.f_frsize)

    found = reclaimable(ctx.state_dir, [_labels(r) for r in ctx.rows])  # read-only: step 0 removes them
    v = space.verdict(snap, backups, state_dir=ctx.state_dir, target=ctx.backup_target or ctx.state_dir / "backups",
                      free=free, dev=ctx.probes.dev, reclaim=sum(n for _, n in found))  # fmt: skip
    s.data["disk"] = v
    s.data["free_bytes"], s.data["needed_bytes"] = v["checks"][0]["free_bytes"], v["checks"][0]["need_bytes"]
    s.lines.extend(space.lines(v))
    if not v["ok"]:
        ctx.blocker(1, "disk_space", space.explain(v), space.FIX)


def _hardlinks(ctx: _Ctx, s: Section) -> None:
    if ctx.data_root is None or not (ctx.data_root / "torrents").is_dir() or not (ctx.data_root / "media").is_dir():
        s.warnings.append("torrents/ or media/ missing under the data dir: hardlinks not checked")
        return
    t, m = str(ctx.data_root / "torrents"), str(ctx.data_root / "media")
    text = ctx.mounts_text()
    mt, mm = mount_for(_posix(t), text), mount_for(_posix(m), text)
    split = ctx.probes.dev(t) != ctx.probes.dev(m) or bool(text and (mt or ("",))[0] != (mm or ("",))[0])
    s.data["hardlinks"] = {"split": split, "real_test": {"deferred_to": "apply"}}
    if split:
        ctx.blocker(1, "hardlinks_split", "torrents/ and media/ are on different devices or mounts",
                    "put both under one filesystem so hardlinks work")  # fmt: skip
    else:
        s.lines.append("hardlinks: torrents/ and media/ share one device and mount")


def _squash(ctx: _Ctx, s: Section) -> None:
    try:
        roots = ctx.owners()
    except Exception:  # the evidence is optional
        s.warnings.append("ownership scan failed: root squash not inferred")
        return
    for r in roots:
        if ctx.fstype(r["root"]) not in NFS:
            continue
        zero = sum(c for k, c in r["owners"].items() if k.split(":")[0] == "0")
        nobody = sum(c for k, c in r["owners"].items() if k.split(":")[0] == EXPECTED_SQUASH_UID)
        if zero:
            s.lines.append(f"root squash: {r['label']} keeps owner 0 (root writes keep their owner)")
        elif nobody:
            ctx.blocker(1, "root_squash", f"{r['label']} on NFS shows no root-owned files but some owned by 65534",
                        SQUASH_HINT)  # fmt: skip
        else:
            s.warnings.append(f"root squash for {r['label']}: no evidence either way (deferred to the apply-time probe)")


def _repo_change(m: Any, row: dict[str, Any], ref: str) -> str | None:
    """Return the info line of an app or v1 sidecar whose v1 repository is not the manifest's (WP-116), else None."""
    from stackhull.migrate.cutover import _repo  # the cutover renders v1's repository until then

    key = "main" if row["kind"] == "app" else next((k for k, ns in m.v1.sidecars.items() if row["name"] in ns), None)
    spec, v1 = m.all_containers.get(key) if key else None, ref.partition("@")[0]
    if spec is None or _repo(v1) == _repo(spec.image):
        return None
    return f"{row['name']}: repository changes at first update: {v1} → {spec.image}"


def _s2(ctx: _Ctx, s: Section) -> None:
    items = []
    for r in ctx.rows:
        app = r["app"]
        items.append({"container": r["name"], "kind": r["kind"], "app_id": app, "state": r["state"]})
        s.lines.append(f"{r['name']}: {r['kind']}" + (f" -> {app}" if app else "") + f" ({r['state']})")
        if r["kind"] == "app" and ctx.manifest(app) is None:
            ctx.blocker(2, "manifest_missing", f"no manifest for {app} yet",
                        "expected until its app pack lands; impossible at apply time")  # fmt: skip
        if r["kind"] in ("app", "sidecar"):
            img = ctx.docker.inspect_image(
                (r["info"].get("Config") or {}).get("Image") or r["image"]
            )
            if not img or not img.repo_digests:
                s.warnings.append(
                    f"{r['name']}: image has no digest (locally built?); the image id is kept"
                )
            elif (m := ctx.manifest(app)) is not None and (line := _repo_change(m, r, img.repo_digests[0])):
                s.lines.append(line)
            if why := v1_health.dryrun_reason(v1_health.observe(r["info"], r["state"])):  # WP-134
                s.warnings.append(f"{r['name']} ({app}) is not healthy in v1 ({why}); the migration replaces it, "
                                  "and a rollback puts it back as it is")  # fmt: skip
        if r["kind"] == "sidecar" and not any(
            x["kind"] == "app" and x["app"] == app for x in ctx.rows
        ):
            s.warnings.append(f"{r['name']}: sidecar of {app}, which is not installed")
    s.data["containers"] = items
    s.data["records"] = _records(ctx)
    for rec in s.data["records"]:
        s.lines.append(f"state record {rec['record']}: {rec['kind']} ({rec['containers']} containers; "
                       "information only, nothing is rendered)")  # fmt: skip
    s.data["v1_updater"] = [u for u in read_units(ctx.env) if u["name"].startswith(_UPDATER)]
    for u in s.data["v1_updater"]:
        s.lines.append(f"v1 updater {u['name']}: {u['active']}, {u['enabled']} (information only; never repaired or run)")
    for r in ctx.rows:
        if r["kind"] == "app" and str(r["app"]).startswith("adguard"):
            port = v1_probes.adguard_web_port(ctx.dirs(r["app"]))
            s.data["adguard_web_port"] = port
            if port is not None and port != v1_probes.ADGUARD_PORT:
                ctx.blocker(2, "adguard_web_port", f"AdGuard's web UI is on port {port}",
                            f"AdGuard's web UI is on port {port}; set it to {v1_probes.ADGUARD_PORT} in AdGuard first")  # fmt: skip


def _s4(ctx: _Ctx, s: Section) -> None:
    try:
        adopted = adopt_network(V1_PROJECT, ctx.docker)
    except NetworkAssertionError as exc:
        ctx.blocker(4, "network_adopt", str(exc), "fix the v1 network, then re-run the dry-run")
        s.lines.append(f"network: {exc}")
        return
    derived = trusted_cidrs(Settings(network=adopted))
    s.data["network"] = {"v6_mode": adopted.v6_mode, "derived_trusted_proxy_cidrs": derived}
    s.lines.append(f"network {V1_PROJECT}: adopted as {adopted.v6_mode}, trusted {', '.join(derived)}")
    if adopted.v6_mode == "ula":  # a fact about the adopted network, not a choice (D20 addendum): information only
        s.lines.append(f"note: {ULA_WARNING}")
    v1 = _cidr_list(((ctx.snap.values.get("site") or {}).get("network") or {}).get("trusted_proxy_cidrs"))
    stal = _stalwart(ctx)
    for code, label, theirs, hint in (
        ("traefik_trusted_ips", "Traefik trusted IPs", v1,
         "remove the extra CIDR from the v1 profile's trusted_proxy_cidrs if no proxy in front of Traefik uses it, then re-run the dry-run"),
        ("stalwart_trusted_networks", "Stalwart trusted-networks", stal or [],
         "remove those networks from Stalwart's config.toml if nothing sends PROXY from them, then re-run the dry-run"),
    ):  # fmt: skip
        ok, added = _covered(theirs, derived)
        s.data[code] = {"v1": theirs, "rendered": derived, "added": added, "ok": ok}
        if ok:
            s.lines.append(f"{label}: ok" + (f", Stackhull adds {', '.join(added)}" if added else ""))
        else:
            ctx.blocker(4, code, f"{label}: v1 has {', '.join(theirs)}; Stackhull renders {', '.join(derived)}", hint)
    if stal is None:
        s.warnings.append("Stalwart's config.toml was not found: trusted-networks not recorded")
    _firewall(ctx, s, [str(adopted.v4_subnet), str(adopted.v6_subnet)])


def _firewall(ctx: _Ctx, s: Section, subnets: list[str]) -> None:
    rules: list[str] = []
    cmds = [["iptables", "-S"], ["ip6tables", "-S"]] + ([["nft", "list", "ruleset"]] if ctx.env.which("nft") else [])
    for argv in cmds:
        out = ctx.env.run(argv)
        if out is None or out[0] != 0:
            s.warnings.append(f"{argv[0]} could not be read: firewall rules not listed")
            continue
        lines = out[1].splitlines()
        rules += [f"{argv[0]}: {ln.strip()}" for ln in lines if any(n in ln for n in subnets)]
        if argv[0] == "iptables" and "-P INPUT DROP" in lines and not any(
            ln.startswith("-A INPUT") and subnets[0] in ln and "ACCEPT" in ln for ln in lines
        ):
            s.warnings.append("INPUT policy is DROP with no rule accepting the v4 subnet: Traefik may not reach the manager on the bridge gateway")
    s.data["firewall_rules"] = rules[:100]
    s.lines.append(f"firewall: {len(rules)} rule(s) mention the bridge subnets (container IPs change at cutover unless static)")


def _path_sources(ctx: _Ctx) -> dict[str, list[str] | None]:
    out: dict[str, list[str] | None] = {"qbittorrent": v1_probes.qbit_paths(ctx.dirs("qbittorrent"))}
    js = v1_probes.read_text(ctx.dirs("crossseed"), ("config.js",))
    out["crossseed"] = v1_probes.crossseed_paths(v1_probes.parse_config_js(js) if js else None)
    bz = v1_probes.bazarr_config(ctx.dirs("bazarr"))
    out["bazarr"] = bz[1] if bz else None
    row = ctx.row("plex")
    plex = v1_probes.make_client("plex", row["info"], ctx.keys()["plex"][1], ctx.probes.http) if row else None
    out["plex"] = v1_probes.plex_paths(plex)
    for a in ("sonarr", "radarr", "whisparr"):
        if ctx.row(a):
            rf = ctx.arr(a)["root_folders"]
            out[a] = [i["path"] for i in rf["items"] if i.get("path")] if rf["source"] != "none" else None
    if ctx.row("sftpgo"):
        out["sftpgo"] = v1_probes.sftpgo_paths(ctx.dirs("sftpgo"), ctx.tmp)
    return {a: p for a, p in out.items() if ctx.row(a)}


def _s3(ctx: _Ctx, s: Section) -> None:
    res: dict[str, Any] = {}
    for app, paths in ctx.cached("paths", lambda: _path_sources(ctx)).items():
        if paths is None:
            s.warnings.append(f"{app}: stored paths could not be read")
            continue
        man = ctx.manifest(app)
        main = man.containers.main if man else None  # a mounts_from target (crossseed /torrents) resolves too
        targets = {m.target for m in (*main.mounts, *main.mounts_from)} if main else None
        dests = [str(m.get("Destination")) for m in ctx.mounts(ctx.row(app))]  # type: ignore[arg-type]
        hint = "give the app pack a mount for that path, or move the data under /homeserver/data"
        resolve = lambda p, _dests=dests, _targets=targets: v1_probes.resolve_path(p, _dests, _targets)  # noqa: E731
        if app == "sftpgo":  # OQ-4: a path keeps resolving only under /homeserver/data, with v1's data_root
            home = next((str(m.get("Source")) for m in ctx.mounts(ctx.row(app)) if m.get("Destination") == "/homeserver"), None)  # type: ignore[arg-type]
            resolve = lambda p, _home=home: v1_probes.sftpgo_result(p, f"{_home}/data" if _home else None, str(ctx.data_root or ""))  # noqa: E731
            hint = "Move this SFTPGo user's home (or virtual folder) under /homeserver/data in v1 SFTPGo before migrating"
        rows = [{"path": p, "result": resolve(p)} for p in paths]
        for r in rows:
            if r["result"] == "fail":
                ctx.blocker(3, "path_continuity", f"{app}: {r['path']} would stop resolving", hint)
            elif r["result"] == "warn":
                s.warnings.append(f"{app}: {r['path']} is on no v1 mount")
        defer = any(r["result"] == "deferred" for r in rows)
        res[app] = {"paths": rows, **({"deferred_to": "apply"} if defer else {})}
        s.lines.append(f"{app}: {len(rows)} path(s) checked" + ("; some deferred to apply (no manifest yet)" if defer else ""))
    s.data["apps"] = res
    for row in ctx.rows:
        if row["kind"] != "app":
            continue
        proposed, refused = ctx.cached(f"mount_sources:{row['name']}", lambda r=row: _mount_sources(ctx, r))
        for key, src in proposed.items():
            s.lines.append(f"{row['app']}: {key} keeps its v1 source {src} (mount source; outside Stackhull backups)")
        covered, why_not = _workspace_configs_state(ctx, row)
        if covered and why_not:
            s.warnings.append(
                f"code-server: workspace_configs not enabled: {why_not[0].removesuffix(' is inside config_root')} "
                "is inside config_root; move it or enable the option later"
            )
        elif covered:
            known = any(w in ("the v1 install dir", "the v1 compose dir") for w, _p in _v1_named_paths(ctx))
            s.lines.append(
                "code-server: workspace_configs will be enabled (v1 workspace covered the app configs)"
                + ("; the v1 install dir is not mounted" if known else "")
            )
        for r in refused:
            s.warnings.append(
                f"{row['app']}'s v1 source {r['source']} for {r['key'].split(':', 1)[1]} cannot be kept ({r['reason']}); "
                "it will not be mounted"
            )


def _s3_mounts(ctx: _Ctx, s: Section, plan: Plan, answers: dict[str, Any] | None) -> None:
    try:
        _s3(ctx, s)
    finally:  # WP-70: the mount declarations and foreign guards (ADR-073)
        mount_policy.section(ctx, s, plan, answers, _mount_sources)


def _s5(ctx: _Ctx, s: Section, plan: Plan) -> None:
    domain = ctx.snap.values.get("domain")
    maps = []
    mw = {k.split(".")[3] for r in ctx.rows for k in ((r["info"].get("Config") or {}).get("Labels") or {})
          if k.startswith("traefik.http.middlewares.")}  # fmt: skip
    for r in ctx.rows:
        labels = (r["info"].get("Config") or {}).get("Labels") or {}
        for key, rule in labels.items():
            p = key.split(".")
            if p[:3] != ["traefik", "http", "routers"] or p[4:] != ["rule"]:
                continue
            used = {x.strip().split("@")[0] for x in str(labels.get(f"traefik.http.routers.{p[3]}.middlewares", "")).split(",")}
            m = _HOST.fullmatch(str(rule).strip())
            man = ctx.manifest(r["app"])
            internal = man is not None and "domain" not in man.exposure.allowed  # WP-117: v2 never routes it
            why = ("router on an out-of-set container" if r["kind"] not in ("app", "sidecar")
                   else "custom middleware" if used & mw else "the app is internal-only in v2" if internal
                   else None if m else "rule is not a single Host()")  # fmt: skip
            host = m.group(1) if m else None
            changed = bool(host and why is None and host != f"{man.http_host if man else r['app']}.{domain}")
            maps.append({"router": p[3], "container": r["name"], "app": r["app"], "host": host,
                         "mappable": why is None, "reason": why, "host_changed": changed})  # fmt: skip
            if why:
                s.warnings.append(f"router {p[3]} cannot be mapped: {why}")
            elif changed:
                s.warnings.append(f"router {p[3]}: host {host} changes in Stackhull")
    plan.edge["mappings"] = sorted(maps, key=lambda x: x["router"])
    s.lines.append(f"{len(maps)} router(s), {sum(x['mappable'] for x in maps)} mappable")
    for app in sorted(set(plan.edge.get("routers", {}).values()) - {"traefik"}):  # WP-117: step 6 skips these
        man = ctx.manifest(app)
        if man is not None and "domain" not in man.exposure.allowed:  # step 5 gives a v1-routed app domain if allowed
            s.lines.append(f"v1 served {app} on a hostname; after the migration it is internal-only")
    now = ctx.probes.now()
    certs = plan.edge.get("certs", [])
    for c in certs:
        days = (datetime.fromisoformat(c["not_after"]) - now).days
        s.lines.append(f"cert {c['main']}: expires {c['not_after']}" + (", staging" if c.get("staging") else ""))
        if days >= CERT_WARN_DAYS:
            continue
        # WP-142: v1 keeps stale duplicates in older resolvers; only warn when no other cert covers the name
        if any(_cert_covers_live(o, c["main"], now) for o in certs if o is not c):
            s.lines.append(f"cert {c['main']}: a stale duplicate; a valid certificate covers the name")
        else:
            s.warnings.append(f"cert {c['main']} expires in {days} day(s); the migration imports it and does not re-issue it")
    s.data["routers"], s.data["certs"] = plan.edge["mappings"], plan.edge.get("certs", [])
    trow = next((r for r in ctx.rows if r["app"] == "traefik" and r["kind"] == "app"), None)
    try:  # WP-189: step 4 carries these; a failure to read them never fails the section
        acme, lines, warns = cert_settings.dry_run(trow["info"] if trow else None,
                                                   ctx.mounts(trow) if trow else [], certs, domain,
                                                   current=ctx.certs, now=now)  # fmt: skip
    except Exception as exc:  # like the v1 file routes: report, never abort the dry-run
        acme, lines = {"error": type(exc).__name__}, []
        warns = [f"v1's ACME settings could not be read ({type(exc).__name__}); after the migration set the "
                 "challenge and the ACME account email under Networking → Domain & certs"]  # fmt: skip
    s.data["acme"] = acme
    s.lines += lines
    s.warnings += warns
    s.data["cert_consumers"] = consumers = plan.edge.get("cert_consumers", [])  # WP-128: step 4 opts them in
    s.lines.append(f"cert consumers (v1 mounted the cert dumper's output): {', '.join(consumers) or 'none'}")
    saved = []
    for d in plan.edge.get("cert_output", []):  # WP-183: step 0 copies it, a rollback writes it back
        n = cert_output.measure(d)
        saved.append({"dir": d, "files": n[0] if n else None, "bytes": n[1] if n else None})
        s.lines.append(f"cert output the snapshot keeps for a rollback: {d} "
                       + (f"({n[0]} files, {n[1]} bytes)" if n else "(not a readable dir; nothing is saved)"))  # fmt: skip
    if not saved:
        s.lines.append("cert output the snapshot keeps for a rollback: none (no cert dumper output dir)")
    s.data["cert_output"] = saved
    v1_file_routes.section(ctx, s, plan)  # WP-187: v1's file-provider routers -> external routes
    _edge_ports(ctx, s, plan)


class _SsListeners:
    """The host's TCP listeners from the allowlisted ``ss -Htlnp`` (no Netid column: each line is read as tcp)."""

    def __init__(self, env: HostEnv) -> None:
        self.env = env

    def listeners(self) -> list[Any]:
        """Return the listening TCP sockets in ``parse_ss`` form."""
        from stackhull.net.ports import parse_ss

        out = self.env.run(["ss", "-Htlnp"])
        return parse_ss("".join(f"tcp {ln}\n" for ln in (out[1] if out else "").splitlines() if ln.strip()))


def _edge_ports(ctx: _Ctx, s: Section, plan: Plan) -> None:
    """Check the host ports step 6 binds for Traefik as step 6 will: 80/443 plus the cut-over apps' TCP entrypoints.

    Step 5 skips this check (``allocate_app(edge_preflight=False)``): v1's edge holds these ports until step 6
    stops it, so its containers are no clash; anything else holding one is a blocker for step 6 (WP-115).
    """
    from stackhull.lifecycle.alloc import desired_binds
    from stackhull.net.ports import PortAllocator, PortError
    from stackhull.render.traefik import AppEdge, tcp_in_use

    traefik = ctx.manifest("traefik")
    if traefik is None:
        return
    settings = Settings(edge=ctx.edge)
    cut = [a for a in plan.apps if a["manifest"] == "present" and a.get("was_running")]
    routed = [AppEdge(m, m.exposure.default, m.auth.default) for a in cut if (m := ctx.manifest(a["app_id"]))]
    try:
        binds = desired_binds(traefik, {}, traefik.exposure.default, settings, tcp_in_use(settings, routed))
    except PortError as exc:
        ctx.blocker(5, "edge_port_held", f"step 6: Traefik's host ports cannot be built ({exc})", "fix the edge ports in Settings")
        return
    v1_edge = {plan.edge.get("container")} | {r["name"] for r in ctx.rows if "cert" in r["name"].lower() and "dump" in r["name"].lower()}
    gone = v1_edge | {e["v1_container"] for a in cut for e in [a, *a.get("sidecars", [])] if e.get("v1_container")}
    alloc = PortAllocator(None, ctx.docker, _SsListeners(ctx.env))
    clashes = [c for c in alloc.check(binds, "traefik") if c.holder not in gone]
    ports = sorted({b.host_port for b in binds})
    s.data["edge_ports"] = {"ports": ports, "held": sorted({f"{c.bind.host_port}/{c.bind.proto} {c.holder}" for c in clashes})}
    s.lines.append(f"edge ports step 6 binds: {', '.join(map(str, ports))}" + ("" if clashes else " (free once v1's edge stops)"))
    for c in clashes:
        ctx.blocker(5, "edge_port_held", f"step 6: {c.message}; Traefik cannot take it when v1's edge stops",
                    f"stop whatever holds {c.bind.host_port}/{c.bind.proto} (it is not v1's edge or a migrated app), then re-run the dry-run")  # fmt: skip


def _s6(ctx: _Ctx, s: Section, plan: Plan) -> None:
    keys = {a: st for a, (st, _) in ctx.keys().items()}
    s.data["keys"] = keys
    for app, st in keys.items():
        s.lines.append(f"{app}: key {st}")
        if st != v1_probes.PRESENT and app != "qbittorrent":
            s.warnings.append(f"{app}: key {st}")
    s.data["state_secrets"] = plan.secrets
    s.lines.append(f"v1 state secrets: {sum(x['present'] for x in plan.secrets)} of {len(plan.secrets)} present")
    shared = [x["new_name"] for x in plan.secrets if x["present"] and x["v1_key"] == _SHARED_KEY]
    s.data["shared_fallback"] = shared
    for x in plan.secrets:
        if x["present"]:
            s.lines.append(f"{x['new_name']}: from {x['v1_key']}")
    for name in shared:
        s.warnings.append(f"shared_fallback: {name} comes from {_SHARED_KEY}, the v1 shared default")
    _vaultwarden_token(ctx, s, plan)
    if ctx.row("qbittorrent"):
        dirs = {a: ctx.dirs(a) for a in ("crossseed", "sonarr", "radarr")}
        conf = v1_probes.read_text(ctx.dirs("qbittorrent"), v1_probes.QBIT_CONF)
        res = v1_probes.check_qbit_candidates(conf, v1_probes.qbit_candidates(dirs, ctx.tmp))
        s.data["qbittorrent"] = res
        s.lines.append(f"qbittorrent password candidates: {res['result']} (a login check happens at apply)")
        if res["result"] == "no_match":
            s.warnings.append("no qbittorrent credential candidate matches the stored hash; before the apply, record it with `cs credentials set qbittorrent webui_password --current` (or, if the apply stops at step 5 on the 401, record it then and resume)")
    js = v1_probes.read_text(ctx.dirs("crossseed"), ("config.js",))
    parsed = v1_probes.parse_config_js(js) if js else None
    if js and parsed is None:
        s.warnings.append("crossseed config.js could not be parsed statically")
    elif parsed and parsed["unparsed"]:
        s.warnings.append("crossseed config.js has non-literal values: " + ", ".join(parsed["unparsed"]))


def _s7(ctx: _Ctx, s: Section, plan: Plan) -> None:
    targets = {}
    for r in ctx.rows:
        if r["kind"] == "app":
            nets = (r["info"].get("NetworkSettings") or {}).get("Networks") or {}
            for h in (r["name"].lower(), r["app"], (nets.get(V1_PROJECT) or {}).get("IPAddress")):
                if h:
                    targets[h] = r["app"]
    links = []
    for app in ("sonarr", "radarr", "whisparr", "prowlarr"):
        if ctx.row(app):
            for kind, got in ctx.arr(app).items():
                if kind != "root_folders":
                    links += [{"app": app, "kind": kind, **i, **v1_probes.classify_link(i, targets, kind)} for i in got["items"]]
    bz = v1_probes.bazarr_config(ctx.dirs("bazarr")) if ctx.row("bazarr") else None
    links += [{"app": "bazarr", "kind": "arr", **i, **v1_probes.classify_link(i, targets)} for i in (bz[0] if bz else [])]
    v1_probes.name_proxy_takeovers(links)
    plan.links = links
    for cls in ("takeover", "remove", "untouched"):
        s.lines.append(f"{cls}: {sum(x['class'] == cls for x in links)} link(s)")
    cs = v1_probes.file_info(v1_probes.find_path(ctx.dirs("crossseed"), ("config.js",)), v1_probes.parse_config_js)
    s.data.update(links=links, files={"crossseed_config_js": cs})
    for app in ("sonarr", "radarr", "whisparr", "prowlarr"):
        if ctx.row(app) and any(g["source"] == "none" for g in ctx.arr(app).values()):
            s.warnings.append(f"{app}: its links could not be read (no API reply, no readable DB)")


def _s8(ctx: _Ctx, s: Section) -> None:
    roots = ctx.owners()
    if not hasattr(os, "O_DIRECTORY"):
        s.warnings.append("the ownership scan needs Linux: nothing was scanned on this host")
    s.data["roots"] = roots
    s.data["truncated"] = any(r["truncated"] for r in roots)
    for r in roots:
        by = ", ".join(f"{k}={v}" for k, v in sorted(r["owners"].items()))
        s.lines.append(f"{r['label']}: {r['wrong']} of {r['entries']} entries will change owner ({by})")
        if r["truncated"]:
            s.warnings.append(f"{r['label']}: scan stopped at the time budget; the counts are a lower bound")


def _s9(ctx: _Ctx, s: Section) -> None:
    removals = [r for r in ctx.rows if r["kind"] in ("out_of_set", "leftover")]
    known = {t.name for r in ctx.rows for t in ctx.config_tops(r)}
    base = Path(ctx.config_root) if ctx.config_root else None
    orphans = sorted(d.name for d in base.iterdir() if d.is_dir() and d.name not in known) if base and base.is_dir() else []
    left = [str(Path(ctx.storage_root, p)) for p in _LEFT_BEHIND if ctx.storage_root and Path(ctx.storage_root, p).exists()]
    s.data.update(containers=[r["name"] for r in removals], orphan_config_dirs=orphans, left_behind=left)
    for r in removals:
        kept = sorted(m["Source"] for m in ctx.mounts(r) if m.get("Type") == "bind" and m.get("Source"))
        s.lines.append(f"{r['name']} ({r['kind']}): stop and remove; kept dirs: {', '.join(kept) or 'none'}")
    s.lines.append(f"units: {', '.join(u['name'] for u in read_units(ctx.env)) or 'none'}")
    s.lines.append(f"config dirs under config_root that belong to no container (never deleted): {', '.join(orphans) or 'none'}")
    if left:
        s.lines.append(f"left behind (kept): {', '.join(left)}")
    records = [f"{r['record']} ({r['kind']})" for r in _records(ctx)]
    if records:
        s.lines.append(f"state records with nothing to migrate (kept out of set): {', '.join(records)}")
    _live_layout(ctx, s)


def _records(ctx: _Ctx) -> list[dict[str, Any]]:
    """v1 ``installed`` records with no container (``dormant``) or no known app (``unknown_record``)."""
    out = []
    for key in ctx.snap.values.get("installed") or []:
        bare = str(key).rsplit("/", 1)[-1].lower()
        n = sum(1 for r in ctx.rows if r["app"] == bare or r["name"].lower() == bare)
        if not n:
            out.append({"record": key, "kind": "dormant", "containers": 0})
        if bare not in _KNOWN_IDS and ctx.manifest(bare) is None:
            out.append({"record": key, "kind": "unknown_record", "containers": n})
    return out


def _labels(row: dict[str, Any]) -> dict[str, str]:
    return (row["info"].get("Config") or {}).get("Labels") or {}


def compose_ref(labels: dict[str, Any]) -> dict[str, Any]:
    """Return a v1 container's compose working dir, config files and service from its compose labels."""
    files = str(labels.get(_FILES_LABEL) or "")
    return {
        "compose_working_dir": labels.get(_WDIR_LABEL), "compose_files": [f for f in files.split(",") if f],
        "compose_service": labels.get("com.docker.compose.service"),
    }  # fmt: skip


def _vaultwarden_token(ctx: _Ctx, s: Section, plan: Plan) -> None:
    """Check the live ``ADMIN_TOKEN`` against the plaintext to import; only the outcome is kept."""
    row = ctx.row("vaultwarden")
    wdir = _labels(row).get(_WDIR_LABEL) if row else None
    if not wdir:
        return
    try:
        text: str | None = read_file(Path(wdir, ".env")).decode("utf-8", "replace")
    except OSError:
        text = None
    entry = next((x for x in plan.secrets if x["new_name"] == "vaultwarden.admin_token"), None)
    plain = v1_probes.state_secret(ctx.snap.state_path, entry["v1_key"]) if entry and entry["present"] else None
    result = v1_probes.vaultwarden_admin_token(text, plain)
    s.data["vaultwarden_admin_token"] = result
    s.lines.append(f"vaultwarden ADMIN_TOKEN: {result} (live .env against the token to import)")
    if result == v1_probes.MISMATCH:
        ctx.blocker(6, "vaultwarden_admin_token", "Vaultwarden's live ADMIN_TOKEN does not match the token v1 state holds",
                    "the live hash was set outside v1 state: put the matching token into v1 state, or clear "
                    "ADMIN_TOKEN in Vaultwarden's live .env, then re-run the dry-run")  # fmt: skip
    elif result == v1_probes.PLAINTEXT:
        s.warnings.append("vaultwarden ADMIN_TOKEN is plaintext in the live .env; the migration stores a hash")


def _compose_files(d: Path) -> list[Path]:
    try:
        return sorted({f for g in _COMPOSE_GLOBS for f in d.glob(g) if f.is_file() and not f.is_symlink()})
    except OSError:
        return []


def _run_dir_labels(ctx: _Ctx, s: Section, project: list[dict[str, Any]]) -> set[str]:
    """Flag v1 containers whose ``config_files`` label names a Stackhull snapshot copy (WP-130); return the originals found.

    A rollback before WP-130 recreated v1 from ``<state>/migration/<run>/v1/compose/``. The snapshot maps such a
    label back to v1's own file (a warning); with no original left, the apply could not restore the container
    (a blocker).
    """
    rows, found = [], set()
    for r in project:
        lab = _labels(r)
        wdir = lab.get(_WDIR_LABEL)
        for f in str(lab.get(_FILES_LABEL) or "").split(","):
            if not f or run_copy(src := compose_source(wdir, f)) is None:
                continue
            orig = original_compose(src, wdir, lab.get("com.docker.compose.service"))
            rows.append({"container": r["name"], "label": src.as_posix(), "original": orig.as_posix() if orig else None})
            if orig is not None:
                found.add(_posix(orig))
                s.warnings.append(f"{r['name']}: its compose label names a Stackhull snapshot copy "
                                  f"({'/'.join(src.parts[-4:])}); the snapshot and the rollback use v1's {orig.as_posix()}")
            else:
                ctx.blocker(9, "v1_compose_in_run_dir", f"{r['name']}: its compose label names a Stackhull "
                            f"snapshot copy ({'/'.join(src.parts[-4:])}) and no v1 compose file defines its service",
                            f"put its compose file back in {wdir or 'its v1 working dir'}, recreate it from there, "
                            "then re-run the dry-run")  # fmt: skip
    s.data["labels_in_run_dir"] = rows
    return found


def _live_layout(ctx: _Ctx, s: Section) -> None:
    """Unmanaged compose leftovers, v1 projects outside ``install_root`` and case-folded config dirs."""
    paths = (ctx.snap.values.get("site") or {}).get("paths") or {}
    install_root = paths.get("install_root")
    project = [r for r in ctx.rows if _labels(r).get(_PROJECT_LABEL) == V1_PROJECT]
    wdirs = sorted({w for r in project if (w := _labels(r).get(_WDIR_LABEL))})
    used = {_posix(Path(w, f)) for r in project if (w := _labels(r).get(_WDIR_LABEL) or "")
            for f in str(_labels(r).get(_FILES_LABEL) or "").split(",") if f}  # fmt: skip
    used |= _run_dir_labels(ctx, s, project)
    dirs: dict[str, Path] = {}
    for base in [*wdirs, *(b for b in [install_root, *(str(Path(w).parent) for w in wdirs)] if b)]:
        p = Path(base)
        subs = [p] if base in wdirs else []
        try:
            subs += [c for c in p.iterdir() if c.is_dir() and not c.is_symlink()] if p.is_dir() else []
        except OSError:
            pass
        for d in subs:
            dirs.setdefault(_posix(d), d)
    leftovers = sorted({_posix(f) for d in dirs.values() for f in _compose_files(d)} - used)
    s.data["unmanaged_leftovers"] = leftovers
    if leftovers:
        s.lines.append("unmanaged compose files no container uses (never adopted, snapshotted, started or "
                       f"deleted): {', '.join(leftovers)}")  # fmt: skip
    outside = sorted(r["name"] for r in project if install_root and not _inside(_labels(r).get(_WDIR_LABEL) or "/", install_root))
    s.data["outside_install_root"] = outside
    for name in outside:
        ctx.blocker(9, "v1_outside_install_root", f"{name} belongs to the v1 project but its compose dir is outside install_root",
                    "move it under install_root or out of the cognitivesystems project, then re-run the dry-run")  # fmt: skip
    root = Path(ctx.config_root) if ctx.config_root else None
    try:
        names = [d.name for d in root.iterdir() if d.is_dir()] if root and root.is_dir() else []
    except OSError:
        names = []
    folded = []
    for app in sorted({r["app"] for r in ctx.rows if r["kind"] == "app" and r["app"]}):
        m = ctx.manifest(app)
        clash = sorted(n for n in names if m and n != m.name and n.casefold() == m.name.casefold())
        if m and clash and m.name not in names:
            folded.append({"app": app, "new": m.name, "existing": clash})
            s.warnings.append(f"{app}: the new config dir {m.name} differs only in case from the existing {', '.join(clash)}")
    s.data["case_fold"] = folded


def _s10(ctx: _Ctx, s: Section, plan: Plan) -> None:
    wrong: dict[str, int] = {}
    owners = {r["root"]: r for r in ctx.owners()}
    total = EDGE_SWAP_S
    rows = []
    for app in plan.order:
        wrong[app] = sum(owners.get(os.path.realpath(d), {}).get("wrong", 0) for d in ctx.app_dirs().get(app, []))
        man = ctx.manifest(app)
        health = man.health.timeout if man else DEFAULT_HEALTH_S
        chown = -(-wrong[app] // CHOWN_ENTRIES_PER_S)
        rows.append({"app": app, "stop_s": STOP_S, "chown_s": chown, "health_timeout_s": health,
                     "assumed_health": man is None})  # fmt: skip
        total += STOP_S + chown + health
        s.lines.append(f"{app}: stop {STOP_S}s + chown {chown}s + start/health up to {health}s (estimate)")
    s.lines.append(f"edge swap: about {EDGE_SWAP_S}s (estimate)")
    s.lines.append(f"total at most about {total}s, run one app at a time (estimate)")
    snap, (pre, fin), _ = ctx.space()
    prep, fin_s = -(-(snap + pre) // ARCHIVE_BYTES_PER_S), -(-fin // ARCHIVE_BYTES_PER_S)
    s.lines.append(f"before that, step 0's pinned backup and v1 snapshot: about {prep}s while v1 still runs (estimate)")
    s.lines.append(f"finalize's pinned backup: about {fin_s}s (estimate)")
    s.data.update(apps=rows, edge_swap_s=EDGE_SWAP_S, total_s=total, estimate=True, prep_s=prep, finalize_backup_s=fin_s)


# ---------------------------------------------------------------- the run


def _run(ctx: _Ctx, n: int, fn: Callable[..., None], *args: Any) -> Section:
    s = Section(n, SECTION_NAMES[n - 1])
    try:
        fn(ctx, s, *args)
    except Exception as exc:  # the report is still produced
        s.status, s.error = "error", type(exc).__name__
    else:
        has_blocker = any(b["section"] == n for b in ctx.blockers)
        s.status = "fail" if has_blocker else ("warn" if s.warnings else "ok")
    log.debug("dry-run section %d %s: %s", n, s.name, s.status)
    return s


def plan_hash(plan: Plan) -> str:
    """Return the sha256 of the canonical plan JSON."""
    return hashlib.sha256(json.dumps(asdict(plan), sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def run_dry_run(
    state_path: str | Path, docker: ReadOnlyDocker, env: HostEnv, registry: Registry, *,
    state_dir: Path, manager_port: int = 8800, probes: Probes | None = None,
    mount_answers: dict[str, Any] | None = None, edge: EdgeSettings | None = None,
    backup_target: str | Path | None = None, include_manager_db: bool = True,
    cs_hosts: dict[str, str] | None = None, certs: CertsSettings | None = None,
) -> DryRunReport:  # fmt: skip
    """Build the dry-run report; unreadable v1 state raises ``ValueError``; ``mount_answers``: WP-70.

    ``edge`` is the manager's edge settings (the ports step 6 binds); the defaults without one.
    ``backup_target`` and ``include_manager_db`` are the backup settings the pinned sets use (WP-129);
    without them, ``<state_dir>/backups`` and the database included. ``cs_hosts`` is ``{label: app_id}``
    for the hosts the apps Stackhull already runs serve (WP-187: a v1 file route on one is not imported).
    ``certs`` is the manager's certs settings (WP-189: a key already set is shown as kept); the defaults without one.
    """
    probes = probes or Probes()
    snap = read_v1(state_path, env)
    with dryrun_tempdir() as tmp:
        return _collect(snap, docker, env, registry, probes, state_dir, manager_port, tmp, mount_answers, edge,
                        Path(backup_target) if backup_target else None, include_manager_db, cs_hosts,
                        certs)  # fmt: skip


def _collect(snap: V1Snapshot, docker: ReadOnlyDocker, env: HostEnv, registry: Registry, probes: Probes,
             state_dir: Path, manager_port: int, tmp: Path, answers: dict[str, Any] | None,
             edge: EdgeSettings | None = None, backup_target: Path | None = None,
             include_db: bool = True, cs_hosts: dict[str, str] | None = None,
             certs: CertsSettings | None = None) -> DryRunReport:  # fmt: skip
    ctx = _Ctx(snap, docker, env, registry, probes, state_dir, manager_port, tmp)
    ctx.cs_hosts = dict(cs_hosts or {})
    ctx.edge = edge or EdgeSettings()
    ctx.certs = certs or CertsSettings()
    ctx.backup_target, ctx.include_db = backup_target, include_db
    layout = ctx.cached("layout", lambda: install_layout(env))
    plan = ctx.plan = _build_plan(ctx, layout)
    done = {n: _run(ctx, n, fn) for n, fn in ((1, _s1), (2, _s2), (4, _s4), (8, _s8), (9, _s9))}
    done[3] = _run(ctx, 3, _s3_mounts, plan, answers)
    done[5], done[6], done[7] = (_run(ctx, 5, _s5, plan), _run(ctx, 6, _s6, plan), _run(ctx, 7, _s7, plan))
    done[10] = _run(ctx, 10, _s10, plan)
    sections = [done[n] for n in range(1, 11)]
    est, over, _ = ctx.estimate()
    return DryRunReport(
        id=str(uuid.uuid4()), generated_at=probes.now().isoformat(), v1_version=plan.v1_version,
        plan=plan, plan_hash=plan_hash(plan), snapshot_estimate_bytes=est,
        snapshot_estimate_overestimate=over,
        blockers=sorted(ctx.blockers, key=lambda b: (b["section"], b["code"])),
        reminders=[{"code": f"operator_precondition_{i}", "section": 10, "message": m}
                   for i, m in enumerate(OPERATOR_PRECONDITION, 1)],
        sections=sections,
    )  # fmt: skip


def render_text(report: dict[str, Any]) -> list[str]:
    """Render the report dict as text: blockers first, then the sections, then the reminders."""
    out = [f"Migration dry-run {report['id']} (v1 {report['v1_version'] or 'version unknown'})",
           f"stored: true (report id {report['id']})" if report.get("stored") else f"stored: false ({STORED_HINT})",
           ""]  # fmt: skip
    out.append(f"Blockers ({len(report['blockers'])})" + (":" if report["blockers"] else ": none"))
    for b in report["blockers"]:
        out += [f"  [{b['code']}] (section {b['section']}) {b['message']}", f"      hint: {b['hint']}"]
    for sec in report["sections"]:
        tail = f" (deferred to {sec['deferred_to']})" if sec["deferred_to"] else ""
        out += ["", f"{sec['n']}. {sec['name']}: {sec['status']}{tail}"]
        if sec["error"]:
            out.append(f"  collector failed: {sec['error']}")
        out += [f"  {ln}" for ln in sec["lines"]] + [f"  warn: {w}" for w in sec["warnings"]]
    out += ["", "Reminders (the dry-run cannot check these; do them before the apply):"]
    out += [f"  {i}. {r['message']}" for i, r in enumerate(report["reminders"], 1)]
    kind = "overestimate" if report["snapshot_estimate_overestimate"] else "estimate"
    out += ["", f"snapshot {kind}: {report['snapshot_estimate_bytes']} bytes", f"plan_hash: {report['plan_hash']}"]
    return out
