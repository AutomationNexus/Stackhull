"""P0 of the Stalwart generation upgrade (WP-215e): every Stalwart check that must hold before anything is touched.

Nothing here mutates: it reads settings, records and the filesystem, and asks the registry for three digests.
Every refusal carries the fix the operator applies before trying again. The checks every generation upgrade
shares (a v1 migration not finalized, the app not installed, the host on another generation) are the
framework's (``generation_upgrade.preflight``, WP-233a); ``recheck`` still runs the generation one under the locks.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import Refusal
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.stalwart.hooks import FALLBACK_SECRET
from stackhull.apps.stalwart_upgrade import APP
from stackhull.apps.stalwart_upgrade.steps import MACRO, MACRO_FIX, classify_macro
from stackhull.docker.images import HELPER_IMAGES, pin_parts
from stackhull.docker.registry_client import RegistryError
from stackhull.lifecycle import records
from stackhull.migrate import ledger  # noqa: F401  (kept: the tests reach the framework's seam through it)
from stackhull.render.compose import config_dir

PINS = ("stalwart-016", "stalwart-migrate", "stalwart-cli")
ARCHES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}  # all three images
DISK_FACTOR = 2.2  # the 0.16 work copy plus the 1.x store, next to the untouched 0.15 data
TAG_015 = re.compile(r"^v?0\.15\.")


__all__ = ["Refusal", "Report", "preflight", "recheck"]


@dataclass(frozen=True)
class Report:
    """The preflight result; ``ok`` only without refusals. ``data_dir`` is for the job, never shown (N9)."""

    refusals: list[Refusal]
    data_dir: str | None
    data_bytes: int
    free_bytes: int
    arch: str | None
    domain: str

    @property
    def ok(self) -> bool:
        """True when no check refused."""
        return not self.refusals

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON shape the API and the CLI show."""
        return {"ok": self.ok, "refusals": [asdict(r) for r in self.refusals],
                "data_bytes": self.data_bytes, "free_bytes": self.free_bytes, "arch": self.arch,
                "domain": self.domain}  # fmt: skip


def _machine() -> str:
    return platform.machine()


def _free(path: str) -> int:
    return shutil.disk_usage(path).free


def tree_size(path: str | Path) -> int:
    """Return the bytes of every regular file below ``path`` (symlinks are not followed)."""
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                st = os.lstat(os.path.join(root, name))
            except OSError:
                continue
            total += st.st_size if stat.S_ISREG(st.st_mode) else 0
    return total


def main_tag(db: Any) -> str:
    """Return the tag of the active deployment's main container, or ``""``."""
    active = records.active_deployment(db, APP)
    ref = (active.image_refs.get("main") if active else None) or {}
    return str(ref.get("tag") or "") if isinstance(ref, dict) else ""


def data_dir(rt: Any) -> str | None:
    """Return the host directory mounted as ``/opt/stalwart`` by generation 0 (config plus data)."""
    app = records.get_app(rt.db, APP)
    m = rt.registry.get(APP)
    return config_dir(m, rt.settings.paths.config_root, app.options if app else {})


def mail_domain(rt: Any) -> str:
    """Return the configured mail domain (the edge domain), normalised, or ``""``."""
    return (rt.settings.edge.domain or "").strip().lower().rstrip(".")


def _registry(rt: Any) -> list[Refusal]:
    out: list[Refusal] = []
    for name in PINS:
        if name not in HELPER_IMAGES:
            continue  # reported as pin_missing
        repo, tag, digest = pin_parts(name)
        try:
            got = rt.images.resolve(repo, tag).digest
        except RegistryError as exc:
            out.append(Refusal("registry", f"{repo}:{tag} cannot be reached ({exc.error_class})",
                               "let the host reach the registry (or wait out a rate limit) and try again"))  # fmt: skip
            continue
        if got != digest:
            out.append(Refusal("registry", f"{repo}:{tag} now resolves to {got}, not the pinned {digest}",
                               "the upstream tag moved: update Stackhull for a re-checked pin"))  # fmt: skip
    return out


def tag_refusals(rt: Any) -> list[Refusal]:
    """Return the ``tag`` refusal when the active deployment does not run 0.15.x."""
    out: list[Refusal] = []
    tag = main_tag(rt.db)
    if not TAG_015.match(tag):
        out.append(Refusal("tag", f"Stalwart runs {tag or 'an unknown tag'}, not 0.15.x",
                           "update Stalwart to 0.15.5 first"))  # fmt: skip
    return out


def recheck(rt: Any) -> list[Refusal]:
    """Return the generation (the framework's) and tag refusals; the job runs this under its locks (S6)."""
    return [*gpf.generation_refusals(rt, APP, su.FROM_GENERATION), *tag_refusals(rt)]


# keys the 0.15 hook writes with a macro on purpose; the convert skips ``authentication.fallback-admin.*``
CS_WRITTEN = {"authentication.fallback-admin.secret": FALLBACK_SECRET}


def macro_refusals(config: Path) -> list[Refusal]:
    """Return a ``stalwart_macro`` refusal for each 0.15 ``etc/config.toml`` macro the job's convert would refuse.

    Same rules as ``steps.guard_macros`` (one classifier). The file holds flat dotted keys; settings kept only in
    the 0.15 database are not visible here, so a ``%{cfg:...}%`` is flagged only when it points at itself.
    """
    try:
        lines = config.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    flat: dict[str, str] = {}
    section = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]") and "=" not in stripped:
            section = stripped.strip("[]").strip() + "."
            continue
        key, sep, val = line.partition("=")
        val = val.strip()
        if sep and not stripped.startswith("#"):
            flat[section + key.strip()] = val[1:-1] if len(val) > 1 and val[0] == val[-1] and val[0] in "\"'" else val
    why: set[str] = set()
    for key, val in flat.items():
        if CS_WRITTEN.get(key) == val:
            continue  # Stackhull's own key (the fallback-admin hash env macro): the convert never reads it
        for kind, arg in ((m.group(1), m.group(2).strip()) for m in MACRO.finditer(val)):
            if kind == "cfg":
                if arg == key or f"%{{cfg:{key}}}%" in flat.get(arg, ""):
                    why.add(f"%{{cfg:{arg}}}% is circular")
                continue
            verdict = classify_macro(kind, arg)
            if verdict not in ("ok", "skip"):
                why.add(verdict)
    return [Refusal("stalwart_macro", f"the 0.15 settings use a macro the upgrade refuses: {w}", MACRO_FIX)
            for w in sorted(why)]


def preflight(rt: Any) -> Report:
    """Run every P0 check and return the report (no mutation)."""
    s, refusals = rt.settings, []
    app = records.get_app(rt.db, APP)  # not installed, a v1 migration, the generation: the framework's checks
    if app is not None and app.installed:
        refusals.extend(tag_refusals(rt))
    machine = _machine()
    arch = ARCHES.get(machine.lower())
    if arch is None:
        refusals.append(Refusal("arch", f"no published 0.16/migrate/cli images for {machine}",
                                "run the upgrade on an amd64 or arm64 host"))  # fmt: skip
    path, size, free = None, 0, 0
    try:
        path = data_dir(rt) if app is not None else None
    except Exception:  # a manifest problem is a refusal, not a crash
        path = None
    if path and Path(path).is_dir():
        # the work copy lives under the config root (S1) and g1 under the data dir: check the work dir's filesystem
        size, free = tree_size(path), _free(s.paths.config_root)
        if free < DISK_FACTOR * size:
            need = int(DISK_FACTOR * size)
            refusals.append(Refusal("disk", f"{free} bytes free under the config root; the upgrade needs {need}",
                                    f"free at least {need - free} more bytes on that filesystem"))  # fmt: skip
    elif app is not None and app.installed:
        refusals.append(Refusal("data_dir", "the Stalwart data directory is missing",
                                "redeploy Stalwart so its data directory exists"))  # fmt: skip
    if path and Path(path).is_dir():
        refusals.extend(macro_refusals(Path(path) / "etc" / "config.toml"))
    missing = [n for n in PINS if n not in HELPER_IMAGES]
    if missing:
        refusals.append(Refusal("pin_missing", f"helper pins missing: {', '.join(missing)}",
                                "reinstall Stackhull (the package is incomplete)"))  # fmt: skip
    refusals.extend(_registry(rt))
    why = su.check_download()  # the only egress besides the registry: in memory, nothing is written
    if why is not None:
        refusals.append(Refusal("script", f"the pinned migrate_v016.py (Stalwart v0.16.27) {why}",
                                "let the host reach raw.githubusercontent.com, or update Stackhull if "
                                "the pinned file changed upstream"))  # fmt: skip
    domain = mail_domain(rt)
    if not domain:
        refusals.append(Refusal("no_domain", "no mail domain is configured",
                                "set the edge domain first (the 1.x admin is cs-admin@<domain>)"))  # fmt: skip
    return Report(refusals, path, size, free, arch, domain)
