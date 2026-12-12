"""The dev fixture apps dir: ``cs.toml [dev] fixture_apps_dir``.

Off by default. Read once at daemon start and by the in-process CLI commands; never part of the
settings model, the API or an installer. The chain is checked with ``lstat`` (no symlinks, root
owned, not group- or other-writable); a fixture app is validated by ``AppManifest`` and never
runs Python (``hooks.py`` is refused).
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stackhull.apps.manifest import AppManifest, ManifestError, parse_manifest
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check

SOURCE = "fixture"


@dataclass(frozen=True)
class FixtureState:
    """What the loader found. ``dir`` is ``None`` when the key is unset."""

    dir: str | None = None
    ids: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()  # each names the path it refused
    manifests: dict[str, AppManifest] = field(default_factory=dict)
    dirs: dict[str, Path] = field(default_factory=dict)


def _chain(path: Path, root_uid: int, top: Path | None) -> str | None:
    """Return why ``path`` or a parent is unsafe, or ``None``; ``top`` limits the walk (tests)."""
    parts = [path, *path.parents]
    if top is not None:
        parts = parts[: parts.index(top) + 1] if top in parts else parts
    for p in parts:
        try:
            st = os.lstat(p)
        except OSError:
            return f"{p} cannot be read"
        if stat.S_ISLNK(st.st_mode):
            return f"{p} is a symlink"
        if st.st_uid != root_uid:
            return f"{p} is not owned by root"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{p} is group- or other-writable"
    return None


def _tree(base: Path, root_uid: int) -> str | None:
    """Return why an entry inside ``base`` is unsafe (same rules as the chain), or ``None``."""
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for name in (*dirnames, *filenames):
            if why := _chain(Path(dirpath) / name, root_uid, Path(dirpath) / name):
                return why
    return None


def _app(sub: Path) -> tuple[AppManifest | None, str | None]:
    if (sub / "hooks.py").exists() or (sub / "hooks.py").is_symlink():
        return None, f"{sub}: hooks.py is not allowed in a fixture app"
    if (sub / "app.yml").is_symlink() or not (sub / "app.yml").is_file():
        return None, f"{sub}: app.yml is missing"
    try:
        m = parse_manifest((sub / "app.yml").read_text(encoding="utf-8"), f"{sub.name}/app.yml")
    except (ManifestError, OSError, UnicodeDecodeError) as exc:
        detail = "; ".join(exc.errors) if isinstance(exc, ManifestError) else type(exc).__name__
        return None, f"{sub}: {detail}"
    if m.id != sub.name:
        return None, f"{sub}: id {m.id!r} must equal its directory name"
    return m, None


def load_fixtures(
    config_path: Path | None, raw: dict[str, Any], bundled_ids: set[str], *, root_uid: int = 0,
    top: Path | None = None,
) -> FixtureState:  # fmt: skip
    """Validate the configured dir; unsafe means nothing loads and one problem names the path."""
    dev = raw.get("dev")
    value = dev.get("fixture_apps_dir") if isinstance(dev, dict) else None
    if value is None:
        return FixtureState()
    if not isinstance(value, str) or not os.path.isabs(value):
        return FixtureState(str(value), problems=("[dev] fixture_apps_dir must be an absolute path",))
    base = Path(value)
    for what in (config_path, base):
        why = _chain(what, root_uid, top) if what is not None else None
        if why:
            return FixtureState(value, problems=(f"{base}: refused, {why}",))
    if why := _tree(base, root_uid):  # an app dir, app.yml or files/ entry a non-root user could swap
        return FixtureState(value, problems=(f"{base}: refused, {why}",))
    manifests: dict[str, AppManifest] = {}
    problems: list[str] = []
    try:
        subs = sorted(p for p in base.iterdir() if p.is_dir() and not p.name.startswith((".", "_")))
    except OSError:
        return FixtureState(value, problems=(f"{base}: cannot be listed",))
    for sub in subs:
        m, why = _app(sub)
        if m is not None and m.id in bundled_ids:
            m, why = None, f"{sub}: id {sub.name!r} is a bundled app"
        if m is None:
            problems.append(why or f"{sub}: refused")
        else:
            manifests[m.id] = m
    return FixtureState(value, tuple(manifests), tuple(problems), manifests,
                        {i: base / i for i in manifests})  # fmt: skip


def apply_fixtures(registry: Registry, state: FixtureState) -> tuple[Registry, FixtureState]:
    """Add the fixture apps to ``registry``; an inconsistent set loads nothing and says why."""
    if not state.manifests:
        return registry, state
    try:
        return registry.with_fixtures(state.manifests, state.dirs), state
    except RegistryError as exc:
        why = f"{state.dir}: refused, {'; '.join(exc.errors)}"
        return registry, FixtureState(state.dir, problems=(*state.problems, why))


def check_fixture_apps(ctx: CheckContext) -> CheckResult | None:
    """No entry while the key is unset; ``warn`` while the key is set and loaded, ``fail`` naming the path when a check refused it."""
    state = ctx.fixtures
    if state is None or state.dir is None:
        return None
    data = {"dir": state.dir, "ids": list(state.ids), "problems": list(state.problems)}
    if state.problems:
        return CheckResult("dev.fixture_apps", "fail", f"fixture apps refused: {'; '.join(state.problems)}",
                           "Fix the path, or remove [dev] fixture_apps_dir from cs.toml.", data)
    return CheckResult("dev.fixture_apps", "warn",
                       f"dev fixture apps loaded from {state.dir}: {', '.join(state.ids) or 'none'}",
                       "Remove [dev] fixture_apps_dir from cs.toml on a production host.", data)


register_check("dev.fixture_apps", check_fixture_apps, order=70, phases=["doctor"])


def record_loaded(rt: Any) -> None:
    """Daemon start hook: one ``dev.fixture_apps_loaded`` activity row while fixture apps are loaded."""
    state = rt.fixtures
    if state.ids:
        activity.record(rt.db, actor="system", action="dev.fixture_apps_loaded", target=state.dir,
                        detail={"ids": list(state.ids)})  # fmt: skip
