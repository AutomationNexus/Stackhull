"""``cs uninstall``: remove the program, keep the operator's data unless a purge is typed.

In-process, no runtime and no daemon: it works with the service stopped. ``config_root`` and
``data_root`` are never deleted, and an adopted network is never removed.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.cli.commands._common import DECLINED
from stackhull.cli.output import say, warn
from stackhull.core import naming
from stackhull.core.db import Database
from stackhull.core.paths import DEFAULT_CONFIG, StatePaths
from stackhull.core.runtime import load_bootstrap_config
from stackhull.core.settings import PathsSettings, Settings, SettingsStore
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core import cli_link
from stackhull.core.unit import EXEC_PATH, UNIT_NAME, UNIT_PATH
from stackhull.docker.controller import DockerError, DockerUnavailable, ProjectName
from stackhull.lifecycle import records

PHRASES = {"state": "purge state", "apps": "purge apps"}
_DENY = {Path(p) for p in ("/", "/etc", "/var", "/var/lib", "/opt", "/usr", "/home", "/root", "/srv")}


class Stop(Exception):
    """A step failed or was refused; the message says why."""


@dataclass(frozen=True)
class Layout:
    """The paths uninstall touches (tests pass a temp tree)."""

    opt: Path = Path("/opt/stackhull")
    unit: Path = UNIT_PATH
    links: tuple[Path, ...] = (Path("/usr/local/bin/cs"), Path("/usr/local/bin/stackhull"))
    config_path: Path = DEFAULT_CONFIG


def _typed(a: Any, key: str, tty: bool, prompt: Callable[[str], str]) -> bool:
    """Return True when the phrase came by ``--confirm`` or was typed on a TTY; ``--yes`` never counts."""
    phrase = PHRASES[key]
    if phrase in (a.confirm or []):
        return True
    if not tty:
        return False
    try:
        return prompt(f'Type "{phrase}" to continue: ').strip() == phrase
    except EOFError:
        return False


def _read_state(state: Path) -> tuple[list[str], Settings | None]:
    """Return the installed app ids and the settings from ``cs.db`` (``None``: it was never created)."""
    paths = StatePaths(state)
    if not paths.db.is_file():
        return [], None
    db = Database(paths.db)
    try:
        return records.installed_apps(db), SettingsStore(db).load()
    finally:
        db.close()


def _rm(path: Path, protect: list[Path]) -> None:
    """Remove a file, link or tree; refuse a system directory and anything holding a protected root."""
    real = Path(os.path.realpath(path))
    if real in _DENY or any(real == p or real in p.parents for p in protect):
        raise Stop(f"refusing to remove {path}: it holds data the manager never deletes")
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _purge_apps(docker: Any, ids: list[str], state: Path, settings: Settings | None, out: list[str]) -> None:
    """``compose down --volumes`` for each managed project, then the network when the manager made it."""
    for app in ids:
        stack = state / "stacks" / app
        if not (stack / "compose.yml").is_file():
            out.append(f"cs-{app} has no compose file; its containers were left")
        elif docker.compose_down(ProjectName.for_app(app), stack, volumes=True).ok:
            out.append(f"cs-{app} down, its named volumes removed")
        else:
            raise Stop(f"compose down failed for cs-{app}")
    net = settings.network if settings else None
    if net is not None and not net.adopted and docker.network_inspect(net.name) is not None:
        docker.network_remove(net.name)
        out.append(f"network {net.name}")


def run(
    a: Any, *, tty: bool, make_docker: Callable[[], Any], layout: Layout = Layout(),
    systemd: Systemd | None = None, prompt: Callable[[str], str] = input,
) -> int:  # fmt: skip
    """``cs uninstall [--purge-state] [--purge-apps] [--confirm PHRASE] [--yes]``."""
    state, etc = load_bootstrap_config(layout.config_path).state_dir, layout.config_path.parent
    if a.purge_state:
        say(f"--purge-state removes {state} and {etc}: secrets, certificates and local backups live there.")
        say(f"Copy a backup off this host first ({naming.cmd('backup', 'run')}, with an external target).")
    for key, on in (("state", a.purge_state), ("apps", a.purge_apps)):
        if on and not _typed(a, key, tty, prompt):
            warn(f'--purge-{key} needs the typed phrase "{PHRASES[key]}" (--confirm "{PHRASES[key]}" when '
                 "not interactive); --yes does not satisfy it. Nothing was changed.")  # fmt: skip
            return DECLINED
    if not a.yes and not (tty and prompt("Remove StackHull (the program)? [y/N] ").strip().lower() in ("y", "yes")):
        warn("Aborted; pass --yes to confirm. Nothing was changed.")
        return DECLINED
    done: list[str] = []
    try:
        try:
            ids, settings = _read_state(state)
        except Exception as exc:  # an unreadable database
            if a.purge_apps:
                raise Stop(f"cannot read the manager database ({type(exc).__name__}); nothing was changed") from None
            ids, settings = [], None
        roots = settings.paths if settings else PathsSettings()
        protect = [Path(os.path.realpath(p)) for p in (roots.config_root, roots.data_root)]
        sysd = systemd or Systemd()
        had_unit = layout.unit.exists()
        if had_unit:
            if sysd.is_active(UNIT_NAME):
                sysd.stop(UNIT_NAME)
            sysd.disable(UNIT_NAME)
            done.append("service stopped and disabled")
        if a.purge_apps:
            _purge_apps(make_docker(), ids, state, settings, done)
        ours = [lk for lk in layout.links if lk.is_symlink() and os.readlink(lk) in (EXEC_PATH, *cli_link.TARGETS)]
        for path in (layout.unit, *ours):
            if path.exists() or path.is_symlink():
                path.unlink()
                done.append(str(path))
        if had_unit:
            sysd.daemon_reload()
        targets = [layout.opt, *((state, etc) if a.purge_state else ())]
        for path in targets:
            if path.exists():
                _rm(path, protect)
                done.append(str(path))
    except (Stop, SystemdError, DockerError, DockerUnavailable, OSError) as exc:
        warn(f"Stopped: {exc if isinstance(exc, Stop) else type(exc).__name__}. Run it again to continue.")
        say("Removed so far: " + (", ".join(done) or "nothing"))
        return 1
    say("Removed: " + (", ".join(done) or "nothing"))
    kept = [] if a.purge_state else [f"state {state}", f"config {etc}"]
    kept += [f"config_root {protect[0]}", f"data_root {protect[1]}"]
    say("Kept: " + ", ".join(kept + ([] if a.purge_apps else ["app containers and the Docker network"])))
    if not a.purge_apps:
        say("Warning: Traefik keeps running without the manager, so every sso-protected route now fails closed.")
        say(f"Run {naming.cmd('uninstall', '--purge-apps')} to take the apps down, or remove the apps first.")
    return 0
