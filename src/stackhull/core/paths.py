"""State directory resolution and the root-owned state tree."""

from __future__ import annotations

import logging
import os
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePath

from stackhull.core import naming

log = logging.getLogger(__name__)

ENV_VAR = naming.env("STATE_DIR")
NEXT_ENV_VAR = "HULL_STATE_DIR"  # read before ENV_VAR, so a unit can set the name later releases read
ENV_VARS = (NEXT_ENV_VAR, ENV_VAR)
DEFAULT_CONFIG = Path("/etc/stackhull") / naming.CONFIG_FILE
DEFAULT_STATE_DIR = Path("/var/lib/stackhull")
_SUBDIRS = ("secrets", "docker-config", "stacks", "jobs", "locks", "packs")
_WARNED: set[tuple[str | None, str | None]] = set()  # each differing pair is logged once per process


def _absolute(value: object, source: str) -> Path:
    if not isinstance(value, str) or not value or not PurePath(value).is_absolute():
        raise ValueError(f"state_dir from {source} must be an absolute path")
    return Path(value)


def state_dir(
    env: Mapping[str, str] | None = None, config_path: Path = DEFAULT_CONFIG
) -> Path:
    """Resolve the state dir: ``HULL_STATE_DIR``, ``CS_STATE_DIR``, then ``cs.toml``, then the default.

    Nothing is created here; a relative path is an error, never a guess. When both variables are set and differ,
    the first wins and one warning names both.
    """
    env = os.environ if env is None else env
    both = (env.get(NEXT_ENV_VAR), env.get(ENV_VAR))
    if all(both) and both[0] != both[1] and both not in _WARNED:
        _WARNED.add(both)
        log.warning("%s=%s and %s=%s differ; %s is used", NEXT_ENV_VAR, both[0], ENV_VAR, both[1], NEXT_ENV_VAR)
    for name in ENV_VARS:
        if env.get(name):
            return _absolute(env[name], name)
    try:
        data = tomllib.loads(Path(config_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    if "state_dir" in data:
        return _absolute(data["state_dir"], str(config_path))
    return DEFAULT_STATE_DIR


@dataclass(frozen=True)
class StatePaths:
    """Typed paths inside one state dir."""

    root: Path

    @property
    def db(self) -> Path:
        """The SQLite database file."""
        return self.root / naming.DB_FILE

    @property
    def secrets(self) -> Path:
        """One file per secret."""
        return self.root / "secrets"

    @property
    def docker_config(self) -> Path:
        """``DOCKER_CONFIG`` for pulls."""
        return self.root / "docker-config"

    @property
    def stacks(self) -> Path:
        """Rendered per-app stacks."""
        return self.root / "stacks"

    @property
    def jobs(self) -> Path:
        """Job logs and locks."""
        return self.root / "jobs"

    @property
    def locks(self) -> Path:
        """App/edge/network flock files."""
        return self.root / "locks"

    @property
    def packs(self) -> Path:
        """Operator-supplied app packs."""
        return self.root / "packs"

    @property
    def selfupdate(self) -> Path:
        """Self-update plans, results and pre-swap database backups (created on first use)."""
        return self.root / "selfupdate"


def ensure_dir(path: Path) -> Path:
    """Create ``path`` with exactly mode 0700, tightening an existing wider dir."""
    if not path.exists():
        os.mkdir(path, 0o700)
    elif os.name == "posix" and stat.S_IMODE(path.stat().st_mode) != 0o700:
        log.warning("tightening %s to 0700", path)
    os.chmod(path, 0o700)  # the umask can only narrow; chmod makes it exact
    return path


def ensure_state_tree(root: Path | None = None) -> StatePaths:
    """Create the state dir and its subdirectories (all 0700) and return the paths."""
    root = state_dir() if root is None else Path(root)
    root.parent.mkdir(parents=True, exist_ok=True)
    paths = StatePaths(ensure_dir(root))
    for name in _SUBDIRS:
        ensure_dir(root / name)
    return paths
