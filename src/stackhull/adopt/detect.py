"""Detect a predecessor install and decide whether it can be adopted.

Every check here is read-only. A problem becomes a blocker line naming both the fact and the
remedy; the plan prints them and refuses (exit 2) while any remain.
"""

from __future__ import annotations

import os
import sqlite3
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any

from stackhull.core.paths import DEFAULT_CONFIG, DEFAULT_STATE_DIR
from stackhull.core.unit import EXEC_PATH, UNIT_PATH

# 1.9.1 is the baseline the carve-out's migrations and labels were cut from.
VERSION_FLOOR = (1, 9, 1)
VERSION_FLOOR_TEXT = ".".join(map(str, VERSION_FLOOR))


@dataclass(frozen=True)
class Layout:
    """Every path the adoption touches (tests pass a temp tree)."""

    unit_name: str = "cognitivesystems.service"
    unit: Path = Path("/etc/systemd/system/cognitivesystems.service")
    etc: Path = Path("/etc/cognitivesystems")
    config_path: Path = Path("/etc/cognitivesystems/cs.toml")
    state: Path = Path("/var/lib/cognitivesystems")
    opt: Path = Path("/opt/cognitivesystems")
    exec_path: Path = Path("/opt/cognitivesystems/current/bin/cs")
    bin_cs: Path = Path("/usr/local/bin/cs")
    alias: Path = Path("/usr/local/bin/cognitivesystems")
    # The destination (written by the preparatory ``install.sh --no-start``).
    target_etc: Path = DEFAULT_CONFIG.parent
    target_config_path: Path = DEFAULT_CONFIG
    target_state: Path = DEFAULT_STATE_DIR
    target_unit: Path = UNIT_PATH
    target_exec: Path = Path(EXEC_PATH)
    systemd_dir: Path = Path("/run/systemd/system")
    var_lib: Path = Path("/var/lib")  # the state dir must be under it; tests point it at a temp tree


@dataclass(frozen=True)
class Install:
    """The facts about the predecessor install that the plan and the apply rely on."""

    version: str
    port: int
    state: Path
    config_text: str
    schema: int | None
    apps: tuple[str, ...]
    state_bytes: int
    etc_bytes: int


@dataclass(frozen=True)
class Probe:
    """The detection result: the install (when one was found) and every blocker."""

    layout: Layout
    install: Install | None
    blockers: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """True when detection found an adoptable install and nothing blocks."""
        return self.install is not None and not self.blockers


def _version(text: str) -> tuple[int, ...] | None:
    try:
        return tuple(int(part) for part in text.split("."))
    except ValueError:
        return None


def _installed_version(opt: Path) -> str | None:
    """Read ``Version:`` from the newest ``cognitivesystems-*.dist-info/METADATA`` under ``opt``."""
    pattern = "venv-*/lib/python*/site-packages/cognitivesystems-*.dist-info/METADATA"
    for meta in sorted(opt.glob(pattern)):
        try:
            for line in meta.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Version:"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            continue
    return None


def _unit_exec_start(unit: Path) -> str | None:
    """Return the ``ExecStart=`` program of the installed unit, or ``None``."""
    try:
        lines = unit.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("ExecStart="):
            return stripped.split("=", 1)[1].strip().split()[0] if stripped.split("=", 1)[1].strip() else ""
    return None


def _tree_bytes(root: Path) -> int:
    """Sum the regular files under ``root`` (symlinks count as their target only once)."""
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                continue
    return total


def read_db(db_path: Path) -> tuple[int | None, tuple[str, ...]]:
    """Read the schema version and installed app ids from ``cs.db`` read-only.

    The service may still be running during a dry run; ``mode=ro`` never writes. The schema
    table is absent on a database created before the table existed, which reads as version 0.
    """
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        conn.execute("PRAGMA query_only=1")
        try:
            row = conn.execute("SELECT max(version) FROM schema_version").fetchone()
            schema = int(row[0]) if row and row[0] is not None else 0
        except sqlite3.Error:
            schema = 0
        apps = tuple(r[0] for r in conn.execute("SELECT id FROM apps WHERE installed = 1 ORDER BY id"))
    finally:
        conn.close()
    return schema, apps


def probe(layout: Layout = Layout(), *, docker: Any = None) -> Probe:  # (seam)
    """Inspect the host; never writes. ``docker`` is accepted for symmetry with apply and unused."""
    blockers: list[str] = []
    install: Install | None = None

    if not layout.systemd_dir.is_dir():
        blockers.append(
            f"systemd is not running on this host ({layout.systemd_dir} is missing); "
            "the adoption needs systemctl to stop and start the services"
        )
    if not layout.unit.is_file():
        blockers.append(
            f"no predecessor unit at {layout.unit}; this host does not run the predecessor "
            "(nothing to adopt)"
        )
    exec_start = _unit_exec_start(layout.unit)
    if exec_start is not None and exec_start != str(layout.exec_path):
        blockers.append(
            f"{layout.unit} starts {exec_start}, not {layout.exec_path}; this is not the "
            "cognitivesystems 1.x layout and the adoption will not guess"
        )

    toml_text = ""
    port = 8800
    state = layout.state
    try:
        toml_text = layout.config_path.read_text(encoding="utf-8")
        data = tomllib.loads(toml_text)
        value = data.get("port", port)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            blockers.append(f"{layout.config_path}: port must be an integer from 1 to 65535")
        else:
            port = value
        if "state_dir" in data:
            configured = data["state_dir"]
            if not isinstance(configured, str) or not PurePath(configured).is_absolute():
                blockers.append(f"{layout.config_path}: state_dir must be an absolute path")
            else:
                state = Path(configured)
    except FileNotFoundError:
        blockers.append(f"no {layout.config_path}; this host does not run the predecessor")
    except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as exc:
        blockers.append(f"cannot read {layout.config_path}: {type(exc).__name__}")

    if isinstance(state, Path) and not state.is_relative_to(layout.var_lib):
        blockers.append(
            f"the state dir {state} is outside {layout.var_lib}; the adoption renames it in place, "
            "which requires one filesystem — move it under /var/lib or adopt manually"
        )

    db = state / "cs.db"
    if not db.is_file():
        if (state / "state.json").is_file():
            blockers.append(
                f"{state} holds a v1 install (state.json, no cs.db); run `cs migrate` instead — "
                "this verb only moves cognitivesystems 1.x"
            )
        else:
            blockers.append(f"no {db}; the state dir does not hold a cognitivesystems 1.x database")

    version = _installed_version(layout.opt)
    if version is None:
        blockers.append(
            f"cannot read the installed version under {layout.opt} "
            "(expected venv-*/lib/python*/site-packages/cognitivesystems-*.dist-info/METADATA)"
        )
    else:
        have = _version(version)
        if have is None or have < VERSION_FLOOR:
            blockers.append(
                f"the installed cognitivesystems is {version}; the adoption supports "
                f"{VERSION_FLOOR_TEXT} and newer — upgrade the predecessor first"
            )

    schema: int | None = None
    apps: tuple[str, ...] = ()
    if db.is_file():
        try:
            schema, apps = read_db(db)
        except sqlite3.Error as exc:
            blockers.append(f"cannot read {db} ({type(exc).__name__}); stop the predecessor service and retry")

    if not layout.target_exec.is_file():
        blockers.append(f"no {layout.target_exec}; install StackHull first with `install.sh --no-start`")

    if not blockers:
        install = Install(
            version=version or "0",
            port=port,
            state=state,
            config_text=toml_text,
            schema=schema,
            apps=apps,
            state_bytes=_tree_bytes(state),
            etc_bytes=_tree_bytes(layout.etc),
        )
    return Probe(layout=layout, install=install, blockers=tuple(blockers))
