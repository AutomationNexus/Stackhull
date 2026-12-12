"""The checks behind ``cs selftest``.

Run by a freshly built venv before the swap and by ``install.sh`` on a re-run: every module
imports, every bundled manifest loads, the migrations apply to a copy of ``cs.db`` and the
settings load. The live database is only ever read, through the SQLite backup API.
"""

from __future__ import annotations

import importlib
import pkgutil
import sqlite3
import tempfile
from collections.abc import Callable
from pathlib import Path

import stackhull
from stackhull.core import naming
from stackhull.core.db import Database
from stackhull.core.paths import StatePaths
from stackhull.core.runtime import load_bootstrap_config
from stackhull.core.settings import SettingsStore

Check = tuple[str, bool, str]  # (name, passed, detail)


def copy_db(source: Path, target: Path) -> None:
    """Copy ``source`` to ``target`` with the SQLite backup API (consistent, WAL included)."""
    src = sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _imports() -> str:
    names = [m.name for m in pkgutil.walk_packages(stackhull.__path__, "stackhull.")
             if not m.name.endswith(".__main__")]  # fmt: skip
    for name in names:
        importlib.import_module(name)
    return f"{len(names)} modules"


def _manifests() -> str:
    from stackhull.apps.registry import Registry

    return f"{len(Registry.load().all())} bundled manifests"


def _database(db_copy: Path | None, state_dir: Path | None) -> str:
    """Migrate a copy of the database and load the settings from it; skip when there is no database."""
    source = StatePaths(state_dir or load_bootstrap_config().state_dir).db  # also proves cs.toml loads
    with tempfile.TemporaryDirectory(prefix="cs-selftest-") as tmp:
        copy = db_copy
        if copy is None:
            if not source.is_file():
                return "skipped, no database yet"
            copy = Path(tmp) / naming.DB_FILE
            copy_db(source, copy)
        db = Database(copy)
        try:
            applied = db.migrate()
            SettingsStore(db).load()
        finally:
            db.close()
    return f"{len(applied)} migration(s) applied to a copy; settings load"


def run(db_copy: Path | None = None, *, state_dir: Path | None = None) -> list[Check]:
    """Run every check and return ``(name, passed, detail)`` rows; a check never stops the others.

    ``db_copy`` is a disposable copy the caller made (migrated in place). Without it the live
    ``cs.db`` is copied here, or the check is skipped when it does not exist.
    """
    steps: list[tuple[str, Callable[[], str]]] = [
        ("imports", _imports), ("manifests", _manifests),
        ("database", lambda: _database(db_copy, state_dir)),
    ]  # fmt: skip
    rows: list[Check] = []
    for name, fn in steps:
        try:
            rows.append((name, True, fn()))
        except Exception as exc:
            rows.append((name, False, f"{type(exc).__name__}: {str(exc)[:200]}"))
    return rows
