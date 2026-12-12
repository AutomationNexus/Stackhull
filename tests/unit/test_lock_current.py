"""The hash-pinned dependency lock covers every runtime dependency."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from stackhull.updates.install_argv import LOCK, lock_install_argv

ROOT = Path(__file__).resolve().parents[2]


def _name(requirement: str) -> str:
    return re.sub(r"[-_.]+", "-", re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement).group(0)).lower()


def _entries() -> list[str]:
    """Each pinned requirement with its continuation lines, comments dropped."""
    text = LOCK.read_text(encoding="utf-8").replace("\\" + "\n", " ")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def test_every_runtime_dependency_is_locked():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    locked = {_name(e) for e in _entries()}
    assert {_name(d) for d in deps} <= locked


def test_every_lock_entry_is_pinned_and_hashed():
    entries = _entries()
    assert entries
    for entry in entries:
        assert re.match(r"[A-Za-z0-9._-]+(\[[^\]]*\])?==", entry), entry
        assert "--hash=sha256:" in entry, entry


def test_lock_header_records_the_generating_command():
    head = LOCK.read_text(encoding="utf-8")[:600]
    assert "uv pip compile pyproject.toml --generate-hashes --universal --python-version 3.12" in head


def test_install_argv_requires_hashes_and_ignores_config():
    argv = lock_install_argv("/venv/bin/python")
    assert {"--require-hashes", "--no-deps", "--no-config"} <= set(argv)
    assert "--index-url" not in argv and "-i" not in argv
    assert argv[-2:] == ["-r", str(LOCK)]
    off = lock_install_argv("/venv/bin/python", offline=True, find_links="/wheels")
    assert off[off.index("--offline") + 1 :][:2] == ["--find-links", "/wheels"]
