"""The one argv builder for the hash-checked dependency install (reused by self-update).

``install.sh`` runs ``python -m stackhull.updates.install_argv`` inside the new venv and
executes the printed arguments with ``uv``, so the flags live in this one place. Standard library
only: it must import before any dependency is installed.
"""

from __future__ import annotations

import argparse
from pathlib import Path

LOCK = Path(__file__).with_name("requirements.lock")


def check_lock(lock: Path = LOCK) -> None:
    """Raise ``ValueError`` when a requirement in ``lock`` has no ``--hash``: uv never sees such a lock."""
    text = lock.read_text(encoding="utf-8").replace("\\\n", " ")
    entries = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not entries:
        raise ValueError(f"{lock.name} lists no requirements")
    for entry in entries:
        if entry.startswith("-"):  # an index or find-links line would redirect the install
            raise ValueError(f"{lock.name}: option line {entry.split()[0]}")
        if "--hash=sha256:" not in entry:
            raise ValueError(f"{lock.name}: {entry.split()[0]} has no --hash")


def lock_install_argv(
    python: str, lock: Path = LOCK, *, offline: bool = False, find_links: str | None = None
) -> list[str]:
    """Return the ``uv`` arguments that install ``lock`` into ``python``: hashes required, no index flag."""
    check_lock(lock)
    argv = ["pip", "install", "--python", python, "--no-config", "--require-hashes", "--no-deps"]
    if offline:
        argv += ["--offline", *(["--find-links", find_links] if find_links else [])]
    return [*argv, "-r", str(lock)]


def main(argv: list[str] | None = None) -> int:
    """Print one argument per line."""
    p = argparse.ArgumentParser()
    p.add_argument("--python", required=True)
    p.add_argument("--offline", action="store_true")
    p.add_argument("--find-links")
    a = p.parse_args(argv)
    print("\n".join(lock_install_argv(a.python, offline=a.offline, find_links=a.find_links)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
