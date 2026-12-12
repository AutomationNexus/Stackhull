"""The Stalwart generation upgrade: Stalwart 0.15.5 -> 0.16.27 (on a copy) -> 1.2.x.

``preflight`` refuses without mutating anything; ``steps`` holds the phases P1-P5 and the rollback; ``job`` runs
them and ``provider`` registers the hop (stalwart, 0 -> 1) with the ``app.generation_upgrade`` kind (the old
``stalwart.upgrade`` kind is retired; its job rows keep their kind string). The rows live in the shared
``app_generation_upgrades`` table (migration 2061, ``app_id='stalwart'``; the 2051 ``stalwart_upgrades`` rows were
copied there with their ids): phase, state, snapshot id, the recorded 0.15.5 image refs, counts (numbers only: no
account name or selector) and the operator's verdict line (redacted). No secret ever reaches the row.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import warnings
from pathlib import Path
from types import ModuleType
from typing import Any

from stackhull.apps.generation_upgrade import KIND as KIND
from stackhull.apps.generation_upgrade import state as _state
from stackhull.core.db import Database

RETIRED_KIND = "stalwart.upgrade"  # the old kind: no longer registered (operator decision)
PHRASE = "upgrade stalwart"
ROLLBACK_PHRASE = "roll back stalwart"
LABEL = "stalwart-upgrade"
APP = "stalwart"
FROM_GENERATION, TO_GENERATION = 0, 1
STATES = _state.STATES

# ``migrate_v016.py`` (AGPL-3.0) is not shipped in this MIT wheel: P1 downloads it from the pinned upstream commit
# (tag v0.16.27, resources/scripts/migrate_v016.py) into the 0700 work dir and checks the sha256 before loading it;
# the preflight downloads it into memory only, to prove the egress and the hash.
MIGRATE_V016_COMMIT = "aa47d8ef7bfba7200d3293198ac2592747b20e73"
MIGRATE_V016_SHA256 = "ebc7c2cc8b3d9378476523ee5fd76c39b1bc0e788a890ff17b507b03c0757458"
MIGRATE_V016_URL = (f"https://raw.githubusercontent.com/stalwartlabs/stalwart/{MIGRATE_V016_COMMIT}"
                    "/resources/scripts/migrate_v016.py")  # fmt: skip
MIGRATE_V016_NAME = "migrate_v016.py"
MIGRATE_V016_MAX = 2 * 1024 * 1024  # the pinned file is ~90 KiB
DOWNLOAD_TIMEOUT = 30.0


class VendoredMismatch(RuntimeError):
    """The downloaded ``migrate_v016.py`` is not the pinned upstream file (or cannot be fetched)."""


def sha_ok(data: bytes) -> bool:
    """Return True when ``data`` hashes to the pinned sha256."""
    return hashlib.sha256(data).hexdigest() == MIGRATE_V016_SHA256


def _download(url: str, timeout: float = DOWNLOAD_TIMEOUT) -> bytes:
    """Fetch ``url`` (the fixed https pin) with a size cap; the seam the tests replace."""
    import urllib.request

    if not url.startswith("https://"):
        raise VendoredMismatch("the migrate_v016.py URL must be https")
    req = urllib.request.Request(url, headers={"User-Agent": "stackhull"})  # noqa: S310 - fixed https URL
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 # nosec B310 - fixed https URL
        data = resp.read(MIGRATE_V016_MAX + 1)
    if len(data) > MIGRATE_V016_MAX:
        raise VendoredMismatch("migrate_v016.py is larger than expected")
    return data


def check_download() -> str | None:
    """Download the pinned script into memory; return ``None`` when it hashes right, else why not (preflight)."""
    try:
        data = _download(MIGRATE_V016_URL)
    except (OSError, ValueError, VendoredMismatch) as exc:
        return f"cannot be downloaded ({type(exc).__name__})"
    return None if sha_ok(data) else "does not match the pinned sha256"


def fetch_migrate_v016(dest_dir: Path) -> Path:
    """Download the pinned script into ``dest_dir`` (0600) after checking its sha256; return its path."""
    try:
        data = _download(MIGRATE_V016_URL)
    except (OSError, ValueError) as exc:
        raise VendoredMismatch(f"migrate_v016.py cannot be downloaded ({type(exc).__name__})") from None
    if not sha_ok(data):
        raise VendoredMismatch("the downloaded migrate_v016.py does not match the pinned sha256")
    path = Path(dest_dir) / MIGRATE_V016_NAME
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def load_migrate_v016(path: Path) -> ModuleType:
    """Import the downloaded script after re-checking its sha256; its import-time warning filters are undone."""
    data = path.read_bytes() if path.is_file() else b""
    if not sha_ok(data):
        raise VendoredMismatch(f"{path.name} does not match the pinned upstream sha256")
    spec = importlib.util.spec_from_file_location("cs_stalwart_migrate_v016", path)
    if spec is None:
        raise VendoredMismatch(f"{path.name} cannot be loaded")
    mod = importlib.util.module_from_spec(spec)
    # Compile exactly the bytes that were hashed: exec_module would re-read the file (a swap in between) or
    # reuse a __pycache__ pyc.
    code = compile(data, str(path), "exec")
    saved = warnings.filters[:]
    try:
        exec(code, mod.__dict__)  # noqa: S102  # nosec B102 - sha256-verified pinned upstream script
    finally:
        warnings.filters[:] = saved
    return mod


def counts(expect: dict[str, Any]) -> dict[str, int]:
    """Return the row's counts for a dump's expectations: how many accounts and DKIM selectors, never which."""
    return {k: len(expect.get(k) or ()) for k in ("accounts", "dkim")}


def create(db: Database, job_id: int | None) -> int:
    """Insert a ``running`` Stalwart row for ``job_id`` and return its id."""
    return _state.create(db, APP, FROM_GENERATION, TO_GENERATION, job_id)


def update(db: Database, row_id: int, *, phase: str | None = None, state: str | None = None,
           snapshot_id: str | None = None, counts: dict[str, Any] | None = None,
           images: dict[str, Any] | None = None, verdict: str | None = None) -> None:  # fmt: skip
    """Change the given columns of one row (``None`` leaves a column as it is); the verdict is redacted."""
    if get(db, row_id) is None:
        raise KeyError(row_id)
    _state.update(db, row_id, phase=phase, state=state, snapshot_id=snapshot_id, counts=counts, images=images,
                  verdict=verdict)  # fmt: skip


def get(db: Database, row_id: int) -> dict[str, Any] | None:
    """Return one Stalwart row as a dict (``counts`` and ``images`` decoded), or ``None``."""
    return _state.get(db, row_id, APP)


def latest(db: Database) -> dict[str, Any] | None:
    """Return the newest Stalwart 0 -> 1 row, or ``None`` before any run (a later hop's row is not this one)."""
    return _state.latest(db, APP, TO_GENERATION)
