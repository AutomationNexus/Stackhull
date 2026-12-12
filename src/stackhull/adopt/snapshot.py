"""The pre-adoption snapshot: a consistent ``cs.db`` plus one tar of the state and etc dirs.

The service is stopped before this runs, so the copy is exact. ``manifest.json`` is written last
and marks the snapshot complete — a run resumed after a crash trusts the manifest, never a
half-written tar.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from stackhull.backups.archive import online_copy
from stackhull.core.atomic import atomic_write

# The state subdirectories worth preserving for a rollback; everything else (backups, snapshots,
# selfupdate, jobs) is excluded because it is large, regenerable, or both.
INCLUDE_DIRS = ("secrets", "docker-config", "stacks", "certs", "acme", "imports")
EXCLUDE_NOTE = "excluded: backups, snapshots, selfupdate, jobs"
MANIFEST = "manifest.json"


class SnapshotError(RuntimeError):
    """The snapshot could not be taken; the adoption must not continue."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def complete(run_dir: Path) -> bool:
    """Return True when ``run_dir/snapshot`` holds a finished snapshot."""
    snap = Path(run_dir) / "snapshot"
    try:
        manifest = json.loads((snap / MANIFEST).read_text("utf-8"))
    except (OSError, ValueError):
        return False
    for name in ("cs.db", "files.tar.gz"):
        entry = manifest.get(name) or {}
        path = snap / name
        if not path.is_file() or entry.get("sha256") != _sha256(path):
            return False
    return True


def create(run_dir: Path, *, state: Path, etc: Path) -> dict[str, str]:
    """Write ``cs.db``, ``files.tar.gz`` and the manifest under ``run_dir/snapshot``."""
    snap = Path(run_dir) / "snapshot"
    snap.mkdir(mode=0o700, parents=True, exist_ok=True)
    db_copy = snap / "cs.db"
    if not online_copy(str(Path(state) / "cs.db"), str(db_copy)):
        raise SnapshotError("could not copy cs.db consistently; stop the predecessor service and retry")
    db_copy.chmod(0o600)

    tar_path = snap / "files.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tar:
        for name in INCLUDE_DIRS:
            source = Path(state) / name
            if source.exists():
                tar.add(source, arcname=f"state/{name}", recursive=True)
        tar.add(etc, arcname="etc", recursive=True)
    tar_path.chmod(0o600)

    manifest = {
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "state": str(state),
        "etc": str(etc),
        "note": EXCLUDE_NOTE,
        "cs.db": {"sha256": _sha256(db_copy), "bytes": db_copy.stat().st_size},
        "files.tar.gz": {"sha256": _sha256(tar_path), "bytes": tar_path.stat().st_size},
    }
    atomic_write(snap / MANIFEST, json.dumps(manifest, indent=1, sort_keys=True).encode())
    return {"db_sha256": manifest["cs.db"]["sha256"], "files_sha256": manifest["files.tar.gz"]["sha256"]}


def restore_db(run_dir: Path, dest: Path) -> None:
    """Copy the snapshot database over ``dest`` (callers remove stale ``-wal``/``-shm`` first)."""
    shutil.copyfile(Path(run_dir) / "snapshot" / "cs.db", dest)
    Path(dest).chmod(0o600)


def restore_etc(run_dir: Path, dest: Path) -> None:
    """Extract the snapshot's ``etc/`` tree over ``dest`` (restores ``cs.toml`` exactly)."""
    with tempfile.TemporaryDirectory(dir=run_dir, prefix="restore-") as tmp:
        with tarfile.open(Path(run_dir) / "snapshot" / "files.tar.gz", "r:gz") as tar:
            if not any(m.name.rstrip("/") == "etc" for m in tar.getmembers()):
                raise SnapshotError("the snapshot holds no etc/ tree")
            tar.extractall(tmp, filter="data")
        shutil.copytree(Path(tmp) / "etc", dest, dirs_exist_ok=True, symlinks=True)
