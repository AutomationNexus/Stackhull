"""Restore drill (``backup.verify``): read every archive of a set back and check it end to end.

A backup that was never read back is only a guess. The drill checks each archive's size and sha256
against ``index.json``, then streams the archive through ``tarfile`` — every member header and every
data block — without extracting anything, so it needs no free space and touches nothing live. The
outcome is recorded as one ``backup.verify`` activity row (a job row carries no result payload) and
the job fails when any archive does not verify. An encrypted set needs the key that made it; an
operator's recovery key goes through process memory, never the jobs table (as in ``restore``).
"""

from __future__ import annotations

import logging
import tarfile
import threading
from pathlib import Path
from typing import Any

from stackhull.backups import restore
from stackhull.core import activity
from stackhull.core.jobs import JobContext, register_kind

log = logging.getLogger(__name__)

KIND = "backup.verify"
CHUNK = 1 << 20


class VerifyFailed(Exception):
    """At least one archive did not verify; the message is a count, the per-archive detail is the activity row."""


def _walk(path: Path, key: bytes | None) -> tuple[int, int]:
    """Read every member of ``path`` back; return (regular files, bytes). Any damage raises.

    Every member also goes through the same ``tarfile`` filter a restore uses, so a set that passes
    the drill can be restored: an absolute or outside-pointing link fails the drill here, naming
    the member, instead of surfacing as a refused restore when the set is needed.
    """
    files = total = 0
    with restore._source(path, key) as src, tarfile.open(fileobj=src, mode="r|gz") as tf:
        for m in tf:
            if restore._unsafe(m.name):
                raise restore.RestoreError(f"{path.name} holds an unsafe path; the archive is damaged")
            try:
                tarfile.data_filter(m, str(path.parent))
            except tarfile.FilterError as exc:
                raise restore.RestoreError(
                    f"{path.name} holds a member restore would refuse ({m.name!r}: "
                    f"{type(exc).__name__}); the set cannot be restored as it is") from None
            if not m.isreg():
                continue
            f = tf.extractfile(m)
            if f is None:
                raise restore.RestoreError(f"{path.name} holds a member tarfile cannot read")
            n = 0
            while chunk := f.read(CHUNK):
                n += len(chunk)
            if n != m.size:
                raise restore.RestoreError(f"{path.name} ends before member {m.name!r} is complete")
            files, total = files + 1, total + n
    return files, total


_KEYS: dict[int, bytes] = {}  # job id -> the recovery key an operator gave for that drill
_KEYS_LOCK = threading.Lock()


def _job(ctx: JobContext, p: dict[str, Any]) -> None:
    rt, set_id, actor = ctx.runtime, p["set"], p.get("actor", "operator")
    with _KEYS_LOCK:
        supplied = _KEYS.pop(ctx.job_id, None)  # in memory only, once; a restart loses it (key required)
    setdir = restore._set_dir(rt, set_id)
    idx = restore._index(setdir)
    key = restore._key_for(rt.paths.root, idx, supplied)
    results: list[dict[str, Any]] = []
    for entry in idx["files"]:
        if not isinstance(entry, dict):  # a corrupt entry cannot name a file; report it and read the rest
            results.append({"file": "?", "ok": False, "error": "the index entry is not an object"})
            continue
        name = str(entry.get("file") or "?")
        ctx.step(f"read {name}")
        try:
            path = restore._verify(setdir, entry)
            files, size = _walk(path, key)
        except restore.BAD_SET as exc:
            results.append({"file": name, "ok": False, "error": str(exc)})
        except Exception as exc:  # damage of any kind is the drill's answer, not a crash
            log.warning("backup.verify: %s failed with %s", name, type(exc).__name__)
            results.append({"file": name, "ok": False, "error": f"{type(exc).__name__} while reading"})
        else:
            ctx.log(f"{name}: ok, {files} file(s), {size} byte(s)")
            results.append({"file": name, "ok": True, "files": files, "bytes": size})
    ok = sum(1 for r in results if r["ok"])
    activity.record(rt.db, actor=actor, action="backup.verify", target=set_id,
                    detail={"ok": ok, "failed": len(results) - ok, "results": results})  # fmt: skip
    if ok != len(results):
        raise VerifyFailed(f"{len(results) - ok} of {len(results)} archive(s) did not verify")
    ctx.log(f"all {ok} archive(s) verified")


def verify(rt: Any, set_id: str, *, actor: str = "operator", recovery: bytes | None = None) -> int:
    """Queue ``backup.verify`` for a set and return the job id; the drill reads every archive back.

    An unknown set or an encrypted set without its key is refused here, before a job exists; a
    ``recovery`` key goes to the job through process memory and is not installed.
    """
    restore._key_for(rt.paths.root, restore._index(restore._set_dir(rt, set_id)), recovery)  # EncryptedSet refuses
    with _KEYS_LOCK:  # the job cannot read its key before it is stored
        job_id = rt.runner.submit(KIND, {"set": set_id, "actor": actor}, actor=actor)
        if recovery is not None:
            _KEYS[job_id] = recovery
    return job_id


register_kind(KIND, _job, locks=lambda params, rt: [])
