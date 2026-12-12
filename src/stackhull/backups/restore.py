"""Restore from a backup set (ARCH section 16): ``backup.restore`` for one app, and the manager.

An app restore is a job: verify the archive, extract it beside the live dir, carry over what the
archive never held (``snapshot.exclude``), stop the app, swap the dirs, start it and pass the health
gate; a failure swaps back. The manager restore is not a job (the job runner is part of the process
being restored, ADR-006): ``cs backup restore --manager`` runs in the CLI process with the unit stopped.
Archives are read only through ``archive._open_source``; an encrypted set (ADR-014) needs its key.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import subprocess  # nosec B404 - systemctl with a fixed argv
import tarfile
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.backups import archive, keys, run
from stackhull.core import activity, safecopy
from stackhull.core.db import Database, load_migrations
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.paths import StatePaths, state_dir
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import SettingsStore
from stackhull.lifecycle import drift, records
from stackhull.lifecycle.health import container_name
from stackhull.lifecycle.redeploy import (
    LifecycleError, reapply_hooks, refuse_pending_join, restart_app, start_app, stop_app,
)  # fmt: skip
from stackhull.links import reconcile

log = logging.getLogger(__name__)

KIND = "backup.restore"
LOG_TAIL = 200
RESTORE_DIRS = (".cs-restore-", ".cs-pre-restore-")
ENCRYPTED = ("this backup set is encrypted with a key this host does not have; restore the manager first "
             "(cs backup restore SET --manager --key-file PATH), which imports the recovery key")
WRONG_KEY = "that recovery key does not match this backup set"
Lchown = Callable[[str, int, int], None]


class RestoreError(Exception):
    """The restore was refused or failed; the message is short, path-light and holds no secret."""


class EncryptedSet(RestoreError):
    """The set is encrypted and no matching key is available (a conflict, not a missing set).

    ``wrong_key`` says a recovery key was given and did not match (the panel shows it differently).
    """

    def __init__(self, message: str, wrong_key: bool = False) -> None:
        super().__init__(message)
        self.wrong_key = wrong_key


BAD_SET = (RestoreError, archive.DecryptError)  # a refusal, or a key/tamper failure while reading


def sync_links(ctx: Any, app_id: str) -> None:
    """Re-sync the app's links in both directions (LINKS section 4 rule 10); never fails the restore."""
    try:
        reconcile.sync(ctx, {"app": app_id})
    except Exception as exc:  # the restore already succeeded; the next sync retries
        ctx.log(f"{app_id}: link sync failed ({type(exc).__name__}); the restore is not affected")


# -- finding and checking a set ---------------------------------------------------------------


def lchown_fn() -> Lchown | None:
    """Return ``os.lchown`` where the OS has it."""
    return getattr(os, "lchown", None)


def _set_dir(rt: Any, set_id: str, *, remember: bool = True) -> Path:
    if not run.SET_RE.match(set_id):
        raise RestoreError("unknown backup set")
    conn = rt.db.connection()
    row = conn.execute("SELECT path FROM backups WHERE id = ?", (set_id,)).fetchone()
    if row is None:
        run.reindex(rt)
        row = conn.execute("SELECT path FROM backups WHERE id = ?", (set_id,)).fetchone()
    d = Path(row["path"]) if row and row["path"] else None
    if d is None or d.name != set_id or d.is_symlink() or not d.is_dir():
        # the row's path is stale (the set was moved, or exported and unpacked on a new host): look for it
        # under the configured target, as `cs backup list` does, and remember the path that works
        try:
            entries = list(run._target(rt).iterdir())
        except (run._Fail, OSError):
            raise RestoreError("unknown backup set") from None
        alt = next((e for e in entries if e.name == set_id), None)  # picked from the listing, never joined
        if alt is None or alt.is_symlink() or not alt.is_dir() or not (alt / "index.json").is_file():
            raise RestoreError("unknown backup set")
        if remember:  # a preview or an export changes nothing, not even the row's path
            run._upsert(rt, set_id, path=str(alt))
        d = alt
    return d


def _key_for(state: Path, idx: dict[str, Any], supplied: bytes | None = None) -> bytes | None:
    """Return the key that opens this set (``None`` for a plain set): the recovery key given, else the live one."""
    kid = idx.get("key_id")
    if not (idx.get("encrypted") or kid):
        return None
    live: bytes | None
    try:
        live = keys.load(state)
    except ValueError:
        live = None
    for cand in (supplied, live):
        if cand is not None and keys.key_id(cand) == kid:
            return cand
    raise EncryptedSet(WRONG_KEY, True) if supplied is not None else EncryptedSet(ENCRYPTED)


def _entry(idx: dict[str, Any], name: str) -> dict[str, Any]:
    for f in idx["files"]:
        if isinstance(f, dict) and f.get("file") == name:
            return f
    raise RestoreError(f"{name} is not in this backup set")


def _verify(setdir: Path, entry: dict[str, Any]) -> Path:
    """Return the archive's path once its size and sha256 match the index; else refuse."""
    path = setdir / entry["file"]
    if path.is_symlink() or not path.is_file():
        raise RestoreError(f"{entry['file']} is missing from the backup set")
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
            n += len(chunk)
    if h.hexdigest() != entry.get("sha256") or n != entry.get("size"):
        raise RestoreError(f"{entry['file']} does not match its sha256 in index.json; refusing to restore")
    return path


def _index(setdir: Path) -> dict[str, Any]:
    """Return the set's index; a set copied under another name is refused with the name it must have.

    A set's directory name is its id (``index.json`` ``set_id``, the reindex and the typed confirmation
    rely on it), so a renamed copy is refused rather than accepted under a name its index does not carry.
    """
    idx = run._read_index(setdir)
    if idx is not None:
        return idx
    try:
        raw = json.loads((setdir / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = None
    sid = raw.get("set_id") if isinstance(raw, dict) else None
    if isinstance(sid, str) and run.SET_RE.match(sid) and sid != setdir.name and isinstance(raw.get("files"), list):
        raise RestoreError(f"this set's index.json names set {sid}, but its directory is {setdir.name!r}; "
                           f"rename the directory to {sid} (a set's directory name is its id)")  # fmt: skip
    raise RestoreError("this backup set has no valid index.json")


def _load(rt: Any, set_id: str, name: str, *, remember: bool = True) -> tuple[Path, dict[str, Any], dict[str, Any]]:
    setdir = _set_dir(rt, set_id, remember=remember)
    idx = _index(setdir)
    return setdir, idx, _entry(idx, name)


# -- extraction -------------------------------------------------------------------------------


def _unsafe(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return name.startswith(("/", "\\")) or ".." in parts or (len(name) > 1 and name[1] == ":")


def extract(path: Path, dest: Path, lchown: Lchown | None = None, *, only: set[str] | None = None,
             key: bytes | None = None) -> int:  # fmt: skip
    """Extract ``path`` into the new dir ``dest`` and re-apply the archived uid:gid, mode and mtime.

    Each member goes through ``tarfile.data_filter`` after a check for absolute and ``..`` names (the
    filter would only strip a leading slash). The filter drops ownership and group-write, so those are
    set again from the archive's own header, deepest entries first. ``only`` limits the top-level names;
    ``key`` opens an encrypted archive (a wrong key or a changed file raises ``DecryptError``).
    """
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    attrs: list[tuple[str, tarfile.TarInfo]] = []
    with _source(path, key) as src, tarfile.open(fileobj=src, mode="r|gz") as tf:
        for m in tf:
            if _unsafe(m.name):
                raise RestoreError("the archive holds an unsafe path; refusing to restore")
            if only is not None and m.name.split("/")[0] not in only:
                raise RestoreError("the archive holds an entry outside the expected list; refusing")
            try:
                safe = tarfile.data_filter(m, str(dest))
            except tarfile.FilterError as exc:
                raise RestoreError(f"the archive holds an unsafe member {m.name!r} "
                                   f"({type(exc).__name__}); refusing") from None  # fmt: skip
            tf.extract(safe, str(dest), set_attrs=False, filter=tarfile.fully_trusted_filter)
            attrs.append((os.path.join(str(dest), safe.name), m))
    for target, m in reversed(attrs):
        if not m.issym():
            with contextlib.suppress(OSError):
                os.chmod(target, m.mode & 0o777)
                os.utime(target, (m.mtime, m.mtime))
        if lchown:
            lchown(target, m.uid, m.gid)
    return len(attrs)


def _source(path: Path, key: bytes | None) -> Any:
    """Open an archive for reading; a bad key or a changed file surfaces as ``RestoreError``."""
    try:
        return archive._open_source(path, encrypt=key is not None, key=key)
    except archive.ArchiveError as exc:
        raise RestoreError(str(exc)) from None


def _uncompressed(path: Path, key: bytes | None = None) -> int:
    with _source(path, key) as src, tarfile.open(fileobj=src, mode="r|gz") as tf:
        return sum(m.size for m in tf if m.isreg())


def carried_paths(live: Path, excludes: list[str]) -> list[str]:
    """Return the top-most paths of the live dir that match an exclude glob (the archive never held them).

    A mount-point restore stages inside the live dir; its own ``.cs-restore-*`` and
    ``.cs-pre-restore-*`` dirs are never carried (a ``.*`` glob would copy the stage into itself).
    """
    rx = [archive.glob_re(g) for g in excludes]
    found: list[str] = []
    for root, dirs, files in os.walk(live):
        base = Path(root).relative_to(live).as_posix()
        if base == ".":
            dirs[:] = [n for n in dirs if not n.startswith(RESTORE_DIRS)]
            files = [n for n in files if not n.startswith(RESTORE_DIRS)]
        for name in sorted([*dirs, *files]):
            rel = name if base == "." else f"{base}/{name}"
            if archive._matches(rx, rel):
                found.append(rel)
                if name in dirs:
                    dirs.remove(name)
    return found


def carry_over(live: Path, stage: Path, rels: list[str], lchown: Lchown | None = None) -> None:
    """Copy the excluded live paths ``rels`` into the staged tree.

    The copy keeps modes, mtimes and xattrs but never a setuid/setgid/sticky bit (``core.safecopy``:
    the manager unit's ``RestrictSUIDSGID=yes`` fails such a chmod, WP-113); ``lchown`` then gives every copied entry, and every parent dir the
    copy had to create, the owner of its live counterpart. Without it a restore run as root
    left a carried ``cache/`` owned by root and the app could no longer write it (M3 gate run 2:
    an update rollback came back ``rollback_failed``).
    """
    for rel in rels:
        src, dst = live / rel, stage / rel
        if dst.exists() or dst.is_symlink():
            continue
        made = [p for p in reversed(Path(rel).parents) if p != Path(".") and not (stage / p).exists()]
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir() and not src.is_symlink():
            safecopy.copy_tree(src, dst)
        else:
            safecopy.copy_file(src, dst)
        if not lchown:
            continue
        owned = [*made, Path(rel)]
        if src.is_dir() and not src.is_symlink():
            for base, dirs, files in os.walk(src):
                owned += [(Path(base) / n).relative_to(live) for n in (*dirs, *files)]
        for p in owned:
            st = (live / p).lstat()
            lchown(str(stage / p), st.st_uid, st.st_gid)


# -- preview ----------------------------------------------------------------------------------


def _dependents(rt: Any, app_id: str) -> list[str]:
    """Installed apps whose containers mount this app's config dir (they need a real restart)."""
    return [a for a in records.installed_apps(rt.db) if app_id in rt.registry.get(a).mounts_from_apps()]


def check(rt: Any, set_id: str, app_id: str, supplied: bytes | None = None, *,
          remember: bool = True) -> tuple[Any, Path, dict[str, Any], dict[str, Any]]:
    """Refuse an unknown app, set or archive, or an encrypted set; reads only index.json (cheap)."""
    try:
        manifest = rt.registry.get(app_id)
    except ValueError:
        raise RestoreError(f"unknown app {app_id}") from None
    loaded = _load(rt, set_id, f"apps/{app_id}.tar.gz", remember=remember)
    _key_for(rt.paths.root, loaded[1], supplied)  # an encrypted set without its key is refused here
    return (manifest, *loaded)


def preview_app(rt: Any, set_id: str, app_id: str, *, recovery: bytes | None = None) -> dict[str, Any]:
    """Return what restoring ``app_id`` from the set would do; changes nothing and calls no Docker.

    ``recovery`` is a recovery key from the operator; it is only tried, never installed.
    """
    manifest, setdir, idx, entry = check(rt, set_id, app_id, recovery, remember=False)  # a preview changes nothing
    warnings: list[str] = []
    try:
        path, ok = _verify(setdir, entry), True
        size = _uncompressed(path, _key_for(rt.paths.root, idx, recovery))
    except BAD_SET as exc:
        ok, size = False, 0
        warnings.append(str(exc))
    live = Path(rt.settings.paths.config_root) / manifest.name
    free = shutil.disk_usage(live.parent if live.parent.is_dir() else Path(rt.settings.paths.config_root)).free \
        if Path(rt.settings.paths.config_root).is_dir() else 0  # fmt: skip
    rec, dep = records.get_app(rt.db, app_id), records.active_deployment(rt.db, app_id)
    now = {k: v.get("digest") for k, v in (dep.image_refs if dep else {}).items()}
    then = {k: v.get("digest") for k, v in (idx.get("app_details", {}).get(app_id, {}).get("images") or {}).items()}
    if now and now != then:
        warnings.append("the deployed image digests differ from the backup's; only config is restored, never the image")
    if size and free < 2 * size:
        warnings.append("not enough free space on config_root for the restore (needs about twice the archive)")
    started = idx.get("started_at") or ""
    kid = idx.get("key_id")
    encrypted = bool(idx.get("encrypted") or kid)
    try:
        live_key = keys.load(rt.paths.root)
    except (OSError, ValueError):
        live_key = None
    if encrypted and (live_key is None or keys.key_id(live_key) != kid):
        warnings.append("this set was encrypted with a different backup key; restoring it needs that "
                        "key's recovery text")  # fmt: skip
    return {
        "set_id": set_id, "app": app_id, "installed": bool(rec and rec.installed), "archive": entry["file"],
        "sha256_ok": ok, "size": size, "free": free, "excluded": carried_paths(live, entry.get("excludes") or []) if live.is_dir() else [],
        "images_now": now, "images_backup": then,
        "restarts": _dependents(rt, app_id) if rec and rec.installed else [],
        "rotated_secrets": [s.name for s in rt.secrets.list() if s.rotated_at and s.rotated_at > started],
        "warnings": warnings, "encrypted": encrypted, "key_id": kid,
    }  # fmt: skip


# -- the app restore job ----------------------------------------------------------------------


class Committed:
    """The job context once the app is down: steps log but never cancel (cancel stops at the stop)."""

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def __getattr__(self, name: str) -> Any:
        """Pass every other attribute to the real context."""
        return getattr(self._ctx, name)

    def step(self, name: str) -> None:
        """Log the step; it is no cancel point."""
        self._ctx.log(f"-- {name}")

    def check_cancel(self) -> None:
        """Never cancel."""
        return None


def _try_rename(a: Path, b: Path) -> bool:
    """Rename, returning False instead of raising: an undo step must not stop the other steps."""
    try:
        os.rename(a, b)
        return True
    except OSError:
        return False


def swap(live: Path, stage: Path, pre: Path, mount: bool) -> None:
    """Put ``stage`` in place of ``live`` and keep the old content at ``pre``.

    A swap that fails half way undoes its own moves before it re-raises, so the live config is the old
    one again and ``pre`` is gone. Only when that undo fails too does ``pre`` remain (the caller checks).
    """
    if not mount:
        moved = False
        if live.exists():
            os.rename(live, pre)
            moved = True
        try:
            os.rename(stage, live)
        except BaseException:
            if moved:
                with contextlib.suppress(OSError):  # a failed undo leaves `pre`: the caller reports it
                    os.rename(pre, live)
            raise
        return
    pre.mkdir(mode=0o700)
    out: list[str] = []
    into: list[str] = []
    try:
        # sorted, so a failed swap undoes its entries in the same order on every filesystem
        for name in sorted(os.listdir(live)):  # a mount point cannot be renamed: swap its top-level entries
            if name not in (stage.name, pre.name):
                os.rename(live / name, pre / name)
                out.append(name)
        for name in sorted(os.listdir(stage)):
            os.rename(stage / name, live / name)
            into.append(name)
    except BaseException:
        # every undo rename is attempted on its own: one failure must not leave the rest unmoved
        undo_failed = [name for name in reversed(into)
                       if not _try_rename(live / name, stage / name)]
        undo_failed += [name for name in reversed(out) if not _try_rename(pre / name, live / name)]
        if not undo_failed:
            pre.rmdir()
        raise
    stage.rmdir()


def _swap_back(live: Path, stage: Path, pre: Path, mount: bool) -> None:
    if not mount:
        if live.exists():
            os.rename(live, stage)
        if pre.exists():
            os.rename(pre, live)
        shutil.rmtree(stage, ignore_errors=True)
        return
    for name in os.listdir(live):
        if name != pre.name:
            p = live / name
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() and not p.is_symlink() else p.unlink()
    for name in os.listdir(pre):
        os.rename(pre / name, live / name)
    pre.rmdir()


def log_tail(rt: Any, app_id: str, ctx: Any) -> None:
    """Append the tail of the app's main container log to the job log."""
    with contextlib.suppress(Exception):
        for line in (rt.docker.logs(container_name(app_id, "main"), tail=LOG_TAIL) or [])[-LOG_TAIL:]:
            ctx.log(f"{app_id}: {line}")


def _restore_locks(app_id: str, deps: list[str]) -> list[str]:
    """Return the restore scopes: the app and its dependents (no ``network``: restoring files allocates nothing)."""
    return [f"app:{a}" for a in (app_id, *deps)]


def _restore_app(ctx: JobContext, set_id: str, app_id: str, lchown: Lchown | None,
                 supplied: bytes | None = None) -> list[str]:
    """Do the swap under the locks; return the dependents restarted (for the link sync)."""
    rt = ctx.runtime
    manifest = rt.registry.get(app_id)
    ctx.step("verify")
    setdir, idx, entry = _load(rt, set_id, f"apps/{app_id}.tar.gz")
    key = _key_for(rt.paths.root, idx, supplied)
    path = _verify(setdir, entry)
    rec = records.get_app(rt.db, app_id)
    installed = bool(rec and rec.installed)
    deps = _dependents(rt, app_id) if installed else []
    live = Path(rt.settings.paths.config_root) / manifest.name
    mount = live.is_dir() and os.path.ismount(live)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    stage = (live if mount else live.parent) / f".cs-restore-{manifest.name}-{set_id}"
    pre = (live if mount else live.parent) / f".cs-pre-restore-{manifest.name}-{stamp}"
    with ctx.locked(*_restore_locks(app_id, deps)):
        try:
            shutil.rmtree(stage, ignore_errors=True)
            ctx.step("extract")
            extract(path, stage, lchown, key=key)
            if live.is_dir():
                st = os.stat(live)
                os.chmod(stage, safecopy.low_mode(st.st_mode))  # a setgid bit is EPERM in the unit (WP-113)
                if lchown:
                    lchown(str(stage), st.st_uid, st.st_gid)
            ctx.step("carry over excluded paths")
            carried = carried_paths(live, entry.get("excludes") or []) if live.is_dir() else []
            carry_over(live, stage, carried, lchown)
            ctx.log(f"carried over {len(carried)} excluded path(s) from the live dir")
            running = installed and run._running(rt, app_id)  # any container: the live dir is in use
            if running:  # its start would be a join (REV-614): nothing is stopped or swapped
                refuse_pending_join(rt, app_id, "a restore")
            # start it again only when that is the recorded intent; a lingering sidecar of an
            # operator-stopped app is stopped for the swap and the app stays stopped
            was_running = running and records.wants_running(rt.db, app_id)
            ctx.step("stop")  # the last point where cancel is honoured
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        nc = Committed(ctx)
        swapped = False
        try:
            if running:
                stop_app(nc, app_id, keep_intent=True)
            nc.step("swap")
            swap(live, stage, pre, mount)
            swapped = True
            if was_running:
                start_app(nc, app_id)
            elif installed:
                ctx.log(f"{app_id} was stopped before the restore; it is left stopped")
        except Exception as exc:
            ctx.log(f"restore failed ({type(exc).__name__}); putting the previous config back")
            log_tail(rt, app_id, ctx)
            with contextlib.suppress(Exception):
                if running:
                    stop_app(nc, app_id, keep_intent=True)
            if swapped:
                _swap_back(live, stage, pre, mount)
            elif pre.exists():  # the swap failed half way and could not undo itself: nothing is started
                ctx.log(f"the previous config could not be put back; it is kept in {pre.name}")
                raise LifecycleError(
                    f"restore of {app_id} failed and the previous config could not be put back: the live "
                    f"config dir may be missing or mix old and new files, and the previous config is kept in "
                    f"{pre.name} next to it") from exc  # fmt: skip
            else:
                shutil.rmtree(stage, ignore_errors=True)
            if was_running:
                try:
                    start_app(nc, app_id)
                except Exception as again:  # reported below, the original error leads
                    ctx.log(f"the previous config did not come back healthy ({type(again).__name__})")
            raise LifecycleError(f"restore of {app_id} failed; the previous config was put back") from exc
        shutil.rmtree(pre, ignore_errors=True)
        nc.log("removed the pre-restore copy")
        restarted: list[str] = []
        for dep in deps:
            if run._running(rt, dep) and records.wants_running(rt.db, dep):
                restart_app(nc, dep)  # their mounts still point at the old inode
                restarted.append(dep)
        if was_running:
            reapply_hooks(nc, app_id)
    return restarted


_KEYS: dict[int, bytes] = {}  # job id -> the recovery key an operator gave for that restore
_KEYS_LOCK = threading.Lock()


def _job(ctx: JobContext, p: dict[str, Any]) -> None:
    rt, app_id, actor = ctx.runtime, p["app"], p.get("actor", "operator")
    with _KEYS_LOCK:
        supplied = _KEYS.pop(ctx.job_id, None)  # in memory only, once; a restart loses it (ENCRYPTED)
    try:
        restarted = _restore_app(ctx, p["set"], app_id, lchown_fn(), supplied)
    except BAD_SET as exc:
        activity.record(rt.db, actor=actor, action="backup.restore_failed", target=app_id, detail={"set": p["set"]})
        raise LifecycleError(str(exc)) from None
    except Exception:
        activity.record(rt.db, actor=actor, action="backup.restore_failed", target=app_id, detail={"set": p["set"]})
        raise
    activity.record(rt.db, actor=actor, action="backup.restore", target=app_id,
                    detail={"set": p["set"], "restarted": restarted})  # fmt: skip
    rec = records.get_app(rt.db, app_id)
    if rec and rec.installed:  # the locks are released: the link sync takes its own
        sync_links(ctx, app_id)


def restore_app(rt: Any, set_id: str, app_id: str, *, actor: str = "operator",
                recovery: bytes | None = None) -> int:
    """Queue ``backup.restore`` for one app and return the job id; the job verifies the sha256.

    A ``recovery`` key goes to the job through process memory (never the jobs table) and is not installed.
    """
    check(rt, set_id, app_id, recovery)  # raises RestoreError for an unknown set, app or archive
    with _KEYS_LOCK:  # the job cannot read its key before it is stored
        job_id = rt.runner.submit(KIND, {"set": set_id, "app": app_id, "actor": actor}, app_id=app_id, actor=actor)
        if recovery is not None:
            _KEYS[job_id] = recovery
    return job_id


register_kind(KIND, _job, locks=lambda params, rt: [])


# -- the manager restore (not a job) ----------------------------------------------------------

MANAGER_FILE = "manager.tar.gz"
HEALTH_WAIT = 90


def health_probe(port: int, wait: float = HEALTH_WAIT) -> Callable[[], bool]:
    """Return a probe that waits up to ``wait`` seconds for ``/api/health`` on the local port."""
    def probe() -> bool:
        deadline = time.monotonic() + wait
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=3) as r:  # noqa: S310 # nosec B310
                    if r.status == 200:
                        return True
            except OSError:
                pass
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)

    return probe


def _systemctl(action: str) -> int:
    return subprocess.run(["systemctl", action, "stackhull"], check=False).returncode  # noqa: S603,S607 # nosec B603,B607


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


@dataclass
class ManagerHost:
    """What the manager restore touches outside the set; tests replace every field."""

    state: Path = field(default_factory=state_dir)
    systemctl: Callable[[str], int] = _systemctl
    healthy: Callable[[], bool] | None = None
    docker: Any = None
    lchown: Lchown | None = field(default_factory=lchown_fn)
    is_root: Callable[[], bool] = _is_root
    recovery: Callable[[], bytes | None] | None = None  # asks for the recovery key (TTY or --key-file)
    # the app ids this host can define (bundled, fixtures, packs); None uses ``defined_ids(state)``
    defined: Callable[[Path], set[str]] | None = None


def _live(state: Path, sql: str, *args: Any) -> list[sqlite3.Row]:
    """Read the live DB read-only; a missing or unreadable DB reads as no rows."""
    db = state / "cs.db"
    if not db.is_file():
        return []
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, args).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _find_set(ref: str, state: Path) -> Path:
    """Resolve a set directory, or a set id under the live backup target."""
    if Path(ref).is_dir() and not Path(ref).is_symlink():
        return Path(ref)
    rows = _live(state, "SELECT value_json FROM settings WHERE key = 'paths'")
    try:
        configured = json.loads(rows[0]["value_json"]).get("backup_target") if rows else None
    except ValueError:
        configured = None
    d = Path(configured or state / "backups") / ref
    if not run.SET_RE.match(ref) or d.is_symlink() or not d.is_dir():
        raise RestoreError("unknown backup set")
    return d


def _manager_key(idx: dict[str, Any], host: ManagerHost) -> tuple[bytes | None, bool]:
    """Return the key for an encrypted set and whether it must be imported as this host's ``backups.key``.

    The live key is tried first; if the set's key id does not match, the recovery key is asked for
    (``host.recovery``); without one the restore is refused. A live key is never replaced.
    """
    try:
        return _key_for(host.state, idx), False
    except EncryptedSet:
        if host.recovery is None:
            raise
    try:
        given = host.recovery()
    except (OSError, ValueError) as exc:
        raise RestoreError(str(exc) if isinstance(exc, ValueError) else "could not read the recovery key") from None
    if given is None:
        raise EncryptedSet(ENCRYPTED)
    key = _key_for(host.state, idx, given)
    try:
        has_live = keys.load(host.state) is not None
    except ValueError:
        has_live = True  # a damaged live key is never overwritten silently
    return key, not has_live


def manager_preview(ref: str, host: ManagerHost) -> dict[str, Any]:
    """Check a set against the live manager; read-only, and refuses before anything stops."""
    setdir = _find_set(ref, host.state)
    idx = _index(setdir)
    entry = _entry(idx, MANAGER_FILE)
    key, import_key = _manager_key(idx, host)
    path = _verify(setdir, entry)
    have, installed = int(idx.get("schema_version") or 0), max(v for v, _ in load_migrations())
    if have > installed:
        raise RestoreError(f"the set has schema version {have}; this code knows {installed}; upgrade first")
    with _source(path, key) as src, tarfile.open(fileobj=src, mode="r|gz") as tf:
        if "cs.db" not in {m.name for m in tf}:
            raise RestoreError("this set holds no manager database (backups.include_manager_db was off)")
    started = idx.get("started_at") or ""
    try:
        age = (datetime.now(UTC) - datetime.fromisoformat(started.replace("Z", "+00:00"))).days
    except ValueError:
        age = None
    return {
        "set_id": setdir.name, "path": setdir, "key": key, "import_key": import_key, "schema_version": have, "age_days": age,
        "set_apps": idx.get("apps") or [],
        "live_apps": [r["id"] for r in _live(host.state, "SELECT id FROM apps WHERE installed = 1 ORDER BY id")],
        "rotated": [r["name"] for r in _live(
            host.state, "SELECT name FROM secrets_index WHERE rotated_at > ?", started)],
    }  # fmt: skip


def restore_manager(ref: str, *, dry_run: bool, confirm: Callable[[dict[str, Any]], bool] | None = None,
                    host: ManagerHost | None = None, out: Callable[[str], None] = print) -> int:  # fmt: skip
    """Restore ``cs.db``, ``secrets/``, ``stacks/``, ``traefik/`` and ``certs/`` from a set; return the exit code.

    Runs in the CLI process (ADR-006). ``local-token`` and ``secrets/backups.key`` are never replaced.
    The five live parts move to ``.pre-restore-<ts>/`` (0700) and come back if the restored manager
    does not pass ``/api/health`` or a step fails. ``confirm`` is the typed confirmation (``--yes``: None).
    """
    host = host or ManagerHost()
    try:
        if not host.is_root():
            raise RestoreError("Run as root (sudo).")
        info = manager_preview(ref, host)
        out(f"set {info['set_id']}: integrity ok, schema {info['schema_version']}, age {info['age_days']} day(s)")
        out(f"apps in the set: {', '.join(info['set_apps']) or '-'}; installed now: {', '.join(info['live_apps']) or '-'}")
        if info["rotated"]:
            out(f"secrets rotated since the set (their values are replaced): {', '.join(info['rotated'])}")
        if dry_run:
            out("dry run: nothing was changed")
            return 0
        if confirm is not None and not confirm(info):
            out("not confirmed; nothing was changed")
            return 1
        return _apply_manager(info["path"], host, out, info["key"], info["import_key"])
    except BAD_SET as exc:
        out(f"restore: {exc}")
        return 1


def _apply_manager(setdir: Path, host: ManagerHost, out: Callable[[str], None], key: bytes | None = None,
                   import_key: bool = False) -> int:  # fmt: skip
    state = host.state
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    stage, pre = state / f".restore-{stamp}", state / f".pre-restore-{stamp}"
    # the five parts, plus what belongs to the live DB and is regenerated from it (never kept on a rollback)
    sides = [n for p in sorted(run.MANAGER_KEEP) for n in ([p, f"{p}-wal", f"{p}-shm"] if p == "cs.db" else [p])]
    sides.append("docker-config")
    try:
        extract(setdir / MANAGER_FILE, stage, host.lchown, only=set(run.MANAGER_KEEP), key=key)
        live_key = keys.key_file(state)
        if live_key.is_file() and (stage / "secrets").is_dir():
            shutil.copy2(live_key, stage / "secrets" / keys.NAME)  # never in a set, always kept
        elif import_key and key is not None:  # a new host: the recovery key becomes this host's backups.key
            (stage / "secrets").mkdir(mode=0o700, exist_ok=True)
            keys.install(stage, key)
            out("imported the recovery key as secrets/backups.key")
        pre.mkdir(mode=0o700)
    except (OSError, RestoreError) as exc:
        shutil.rmtree(stage, ignore_errors=True)
        raise RestoreError(str(exc) if isinstance(exc, RestoreError) else "could not prepare the restore") from None
    if host.systemctl("stop") != 0:
        shutil.rmtree(stage, ignore_errors=True)
        raise RestoreError("could not stop the stackhull unit; nothing was changed")

    saved: list[str] = []  # moved from the live dir into pre
    placed: list[str] = []  # moved from the stage into the live dir

    def put_back() -> str:
        """Undo only the moves that happened (a part the set lacks was never touched)."""
        stuck = []
        for name in sides:
            live = state / name
            try:
                if name in placed or name not in run.MANAGER_KEEP:
                    if live.is_dir() and not live.is_symlink():
                        shutil.rmtree(live)
                    elif os.path.lexists(live):
                        live.unlink()
                if name in saved:
                    os.rename(pre / name, live)
            except OSError:
                stuck.append(name)
        if stuck:
            return f"could not put back {', '.join(stuck)}; the previous copies are in {pre}"
        try:
            pre.rmdir()
        except OSError:
            pass
        return "the previous manager state was put back"

    try:
        for name in sides:
            if os.path.lexists(state / name) and (name not in run.MANAGER_KEEP or (stage / name).exists()):
                os.rename(state / name, pre / name)
                saved.append(name)
            if (stage / name).exists():
                os.rename(stage / name, state / name)
                placed.append(name)
        os.chmod(state / "cs.db", 0o600)
        _regenerate(StatePaths(state), setdir.name)
    except Exception:  # the previous state goes back whatever failed
        undone = put_back()
        host.systemctl("start")
        out(f"the restore failed part-way; {undone}")
        return 1
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    host.systemctl("start")
    if host.healthy is not None and not host.healthy():
        host.systemctl("stop")
        undone = put_back()
        host.systemctl("start")
        out(f"/api/health failed after the restore; {undone}")
        return 1
    out(f"restored the manager from {setdir.name}; the previous state is in {pre}")
    out("drift report (doctor's apps.drift, recorded as its latest run; apps are not redeployed):")
    for line in _drift(host, StatePaths(state)) or ["no drift"]:
        out(f"  {line}")
    for line in _undefined(host, state):
        out(line)
    return 0


def defined_ids(state: Path, bootstrap: Any = None) -> set[str]:
    """Return the app ids this host can define: the bundled manifests, the bootstrap's fixtures, the packs."""
    from stackhull.apps.fixtures import apply_fixtures, load_fixtures
    from stackhull.apps.packs import load_packs
    from stackhull.apps.registry import Registry

    registry = Registry.load()
    if bootstrap is not None:
        fixtures = load_fixtures(bootstrap.path, bootstrap.raw, {m.id for m in registry.all()})
        registry, _ = apply_fixtures(registry, fixtures)
    ids = {m.id for m in registry.all()}
    return ids | set(load_packs(StatePaths(state).packs, bundled_ids=ids).manifests)


def _undefined(host: ManagerHost, state: Path) -> list[str]:
    """Name the installed apps of the restored DB that no bundled manifest, fixture, pack or custom app defines.

    A set holds no packs: on a fresh host an app that came from a pack cannot be redeployed or restored
    until that pack is added again, and the restore must say so rather than leave it to a later failure.
    """
    installed = {r["id"] for r in _live(state, "SELECT id FROM apps WHERE installed = 1")}
    if not installed:
        return []
    try:
        known = (host.defined or defined_ids)(state)
    except Exception as exc:  # the restore is done; the report is best effort
        return [f"the app-definition check failed ({type(exc).__name__})"]
    known |= {r["id"] for r in _live(state, "SELECT id FROM custom_apps")}
    missing = sorted(installed - known)
    if not missing:
        return []
    return ["installed apps this host has no definition for (a set holds no app packs): add the pack that "
            "provides each with `cs pack add`, then redeploy it or restore its config:",
            *(f"  {a}" for a in missing)]  # fmt: skip


def _regenerate(paths: StatePaths, set_id: str) -> None:
    """Migrate the restored DB, rewrite ``docker-config/`` from its settings and secrets, log the restore."""
    from stackhull.docker.registry_client import write_docker_config

    db = Database(paths.db)
    try:
        db.migrate()
        write_docker_config(SettingsStore(db).load(), SecretStore(paths, db), paths)
        activity.record(db, actor="operator", action="backup.restore_manager", target=None, detail={"set": set_id})
    finally:
        db.close()


def _drift(host: ManagerHost, paths: StatePaths) -> list[str]:
    """Run doctor's ``apps.drift`` check now and record it, so doctor reports the restored state at once.

    The definition is the nightly one (``lifecycle.drift``): a missing container, an extra one, other
    rev/render-hash labels, another digest or a stack file without the hash; a stopped container is
    not drift. Without the recorded row doctor would keep showing the restored DB's last nightly run.
    """
    if host.docker is None:
        return ["docker is not reachable; the drift check was skipped"]
    db, lines = Database(paths.db), []
    try:
        report = drift.check_drift(SimpleNamespace(db=db, docker=host.docker, paths=paths))
        drift.record(db, report, actor="operator")
        lines += [f"{a} ({', '.join(k)})" for a, k in sorted(report.drift.items())]
        lines += [f"{a}: {drift.BUSY}" for a in report.skipped]
    except Exception as exc:  # the restore is done; the report is best effort
        lines.append(f"the drift check failed ({type(exc).__name__})")
    finally:
        db.close()
    return lines
