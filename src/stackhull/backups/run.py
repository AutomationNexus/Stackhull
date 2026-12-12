"""Backup sets (ARCH section 16): ``backup.run``, GFS retention, ``reindex`` and the schedule.

A set is ``<backup_target>/<set-id>/`` (0700) holding ``manager.tar.gz``, ``apps/<id>.tar.gz`` and,
written last, ``index.json``; a directory without a valid index is ``incomplete``. With
``backups.encrypt`` on, every archive is encrypted (ADR-014) and the index records ``key_id``.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stackhull import __version__
from stackhull.backups import archive, keys
from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobConflict, JobContext, register_kind
from stackhull.core.locks import LockBusy, acquire
from stackhull.core.scheduler import Daily
from stackhull.core.settings import Settings
from stackhull.apps.registry import RegistryError
from stackhull.docker.controller import DockerError, DockerUnavailable, ProjectName
from stackhull.lifecycle import records, stack_net
from stackhull.lifecycle.health import HealthGateFailed, container_name, health_gate
from stackhull.notify import emit

log = logging.getLogger(__name__)

KIND = "backup.run"
LOCK_WAIT = 600.0  # seconds a part waits for its lock; tests shrink it
MANAGER_KEEP = {"cs.db", "secrets", "stacks", "traefik", "certs"}
SET_RE = re.compile(r"^(\d{8}T\d{6}Z)-[0-9a-f]{4}$")
HEADROOM = 256 << 20
STALE = timedelta(hours=24)
JITTER_SECONDS = 300


MESSAGES = {
    "preflight_target": "the backup target is not usable (absolute path outside config_root, owned by this user, mode 0600)",
    "preflight_space": "not enough free space on the backup target",
    "preflight_key": "backups.encrypt is on, but secrets/backups.key could not be read or created",
}


class _Fail(Exception):
    """A run-level failure; the message is the (path-free) error class."""


class _StopFailed(Exception):
    """``compose stop`` did not stop the app (a non-zero exit or a timeout): no copy from it is taken."""


def _free_bytes(path: Path) -> int:
    return shutil.disk_usage(path).free


def _when(set_id: str) -> datetime:
    m = SET_RE.match(set_id)
    if not m:  # a malformed row id counts as ancient: its row goes, no path is touched
        return datetime(1970, 1, 1, tzinfo=UTC)
    return datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)


def _target(rt: Any) -> Path:
    paths = rt.settings.paths
    t = paths.backup_target or rt.paths.root / "backups"  # ARCH section 3: backups/ in the state dir
    if not Path(t).is_absolute():
        raise _Fail("preflight_target")
    t = Path(os.path.abspath(t))
    root = Path(os.path.abspath(paths.config_root))
    if t == root or root in t.parents:
        raise _Fail("preflight_target")
    return t


def _owned(st: os.stat_result) -> bool:
    """Whether a file the target made is owned by this process (root) and mode 0600; root-squash fails it."""
    return os.name != "posix" or (st.st_uid == os.geteuid() and (st.st_mode & 0o777) == 0o600)


def _probe(target: Path) -> None:
    """Fail closed unless a file made in the target is owned by this process and mode 0600."""
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    probe = target / f".probe-{secrets.token_hex(4)}"
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        if not _owned(os.lstat(probe)):
            raise _Fail("preflight_target")
    except OSError:
        raise _Fail("preflight_target") from None
    finally:
        with contextlib.suppress(OSError):
            probe.unlink()


def manager_excludes(root: Path, include_db: bool) -> list[str]:
    """Return the excludes of the manager archive of state root ``root``: all but ``MANAGER_KEEP``, the key."""
    ex = [e.name for e in Path(root).iterdir() if e.name not in MANAGER_KEEP]
    ex.append("secrets/backups.key")
    if not include_db:
        ex.append("cs.db*")
    return ex


def _manager_excludes(rt: Any) -> list[str]:
    return manager_excludes(rt.paths.root, rt.settings.backups.include_manager_db)


def _backup_key(rt: Any) -> bytes | None:
    """Return the key when ``backups.encrypt`` is on (created on first use); fail closed, never a plain set."""
    if not rt.settings.backups.encrypt:
        return None
    try:
        return keys.ensure(rt.paths.root)
    except (OSError, ValueError):
        raise _Fail("preflight_key") from None


def _app_base(rt: Any, app_id: str) -> tuple[Path, Any, Path | None]:
    """Return the app's config base dir, its manifest and the dir if it exists."""
    manifest = rt.registry.get(app_id)
    base = Path(rt.settings.paths.config_root) / manifest.name
    return base, manifest, base if base.is_dir() else None


def _same_disk(a: Path, b: Path) -> bool:
    try:
        return os.name == "posix" and os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return False


def _preflight(ctx: JobContext, rt: Any, apps: list[str], with_manager: bool) -> Path:
    """Check target, ownership and space before anything is written; raise ``_Fail`` with the class."""
    target = _target(rt)
    _probe(target)
    if _same_disk(target, Path(rt.settings.paths.config_root)):
        ctx.log("warning: the backup target shares a disk with config_root; one disk failure loses both")
    _, need, free = space_need(rt, apps, with_manager)
    if free < need:
        ctx.log(f"the set needs about {need} bytes on the backup target (x1.1 + 256 MiB), {free} free")
        raise _Fail("preflight_space")
    return target


def space_need(rt: Any, apps: list[str], with_manager: bool,
               free: Any = None) -> tuple[Path, int, int]:  # fmt: skip
    """Return the backup target, the bytes a set of ``apps`` (and the manager) needs there, and its free bytes.

    The need is the uncompressed estimate x1.1 plus ``HEADROOM``, which is what ``_preflight`` refuses
    below. Finalize asks for it before its pinned backup (WP-129). ``free`` replaces ``_free_bytes``.
    """
    target = _target(rt)
    need = 0
    if with_manager:
        need += archive.estimate(rt.paths.root, _manager_excludes(rt))
    for a in apps:
        try:
            _, manifest, base = _app_base(rt, a)
        except RegistryError:
            continue  # reported when its turn comes
        if base:
            need += archive.estimate(base, app_excludes(rt, a, base, manifest))
    probe = target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return target, int(need * 1.1) + HEADROOM, (free or _free_bytes)(probe)


def _schema_version(rt: Any) -> int:
    row = rt.db.connection().execute("SELECT MAX(version) FROM schema_version").fetchone()
    return int(row[0] or 0)


def _entry(res: archive.ArchiveResult, name: str, excludes: list[str]) -> dict[str, Any]:
    entry: dict[str, Any] = {"file": name, "sha256": res.sha256, "size": res.size, "excludes": excludes, "sqlite": res.methods}
    if res.refused:
        entry["refused"] = list(res.refused)  # swapped after the walk (AUD-4)
    if res.skipped_links:
        entry["skipped_links"] = list(res.skipped_links)  # left out: a restore's filter would refuse them
    return entry


def _refused_db(ctx: JobContext, run: _Run, res: archive.ArchiveResult, app_id: str | None) -> None:
    """Count a database left out of the archive (refused even on the stop path) as a run error."""
    if set(res.refused) & res.methods.keys():
        run.errors.append(("refused", app_id))
        ctx.log(f"{app_id or 'manager'}: failed (refused)")


def _running(rt: Any, app_id: str) -> bool:
    """Return True when any container of the app is running: its main service or a sidecar that outlives it."""
    labels = {"com.docker.compose.project": str(ProjectName.for_app(app_id))}
    return any(c.state == "running" for c in rt.docker.list_containers(labels, all=True))


def _main_running(ctx: JobContext, rt: Any, app_id: str) -> bool:
    """Return True when the app's main container is running; True as well when the daemon cannot say."""
    try:
        info = rt.docker.inspect_container(container_name(app_id, "main")) or {}
    except (DockerError, DockerUnavailable) as exc:  # unknown: never leave down an app that may have been up
        ctx.log(f"{app_id}: Docker could not report the main container ({exc}); it is started again after the copy")
        return True
    return bool((info.get("State") or {}).get("Running"))


def _stopper(ctx: JobContext, rt: Any, app_id: str, manifest: Any, health: list[bool]):
    """Return a ``stop`` for the archiver: stop, then start in a ``finally`` and run the health gate.

    A failed gate is noted in ``health`` rather than raised, so the finished archive is kept. An app
    that is not running (the operator stopped it) is archived as it is and left stopped. An app
    recorded as stopped whose main container was already down (only a sidecar kept running) is not
    started again: a start would bring up the whole app the operator stopped. An app whose main
    container was running is always started again, whatever its recorded intent, so a backup never
    takes down an app it found up.
    """

    @contextlib.contextmanager
    def stop():
        if not _running(rt, app_id):
            ctx.log(f"{app_id}: not running; archived as is, left stopped")
            yield
            return
        proj, sd = ProjectName.for_app(app_id), rt.paths.stacks / app_id
        restart = records.wants_running(rt.db, app_id) or _main_running(ctx, rt, app_id)  # decided before the stop
        try:  # a stop that fails part-way still gets its start
            res = rt.docker.compose_stop(proj, sd, on_line=ctx.log)
            if not res.ok or res.timed_out:  # the app is still up: its databases are not copied from it
                raise _StopFailed(f"compose stop did not stop {app_id}")
            yield
        finally:
            if restart:
                rt.docker.compose_start(proj, sd, on_line=ctx.log)
                stack_net.reapply_app(rt, app_id)  # best effort: a start keeps the joins, a restore's recreate did not
                try:
                    health_gate(ctx, manifest)
                except HealthGateFailed:
                    health.append(True)
            else:
                ctx.log(f"{app_id}: not restarted; recorded as stopped and only a sidecar was up")

    return stop


def app_excludes(rt: Any, app_id: str, base: Path, manifest: Any) -> list[str]:
    """Return ``snapshot.exclude`` relative to the app base the archive walks.

    Recorded in the set's index and an update snapshot, so a restore carries the same paths over.
    The unused arguments keep this shared backup/update call site uniform.
    """
    return list(manifest.snapshot.exclude)


def _archive_app(ctx: JobContext, rt: Any, app_id: str, setdir: Path, base: Path, manifest: Any,
                 health: list[bool], key: bytes | None):  # fmt: skip
    snap = manifest.snapshot
    globs = list(snap.sqlite)
    out = setdir / "apps" / f"{app_id}.tar.gz"
    out.parent.mkdir(mode=0o700, exist_ok=True)
    return archive.archive_dir(
        base, out, excludes=app_excludes(rt, app_id, base, manifest), sqlite_globs=globs, encrypt=key is not None, key=key,
        stop=_stopper(ctx, rt, app_id, manifest, health), force_stop=snap.stop,
        skip_roots=[Path(rt.settings.paths.data_root)], label=app_id, log=ctx.log,
    )  # fmt: skip


def _write_index(setdir: Path, index: dict[str, Any]) -> None:
    tmp = setdir / "index.json.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(index, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, setdir / "index.json")


def _notify(ctx: JobContext, err: str, app: str | None = None) -> None:
    """Emit ``backup_failed`` (job id, the app if one, an error class) and mark it for WP-33."""
    fields: dict[str, Any] = {"job_id": ctx.job_id, "error": err}
    if app:
        fields["app"] = app
    try:
        emit("backup_failed", **fields)
    except Exception:
        log.exception("backup_failed sink failed")
    ctx.emitted.add("backup_failed")


def _upsert(rt: Any, set_id: str, **cols: Any) -> None:
    with rt.db.transaction() as conn:
        if conn.execute("SELECT 1 FROM backups WHERE id = ?", (set_id,)).fetchone():
            sets = ", ".join(f"{k} = ?" for k in cols)
            conn.execute(f"UPDATE backups SET {sets} WHERE id = ?", (*cols.values(), set_id))  # nosec B608 - fixed column names
        else:
            names = ", ".join(["id", *cols])
            conn.execute(f"INSERT INTO backups({names}) VALUES ({', '.join('?' * (len(cols) + 1))})",  # nosec B608
                         (set_id, *cols.values()))  # fmt: skip


class _Run:
    """What one run has collected so far: archive entries, per-app details and the failures."""

    def __init__(self) -> None:
        self.files: list[dict[str, Any]] = []
        self.details: dict[str, Any] = {}
        self.methods: dict[str, str] = {}
        self.errors: list[tuple[str, str | None]] = []
        self.key: bytes | None = None  # the 32-byte backups.key when this set is encrypted


def _manager_part(ctx: JobContext, rt: Any, setdir: Path, run: _Run) -> None:
    ctx.step("manager")
    try:
        ex = _manager_excludes(rt)
        with acquire("edge", timeout=LOCK_WAIT, owner=f"backup.run:{ctx.job_id}", paths=rt.paths):
            res = archive.archive_dir(
                rt.paths.root, setdir / "manager.tar.gz", excludes=ex, sqlite_globs=["cs.db"],
                encrypt=run.key is not None, key=run.key, label="manager", log=ctx.log,
            )  # fmt: skip
        run.files.append(_entry(res, "manager.tar.gz", ex))
        run.methods.update({f"manager/{k}": v for k, v in res.methods.items()})
        _refused_db(ctx, run, res, None)
        if res.methods.get("cs.db", "online") != "online":
            # The checked online copy failed (a damaged or unreadable database): the raw file is in the
            # archive, but nothing proved it is usable, so the set must not read as a good one.
            run.errors.append(("manager_db", None))
            ctx.log("manager: failed (manager_db): cs.db did not pass the checked copy; the raw file was "
                    "archived unchecked; run `cs doctor` and check db.integrity")  # fmt: skip
    except LockBusy:
        run.errors.append(("lock_busy", None))
        ctx.log("manager: skipped (busy)")
    except Exception as e:  # one failed part must not end the set
        run.errors.append(("archive", None))
        ctx.log(f"manager: failed ({type(e).__name__})")


def _app_part(ctx: JobContext, rt: Any, app_id: str, setdir: Path, run: _Run, *, lock: bool = True) -> None:
    ctx.step(f"app {app_id}")
    health: list[bool] = []
    try:
        base, manifest, present = _app_base(rt, app_id)
        if present is None:
            ctx.log(f"{app_id}: no config dir, nothing to archive")
            return
        with acquire(f"app:{app_id}", timeout=LOCK_WAIT, owner=f"backup.run:{ctx.job_id}", paths=rt.paths) if lock                 else contextlib.nullcontext():  # fmt: skip
            res = _archive_app(ctx, rt, app_id, setdir, base, manifest, health, run.key)
        dep = records.active_deployment(rt.db, app_id)
        run.files.append(_entry(res, f"apps/{app_id}.tar.gz", app_excludes(rt, app_id, base, manifest)))
        run.details[app_id] = {"rev": dep.rev if dep else None, "images": dep.image_refs if dep else {}}
        run.methods.update({f"{app_id}/{k}": v for k, v in res.methods.items()})
        _refused_db(ctx, run, res, app_id)
    except LockBusy:
        run.errors.append(("lock_busy", app_id))
        ctx.log(f"{app_id}: skipped (busy)")
    except Exception as e:  # one failed app must not end the set
        run.errors.append(("archive", app_id))
        ctx.log(f"{app_id}: failed ({type(e).__name__})")
    if health:  # the archive is good; the app did not come back healthy
        run.errors.append(("restart_health", app_id))
        ctx.log(f"{app_id}: failed (restart_health)")


def _begin(ctx: JobContext, rt: Any, apps: list[str], with_manager: bool, *, actor: str, scope: str,
           pinned: int) -> tuple[str, Path, str, _Run]:  # fmt: skip
    """Preflight, then create the set dir and its ``incomplete`` row; return ``(set_id, setdir, started, run)``."""
    set_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(2)}"
    ctx.step("preflight")
    try:
        target = _preflight(ctx, rt, apps, with_manager)
        key = _backup_key(rt)
    except _Fail as e:
        _upsert(rt, set_id, ts=now_iso(), scope=scope, path="", size=0, status="failed", pinned=pinned)
        activity.record(rt.db, actor=actor, action="backup.failed", target=set_id, detail={"error": str(e)})
        _notify(ctx, str(e))
        raise RuntimeError(MESSAGES[str(e)]) from None
    setdir = target / set_id
    setdir.mkdir(mode=0o700)
    started = now_iso()
    _upsert(rt, set_id, ts=started, scope=scope, path=str(setdir), size=0, status="incomplete", pinned=pinned)
    run = _Run()
    run.key = key
    return set_id, setdir, started, run


def _finish(ctx: JobContext, rt: Any, set_id: str, setdir: Path, started: str, run: _Run, *,
            pinned: int, label: str | None, actor: str) -> str:  # fmt: skip
    """Write the index and the final row and the activity entry; return the set's status."""
    status = "failed" if not run.files else ("partial" if run.errors else "ok")
    if run.files:
        index = {
            "set_id": set_id, "cs_version": __version__, "schema_version": _schema_version(rt),
            "started_at": started, "finished_at": now_iso(), "status": status, "pinned": bool(pinned),
            "label": label, "apps": sorted(run.details), "app_details": run.details,
            "files": run.files, "sqlite": run.methods,
            **({"encrypted": True, "key_id": keys.key_id(run.key)} if run.key else {}),
        }  # fmt: skip
        try:
            _write_index(setdir, index)
        except OSError:  # disk full: the set stays incomplete (prune drops it), the operator hears once
            _notify(ctx, "archive")
            raise
    _upsert(rt, set_id, size=sum(f["size"] for f in run.files), status=status)
    activity.record(rt.db, actor=actor, action="backup.run", target=set_id, detail={"status": status})
    return status


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    rt = ctx.runtime
    actor = params.get("actor", "operator")
    wanted = params.get("apps") or None
    apps = sorted(wanted) if wanted else records.installed_apps(rt.db)
    scope = ",".join(apps) if wanted else "all"
    pinned = int(bool(params.get("pinned")))
    set_id, setdir, started, run = _begin(ctx, rt, apps, wanted is None, actor=actor, scope=scope, pinned=pinned)
    if wanted is None:
        _manager_part(ctx, rt, setdir, run)
    for app_id in apps:  # sorted; one app lock at a time
        _app_part(ctx, rt, app_id, setdir, run)
    status = _finish(ctx, rt, set_id, setdir, started, run, pinned=pinned, label=params.get("label"), actor=actor)
    if status in ("ok", "partial"):  # a partial night still holds sets; retention must not stall behind it
        try:
            prune(rt)
        except Exception:  # a failed prune must not hide the run's own result
            if status == "ok":
                raise
            ctx.log("retention: failed")
    if status == "ok":
        return
    err, app = (run.errors or [("archive", None)])[0]  # one failure, one message (WP-33)
    _notify(ctx, err, app)
    raise RuntimeError(f"backup {status}")


def snapshot_app(ctx: JobContext, app_id: str, *, label: str | None, pinned: bool,
                 actor: str = "operator") -> str:  # fmt: skip
    """Take one set of one app's config for a job that already holds ``app:<id>`` and return its set id.

    The same preflight, archive, index and row as ``backup.run`` for ``apps=[app_id]``, but it takes no
    lock (the caller holds ``app:<id>``; ``backup.run`` is single-flight and would collide) and does not
    prune. Raises ``RuntimeError`` unless the set is ``ok``; a failed set is not left to look usable.
    """
    rt = ctx.runtime
    pin = int(bool(pinned))
    set_id, setdir, started, run = _begin(ctx, rt, [app_id], False, actor=actor, scope=app_id, pinned=pin)
    _app_part(ctx, rt, app_id, setdir, run, lock=False)
    status = _finish(ctx, rt, set_id, setdir, started, run, pinned=pin, label=label, actor=actor)
    if status != "ok":
        err, app = (run.errors or [("archive", None)])[0]
        _notify(ctx, err, app)
        raise RuntimeError(f"snapshot {status}")
    return set_id


def _set_dir(row_path: str | None, set_id: str, target: Path) -> Path | None:
    """Return the dir to delete for a set: the row's own path if it is a real set dir, else under ``target``."""
    if not SET_RE.match(set_id):
        return None
    if row_path:
        d = Path(row_path)
        if d.name == set_id and d.parent.is_dir() and d.is_dir() and not d.is_symlink():
            return d
    d = target / set_id
    return d if d.parent == target else None


def prune(rt: Any) -> list[str]:
    """Apply GFS retention to ``ok``/``partial`` sets and drop stale failed ones; return deleted ids."""
    reindex(rt)
    try:
        target = _target(rt)
    except _Fail:
        return []
    ret = rt.settings.backups.retention
    rows = rt.db.connection().execute(
        "SELECT id, status, pinned, path, scope FROM backups ORDER BY id DESC").fetchall()  # fmt: skip
    keep: dict[str, str] = {}
    live = [r for r in rows if r["status"] in ("ok", "partial") and not r["pinned"]]
    # Full sets and single-app sets are counted apart: a burst of app snapshots (pre-update, manual)
    # must never use up the slots that keep the full sets a manager restore needs.
    for bucket in ([r for r in live if r["scope"] == "all"], [r for r in live if r["scope"] != "all"]):
        for r in bucket[: ret.daily]:
            keep[r["id"]] = "daily"
        for label, count, key in (
            ("weekly", ret.weekly, lambda d: d.isocalendar()[:2]),
            ("monthly", ret.monthly, lambda d: (d.year, d.month)),
        ):
            seen: list[Any] = []
            for r in bucket:
                k = key(_when(r["id"]))
                if k not in seen:
                    seen.append(k)
                    if len(seen) <= count:
                        keep[r["id"]] = label
    now, gone = datetime.now(UTC), []
    for r in rows:
        if r["pinned"]:
            cls = "pinned"
        elif r["id"] in keep:
            cls = keep[r["id"]]
        elif r["status"] in ("failed", "incomplete") and now - _when(r["id"]) <= STALE:
            continue
        else:
            cls = None
        if cls:
            _upsert(rt, r["id"], retention_class=cls)
            continue
        if (d := _set_dir(r["path"], r["id"], target)) is not None:
            shutil.rmtree(d, ignore_errors=True)
        with rt.db.transaction() as conn:
            conn.execute("DELETE FROM backups WHERE id = ?", (r["id"],))
        gone.append(r["id"])
    return gone


def _read_index(d: Path) -> dict[str, Any] | None:
    try:
        idx = json.loads((d / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ok = isinstance(idx, dict) and idx.get("set_id") == d.name and isinstance(idx.get("files"), list)
    return idx if ok else None


def _size(f: Any) -> int:
    """One file's size from an index entry; a corrupt entry counts as 0 rather than stopping retention."""
    try:
        return int(f.get("size") or 0) if isinstance(f, dict) else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def reindex(rt: Any) -> int:
    """Re-add sets that have a valid ``index.json`` and no row, and settle an ``incomplete`` row its index finishes.

    A manager restore brings back the database as it was while the restoring set was still being
    written, so that set's row reads ``incomplete`` although its index (written last) is complete.
    The index is the authority for what is on disk: a row in ``incomplete`` whose set holds a valid
    index is moved to the index's status, so retention treats the set as the finished one it is.
    Returns how many sets were re-added.
    """
    try:
        target = _target(rt)
    except _Fail:
        return 0
    if not target.is_dir():
        return 0
    known = {r["id"]: r["status"] for r in rt.db.connection().execute("SELECT id, status FROM backups")}
    added = 0
    for d in sorted(target.iterdir()):
        if not SET_RE.match(d.name) or (d.name in known and known[d.name] != "incomplete"):
            continue
        idx = _read_index(d)
        if idx is None:
            continue
        status = idx.get("status") if idx.get("status") in ("ok", "partial") else "ok"
        apps = idx.get("apps") or []
        size = sum(_size(f) for f in idx["files"])
        # a set that holds the manager is a full set; an index does not carry the word "all", only its files
        files = [f.get("file") for f in idx["files"] if isinstance(f, dict)]
        scope = "all" if not apps or "manager.tar.gz" in files else ",".join(apps)
        if d.name in known:  # the restored set: its final status, size, scope and path, from the index
            _upsert(rt, d.name, path=str(d), size=size, status=status, scope=scope)
            continue
        _upsert(
            rt, d.name, ts=idx.get("started_at") or now_iso(), scope=scope,
            path=str(d), size=size, status=status, pinned=int(bool(idx.get("pinned"))),
        )  # fmt: skip
        added += 1
    return added


def list_sets(rt: Any) -> list[dict[str, Any]]:
    """Return every set, newest first, with ``apps`` and ``finished_at`` from its index (or ``None``).

    ``encrypted`` and ``key_id`` come from the same index; a set made while encryption was off is
    listed as plain and stays plain (ADR-067).
    """
    reindex(rt)
    out = []
    for r in rt.db.connection().execute("SELECT * FROM backups ORDER BY id DESC"):
        idx = _read_index(Path(r["path"])) if r["path"] else None
        kid = idx.get("key_id") if idx else None
        out.append({
            "id": r["id"], "status": r["status"], "apps": idx.get("apps") if idx else None,
            "path": r["path"], "size": r["size"], "started_at": r["ts"],
            "finished_at": idx.get("finished_at") if idx else None,
            "pinned": bool(r["pinned"]), "retention_class": r["retention_class"],
            "encrypted": bool(idx and (idx.get("encrypted") or kid)), "key_id": kid,
        })  # fmt: skip
    return out


def run_backup(rt: Any, apps: list[str] | None = None, *, pinned: bool = False,
               label: str | None = None, actor: str = "operator") -> int:  # fmt: skip
    """Queue ``backup.run`` and return its id; a queued or running one's id is returned instead."""
    params = {"apps": apps or [], "pinned": pinned, "label": label, "actor": actor}
    try:
        return rt.runner.submit(KIND, params, actor=actor)
    except JobConflict:
        row = rt.db.connection().execute(
            "SELECT id FROM jobs WHERE kind = ? AND status IN ('queued','running') ORDER BY id LIMIT 1",
            (KIND,)).fetchone()  # fmt: skip
        if row is None:
            return rt.runner.submit(KIND, params, actor=actor)
        return int(row["id"])


def schedule_trigger(settings: Settings) -> Daily | None:
    """Return the ``backups.schedule`` trigger (``None`` disables it)."""
    at = settings.backups.schedule
    return None if at is None else Daily(at, jitter=JITTER_SECONDS)


def register_schedule(scheduler: Any) -> None:
    """Schedule the nightly backup; the actor is ``scheduler``."""
    scheduler.register("backups.run", schedule_trigger, lambda rt: run_backup(rt, actor="scheduler"))


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
