"""v1's cert output dir: saved at step 0, written back at the end of a rollback (WP-183, RISKS R71).

v1's cert dumper (a third-party ``:latest`` image, ``traefik_cert_dumper``) dumps every certificate in v1's ACME
store into its output dir (the host bind on ``/output``). v1's cert consumers (Plex, Stalwart, ...) mount that dir.
A rollback recreates the dumper, and its first dump decides which leaf each domain gets. When the store holds an
expired and a current leaf for one domain, either can come out: on host B run 11 the dumper wrote the expired one,
and Plex served it after the rollback. Stackhull never writes the ACME store.

Step 0 (``capture``) copies each output dir into ``<run>/v1/cert_output/<nn>/``. A dir that is a symlink is
resolved once and its target is copied (the manifest keeps both); a target that cannot be resolved or is not a
sane dir is ``unprotected_symlink``. The copy holds the bytes only and is tightened to 0600 like the rest of the
snapshot. ``<run>/v1/cert_output.json`` records each entry's type, mode, owner, mtime and size (link targets too),
plus the dir's dumpers and consumers. ``index.json`` gets the summary.

At the end of a rollback (``restore``), and only for a dir whose dumper this run stopped or removed:

* the dumper is left running. Its first dump is waited for: some file newer than the dumper's ``StartedAt``
  (at most ``DUMP_WAIT`` seconds), then a quiet window (``QUIET`` seconds unchanged). A quiet dir alone is not a
  dump: the dumper may not have started writing yet. With no fresh dump seen, the restore still runs, adds one
  extra quiet window to its check and says so (``restored_no_dump_seen``, a checklist item);
* free space for every file to rewrite (plus a margin) is checked before anything is touched;
* the saved tree is written back exactly: entries that are not in the copy are removed, inside that dir only,
  files are rewritten in place (one write, flushed and fsynced; the inode stays), and modes, owners and mtimes
  are set back. No symlink inside the dir is followed;
* after a quiet window the dir is compared with the copy (bytes, link targets, modes, and owners when running as
  root); if the dumper wrote it again, the restore is repeated, up to ``TRIES`` times;
* the consumers that are running are restarted and waited for (``CONSUMER_WAIT`` seconds each), so they load
  the restored files.

Holding the dumper back until after the restore would not help: it dumps on every start. Names, paths and counts
only in the ledger and the log (S1); never file bytes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import time
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.core.safecopy import low_mode
from stackhull.migrate.v1_names import V1_NAMES

DUMPER_OUTPUT = "/output"  # traefik-certs-dumper's output dir in v1's certdumper service
SNAP_DIR = "cert_output"  # <run>/v1/cert_output/<nn>/: the copied trees
MANIFEST = "cert_output.json"  # <run>/v1/cert_output.json: entries and their attributes
MAX_ENTRIES = 5000  # a cert output dir holds a few files per domain; more is not a dumper's dir
MAX_BYTES = 64 * 1024 * 1024
QUIET = 15.0  # seconds the output dir must stay unchanged to count as settled
SETTLE_MAX = 180.0  # seconds a settle may take before the restore gives up
DUMP_WAIT = 180.0  # seconds to wait for the recreated dumper's first dump (a file newer than its StartedAt)
CONSUMER_WAIT = 60.0  # seconds a restarted consumer may take to be running again
CAPTURE_RETRY = 2.0  # seconds before step 0 copies a dir again that changed under it (FileNotFoundError)
SPACE_MARGIN = 1024 * 1024  # free bytes kept beyond what the restore writes (at least; 10 % when that is more)
POLL = 2.0
TRIES = 3  # restores of one dir before the dumper counts as rewriting it
HINT = ("v1's cert output {dir} could not be restored ({code}): copy the files back from {copy} "
        "(their modes and owners are in {manifest}) or run the rollback again, then restart {consumers}")  # fmt: skip
NO_COPY_HINT = "check the certs Plex/Stalwart serve; this snapshot predates the cert-output copy"
NOT_SAVED_HINT = ("v1's cert output {dir} was not saved at step 0 ({status}), so the rollback could not write it "
                  "back and a re-run cannot either: check the certs Plex/Stalwart serve")  # fmt: skip
NO_DUMP_HINT = ("the cert dumper had not re-dumped yet when v1's cert output {dir} was written back; if Plex/Stalwart "
                "later serve an expired cert, copy the files back from {copy} (modes and owners in {manifest}) and "
                "restart {consumers}")  # fmt: skip
clock: Callable[[], float] = time.monotonic  # test seams
sleep: Callable[[float], None] = time.sleep
disk_free: Callable[[Path], int] = lambda p: shutil.disk_usage(p).free  # noqa: E731
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)  # O_BINARY: no newline translation on Windows
_TRAEFIK = {k.lower() for k, v in V1_NAMES.items() if v == "traefik"}
_SYSTEM = ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/sbin", "/sys", "/usr")
_TS = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$")


class CertOutputError(Exception):
    """The restore of a cert output dir failed; ``code`` is a short class."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def is_dumper(name: str) -> bool:
    """Whether ``name`` is v1's cert dumper (``edge.edge_names`` and the dry-run use the same test)."""
    low = name.lstrip("/").lower()
    return "cert" in low and "dump" in low


def _binds(info: dict[str, Any]) -> list[dict[str, Any]]:
    return [m for m in info.get("Mounts") or [] if m.get("Type") == "bind" and m.get("Source")]


def output_dirs(info: dict[str, Any]) -> list[str]:
    """Return the host dirs a dumper's inspect binds on ``/output``."""
    return [str(m["Source"]) for m in _binds(info) if m.get("Destination") == DUMPER_OUTPUT]


def _posix(path: str | Path) -> str:
    return os.path.realpath(path).replace("\\", "/")


def _inside(path: str, base: str) -> bool:
    """``dryrun._inside``'s test (realpath'd, ``/``-separated); not imported, dryrun imports this module."""
    p, b = _posix(path), _posix(base)
    return p == b or p.startswith(b.rstrip("/") + "/")


def _is_top(p: str) -> bool:
    """Whether the ``/``-separated real path ``p`` is a filesystem root (``/``, ``C:/``)."""
    return p.rstrip("/") == "" or re.fullmatch(r"[A-Za-z]:/?", p) is not None


def sane_dir(path: str | Path, forbidden: Iterable[str] = ()) -> bool:
    """Return whether the real path of ``path`` is a dir a restore may write.

    It must be absolute, two levels deep at least, not a system dir or inside one, and not one of ``forbidden``
    (v1's data and config roots).
    """
    if not os.path.isabs(path):
        return False
    p = _posix(path).rstrip("/")
    parts = [x for x in PurePosixPath(re.sub(r"^[A-Za-z]:", "", p)).parts if x != "/"]
    if _is_top(p) or len(parts) < 2 or any(p == s or p.startswith(s + "/") for s in _SYSTEM):
        return False
    return p not in {_posix(f).rstrip("/") for f in forbidden if f}


def discover(inspects: dict[str, dict[str, Any]], *, parent_ok: Iterable[str] = (),
             forbidden: Iterable[str] = ()) -> list[dict[str, Any]]:  # fmt: skip
    """Return ``{dir, dumpers, consumers}`` per dumper output dir, from v1 containers' inspect dicts.

    A consumer is any other v1 container (not a dumper, not Traefik) with a bind on the dir or inside it. A bind
    that holds the dir (v1's SFTPGo mounts ``shared``) counts only for a container in ``parent_ok`` (the dry-run's
    cert consumers). A bind of ``/`` or of a ``forbidden`` root (v1's data root) never counts.
    """
    ok, never = set(parent_ok), {_posix(f) for f in forbidden if f}
    found: dict[str, dict[str, Any]] = {}
    for name, info in sorted(inspects.items()):
        if is_dumper(name):
            for src in output_dirs(info):
                found.setdefault(src, {"dir": src, "dumpers": [], "consumers": []})["dumpers"].append(name)
    for f in found.values():
        for name, info in sorted(inspects.items()):
            if is_dumper(name) or name.lstrip("/").lower() in _TRAEFIK:
                continue
            for m in _binds(info):
                src = _posix(m["Source"])
                if _is_top(src) or src in never:
                    continue
                if _inside(m["Source"], f["dir"]) or (name in ok and _inside(f["dir"], m["Source"])):
                    f["consumers"].append(name)
                    break
    return [found[k] for k in sorted(found)]


def _raise(exc: OSError) -> None:
    raise exc


def _kind(st: os.stat_result) -> str:
    if stat.S_ISLNK(st.st_mode):
        return "link"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "file" if stat.S_ISREG(st.st_mode) else "other"


def walk(top: Path) -> list[tuple[str, str, os.stat_result]]:
    """Return ``(relative path, kind, lstat)`` of ``top`` (as ``.``) and everything below it, parents first.

    Symlinks are entries, never followed. An unreadable dir raises ``OSError``.
    """
    out = [(".", "dir", os.lstat(top))]
    for base, dirs, files in os.walk(top, followlinks=False, onerror=_raise):
        dirs.sort()
        rel_base = Path(base).relative_to(top)
        keep = []
        for name in [*dirs, *sorted(files)]:
            st = os.lstat(os.path.join(base, name))
            kind = _kind(st)
            out.append(((rel_base / name).as_posix(), kind, st))
            if kind == "dir":
                keep.append(name)
        dirs[:] = keep
    return out


def measure(path: str | Path) -> tuple[int, int] | None:
    """Return ``(files, bytes)`` under ``path``, or ``None`` when it is not a readable, sane dir.

    A symlinked dir is measured at its target; read-only, lstat only.
    """
    p = Path(path)
    try:
        if p.is_symlink():
            p = Path(os.path.realpath(p))
        if p.is_symlink() or not p.is_dir() or not sane_dir(p):
            return None
        items = walk(p)
    except OSError:
        return None
    files = [st for _, kind, st in items if kind == "file"]
    return len(files), sum(st.st_size for st in files)


def _record(rel: str, kind: str, st: os.stat_result) -> dict[str, Any]:
    return {"path": rel, "type": kind, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
            "mtime_ns": st.st_mtime_ns}  # fmt: skip


def resolve(f: dict[str, Any], forbidden: Iterable[str] = ()) -> dict[str, Any]:
    """Return ``{link, target}`` for the dir (a symlink is resolved once), or ``{status}`` when it cannot be used."""
    top = Path(f["dir"])
    if top.is_symlink():
        target = os.path.realpath(top)
        link = {"link": True, "target": target}
        if os.path.islink(target) or not os.path.isdir(target) or not sane_dir(target, forbidden):
            return {**link, "status": "unprotected_symlink"}
        return link
    if not top.is_dir():
        return {"status": "missing"}
    if not sane_dir(top, forbidden):
        return {"status": "unsafe_dir"}
    return {"link": False, "target": str(top)}


def _copy_one(f: dict[str, Any], dest: Path, forbidden: Iterable[str]) -> dict[str, Any]:
    """Copy one output dir into ``dest``; return the manifest fields (``status`` and, when saved, ``entries``)."""
    where = resolve(f, forbidden)
    if "status" in where:
        return where
    top = Path(where["target"])
    items = walk(top)
    size = sum(st.st_size for _, kind, st in items if kind == "file")
    if len(items) > MAX_ENTRIES or size > MAX_BYTES:
        return {**where, "status": "too_large", "entries_seen": len(items), "bytes": size}
    entries = []
    dest.mkdir(parents=True)
    for rel, kind, st in items:
        if kind == "other":  # sockets, fifos, devices: a dumper writes none
            continue
        rec = _record(rel, kind, st)
        if kind == "dir" and rel != ".":
            (dest / rel).mkdir()
        elif kind == "file":
            shutil.copyfile(top / rel, dest / rel, follow_symlinks=False)
            rec["size"] = st.st_size
        elif kind == "link":
            rec["target"] = os.readlink(top / rel)
        entries.append(rec)
    return {**where, "status": "saved", "entries": entries, "bytes": size}


def summary(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the manifest without its entries (``index.json``, the log, the ledger)."""
    return {"status": manifest.get("status"), "folders": [
        {k: v for k, v in f.items() if k != "entries"} | {"files": sum(e["type"] == "file" for e in f.get("entries") or [])}
        for f in manifest.get("folders") or []
    ]}  # fmt: skip


def capture(snap_root: Path, inspects: dict[str, dict[str, Any]], log: Callable[[str], None] | None = None, *,
            parent_ok: Iterable[str] = (), forbidden: Iterable[str] = ()) -> dict[str, Any]:  # fmt: skip
    """Copy each dumper output dir into the snapshot; return the summary. v1 is only read.

    ``status`` is ``none`` (no dumper output), ``saved`` (every dir copied) or ``partial``. A dir that cannot be
    copied (missing, a symlink to no sane dir, too large, unreadable) is recorded with its reason and does not fail
    step 0. A dir that changes under the copy (``FileNotFoundError``) is copied once more after ``CAPTURE_RETRY``.
    """
    say = log or (lambda _m: None)
    root, forbidden = Path(snap_root), [f for f in forbidden if f]
    shutil.rmtree(root / SNAP_DIR, ignore_errors=True)
    folders = []
    for i, f in enumerate(discover(inspects, parent_ok=parent_ok, forbidden=forbidden), 1):
        rec = {**f, "copy": f"{SNAP_DIR}/{i:02d}"}
        for attempt in (1, 2):
            try:
                rec |= _copy_one(f, root / rec["copy"], forbidden)
                break
            except FileNotFoundError as exc:
                shutil.rmtree(root / rec["copy"], ignore_errors=True)
                if attempt == 1:
                    say(f"cert output {rec['dir']}: changed during the copy; copying it again")
                    sleep(CAPTURE_RETRY)
                    continue
                rec |= {"status": "failed", "reason": type(exc).__name__}
            except OSError as exc:
                shutil.rmtree(root / rec["copy"], ignore_errors=True)
                rec |= {"status": "failed", "reason": type(exc).__name__}
                break
        folders.append(rec)
        files = sum(e["type"] == "file" for e in rec.get("entries") or [])
        via = f" (a symlink to {rec['target']})" if rec.get("link") else ""
        say(f"cert output {rec['dir']}{via}: {rec['status']}" + (f" ({files} files, {rec.get('bytes', 0)} bytes)"
                                                                 if rec["status"] == "saved" else ""))  # fmt: skip
    status = "none" if not folders else "saved" if all(f["status"] == "saved" for f in folders) else "partial"
    manifest = {"status": status, "folders": folders}
    atomic_write(root / MANIFEST, json.dumps(manifest, indent=1, sort_keys=True).encode(), 0o600)
    if not folders:
        say("cert output: v1 has no cert dumper output dir; nothing to save")
    return summary(manifest)


def load(snap_root: Path) -> dict[str, Any] | None:
    """Return the snapshot's cert output manifest, or ``None`` when it has none (a snapshot from before WP-183)."""
    try:
        doc = json.loads((Path(snap_root) / MANIFEST).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def touched_dumpers(facts: dict[str, Any]) -> set[str]:
    """Return the dumpers this run stopped (step 6, ``edge.stopping``) or removed (step 10, ``removed``)."""
    stopped = (facts.get("edge") or {}).get("stopping") or []
    return {n for n in [*stopped, *(facts.get("removed") or {})] if is_dumper(str(n))}


def _signature(top: Path) -> Any:
    try:
        return tuple((rel, kind, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid)
                     for rel, kind, st in walk(top))  # fmt: skip
    except OSError as exc:
        return ("error", type(exc).__name__)


def settle(top: Path, *, quiet: float | None = None, limit: float | None = None) -> bool:
    """Return True once nothing under ``top`` changed for ``quiet`` seconds; False when ``limit`` runs out first."""
    quiet = QUIET if quiet is None else quiet
    limit = SETTLE_MAX if limit is None else limit
    start = since = clock()
    last = _signature(top)
    while clock() - since < quiet:
        if clock() - start >= limit:
            return False
        sleep(POLL)
        cur = _signature(top)
        if cur != last:
            last, since = cur, clock()
    return True


def started_ns(value: Any) -> int | None:
    """Return Docker's ``State.StartedAt`` (RFC 3339, nanoseconds) as epoch nanoseconds, or ``None``."""
    m = _TS.match(str(value or ""))
    if not m or m[1].startswith("0001-"):
        return None
    base = datetime.fromisoformat(m[1] + ("+00:00" if m[3] in (None, "Z") else m[3]))
    return int(base.timestamp()) * 1_000_000_000 + int((m[2] or "")[:9].ljust(9, "0"))


def fresh_dump(top: Path, since_ns: int) -> bool:
    """Whether a file under ``top`` was written at or after ``since_ns`` (the dumper's start)."""
    try:
        return any(kind == "file" and st.st_mtime_ns >= since_ns for _, kind, st in walk(top))
    except OSError:
        return False


def wait_dump(top: Path, since_ns: int, *, limit: float | None = None) -> bool:
    """Wait until the dumper wrote ``top`` after ``since_ns``; False when ``limit`` (``DUMP_WAIT``) runs out."""
    limit = DUMP_WAIT if limit is None else limit
    start = clock()
    while not fresh_dump(top, since_ns):
        if clock() - start >= limit:
            return False
        sleep(POLL)
    return True


def _safe_rel(rel: str) -> str:
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts:
        raise CertOutputError("bad_manifest", f"entry {rel!r} leaves the dir")
    return p.as_posix()


def _lkind(p: Path) -> str | None:
    try:
        return _kind(os.lstat(p))
    except FileNotFoundError:
        return None


def _same(a: Path, b: Path) -> bool:
    try:
        if os.lstat(a).st_size != os.lstat(b).st_size:
            return False
        return a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def _write(src: Path, dst: Path) -> None:
    """Write ``src``'s bytes into ``dst`` in place (same inode: a single-file bind mount keeps seeing it).

    The whole content goes in one buffered write, then flush and fsync, so the truncated window is as short as
    the write itself; ``restore_tree`` checked the free space first.
    """
    data = src.read_bytes()
    exists = _lkind(dst) == "file"
    flags = (os.O_WRONLY | os.O_TRUNC | _NOFOLLOW) if exists else (os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW)
    fd = os.open(dst, flags, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _set_attrs(p: Path, e: dict[str, Any], counts: dict[str, int]) -> None:
    """Give ``p`` the recorded owner, mode and mtime; count what changed (and owners a non-root run could not set)."""
    st = os.lstat(p)
    link = e["type"] == "link"
    if hasattr(os, "chown") and (st.st_uid, st.st_gid) != (e["uid"], e["gid"]):
        try:
            os.chown(p, e["uid"], e["gid"], follow_symlinks=False)
            counts["attrs"] += 1
        except PermissionError:  # not root: the owner stays (the manager runs as root)
            counts["owners_skipped"] += 1
    if not link and stat.S_IMODE(os.lstat(p).st_mode) != e["mode"]:
        try:
            os.chmod(p, e["mode"])
        except PermissionError:  # a setuid/setgid bit under RestrictSUIDSGID=yes (WP-113): the rwx bits only
            os.chmod(p, low_mode(e["mode"]))
        counts["attrs"] += 1
    if os.lstat(p).st_mtime_ns != e["mtime_ns"] and (not link or os.utime in os.supports_follow_symlinks):
        os.utime(p, ns=(st.st_atime_ns, e["mtime_ns"]), follow_symlinks=not link)
        counts["attrs"] += 1


def _free_at(top: Path) -> int:
    p = top
    while not p.exists() and p.parent != p:
        p = p.parent
    return int(disk_free(p))


def _needed(top: Path, copy: Path, want: dict[str, dict[str, Any]]) -> int:
    """Return the bytes the restore writes; raise ``copy_damaged`` when the copy lacks a file or its size is off."""
    need = 0
    for rel, e in want.items():
        if e["type"] != "file":
            continue
        try:
            st = os.lstat(copy / rel)
        except FileNotFoundError:
            raise CertOutputError("copy_damaged", f"{rel} is missing from the saved copy") from None
        if not stat.S_ISREG(st.st_mode) or st.st_size != e.get("size", st.st_size):
            raise CertOutputError("copy_damaged", f"{rel} in the saved copy is not the file step 0 recorded")
        p = top / rel
        if _lkind(p) != "file" or not _same(copy / rel, p):
            need += st.st_size
    return need


def restore_tree(top: Path, copy: Path, entries: list[dict[str, Any]]) -> dict[str, int]:
    """Make ``top`` exactly the saved tree: remove what is not in it, write what differs, set the attributes back.

    Nothing outside ``top`` is touched and no symlink is followed. Before anything changes, the saved copy is
    checked and the free space on ``top``'s filesystem must cover every file to write plus a margin
    (``no_space``). Returns the counts ``removed``, ``written``, ``attrs`` and ``owners_skipped``.
    """
    top = Path(top)
    if not top.is_absolute() or top == Path(top.anchor) or top.is_symlink() or not sane_dir(top):
        raise CertOutputError("bad_dir", f"{top} is not a dir the restore may write")
    want = {_safe_rel(e["path"]): e for e in entries}
    if _lkind(top) not in (None, "dir"):
        raise CertOutputError("bad_dir", f"{top} is not a dir")
    need = _needed(top, copy, want)
    free = _free_at(top)
    if free < need + max(SPACE_MARGIN, need // 10):
        raise CertOutputError("no_space", f"{need} bytes to write, {free} bytes free")
    counts = {"removed": 0, "written": 0, "attrs": 0, "owners_skipped": 0}
    if _lkind(top) is None:
        top.mkdir(parents=True, mode=0o700)
        counts["written"] += 1
    for base, dirs, files in os.walk(top, topdown=False, followlinks=False, onerror=_raise):
        for name in [*files, *dirs]:
            p = Path(base, name)
            rel, kind = p.relative_to(top).as_posix(), _lkind(p)
            w = want.get(rel)
            if kind is None or (w is not None and w["type"] == kind):
                continue
            if kind == "dir":
                shutil.rmtree(p)
            else:
                p.unlink()
            counts["removed"] += 1
    for rel, e in want.items():
        p = top if rel == "." else top / rel
        kind = _lkind(p)
        if e["type"] == "dir":
            if kind != "dir":
                p.mkdir(mode=0o700)
                counts["written"] += 1
        elif e["type"] == "file":
            if kind != "file" or not _same(copy / rel, p):
                _write(copy / rel, p)
                counts["written"] += 1
        elif e["type"] == "link" and (kind != "link" or os.readlink(p) != e["target"]):
            if kind is not None:
                p.unlink()
            os.symlink(e["target"], p)
            counts["written"] += 1
    for rel, e in reversed(list(want.items())):  # children first, so a dir's mtime is set after its entries
        _set_attrs(top if rel == "." else top / rel, e, counts)
    return counts


def matches(top: Path, copy: Path, entries: list[dict[str, Any]]) -> bool:
    """Return whether ``top`` holds exactly the saved entries.

    Compared: bytes, link targets, modes (the rwx-only fallback too) and, when running as root, owners. Modes are
    not compared on Windows; mtimes never (the dumper's rewrite of identical bytes is harmless).
    """
    try:
        live = {rel: (kind, st) for rel, kind, st in walk(Path(top))}
    except OSError:
        return False
    if {rel: kind for rel, (kind, _) in live.items()} != {e["path"]: e["type"] for e in entries}:
        return False
    owners, modes = _is_root(), os.name != "nt"
    for e in entries:
        p, st = Path(top) / e["path"], live[e["path"]][1]
        if e["type"] == "file" and not _same(Path(copy) / e["path"], p):
            return False
        if e["type"] == "link" and os.readlink(p) != e["target"]:
            return False
        if modes and e["type"] != "link" and stat.S_IMODE(st.st_mode) not in (e["mode"], low_mode(e["mode"])):
            return False
        if owners and (st.st_uid, st.st_gid) != (e["uid"], e["gid"]):
            return False
    return True


def _state(docker: Any, name: str) -> dict[str, Any]:
    return (docker.inspect_container(name) or {}).get("State") or {}


def _running(docker: Any, name: str) -> bool:
    return bool(_state(docker, name).get("Running"))


def _wait_running(docker: Any, name: str) -> bool:
    start = clock()
    while not _running(docker, name):
        if clock() - start >= CONSUMER_WAIT:
            return False
        sleep(POLL)
    return True


def restart_consumers(docker: Any, names: list[str], log: Callable[[str], None]) -> tuple[list[str], list[str]]:
    """Restart each running consumer; return ``(restarted, failed)``.

    Each is ``v1_stop`` then ``v1_start``, then waited for up to ``CONSUMER_WAIT`` s to run. A consumer that is not
    running stays as it is: rollback brought it back in its v1 state.
    """
    done, bad = [], []
    for name in names:
        if not _running(docker, name):
            log(f"cert output: {name} is not running; not restarted")
            continue
        try:
            docker.v1_stop(name)
            docker.v1_start(name)
        except Exception:  # recorded and reported by name
            log(f"cert output: {name} could not be restarted")
            bad.append(name)
            continue
        if _wait_running(docker, name):
            done.append(name)
        else:
            log(f"cert output: {name} is not running {CONSUMER_WAIT:.0f} s after its restart")
            bad.append(name)
    return done, bad


def _restore_one(env: Any, snap: Path, f: dict[str, Any]) -> dict[str, Any]:
    docker, say = env.rt.docker, env.ctx.log
    top, copy, entries = Path(f.get("target") or f["dir"]), snap / f["copy"], f.get("entries") or []
    if f.get("link") and _posix(f["dir"]) != _posix(top):
        raise CertOutputError("link_changed", f"{f['dir']} no longer points to {top}")
    live = [d for d in f.get("dumpers") or [] if _running(docker, d)]
    seen = True
    if live:
        since = [s for d in live if (s := started_ns(_state(docker, d).get("StartedAt"))) is not None]
        seen = bool(since) and wait_dump(top, max(since))
        if not seen:
            say(f"cert output {top}: no fresh dump from the cert dumper within {DUMP_WAIT:.0f} s; restoring anyway")
        elif not settle(top):
            raise CertOutputError("dumper_busy", f"{top} did not settle within {SETTLE_MAX:.0f} s")
    for attempt in range(1, TRIES + 1):
        counts = restore_tree(top, copy, entries)
        # no dump seen: one extra quiet window
        if (not live or (settle(top) and (seen or settle(top)))) and matches(top, copy, entries):
            break
        say(f"cert output {top}: changed again after the restore (try {attempt} of {TRIES})")
    else:
        raise CertOutputError("rewritten", f"the dumper keeps rewriting {top}")
    say(f"cert output {top}: restored ({counts['written']} written, {counts['removed']} removed, "
        f"{counts['attrs']} attributes set back)")  # fmt: skip
    if counts["owners_skipped"]:
        say(f"warning: cert output: {counts['owners_skipped']} owners could not be set back (not running as root)")
    done, bad = restart_consumers(docker, list(f.get("consumers") or []), say)
    if done:
        say(f"cert output {top}: restarted {', '.join(done)} onto the restored files")
    if bad:
        raise CertOutputError("consumer_restart", ", ".join(bad))
    return {"dir": f["dir"], "status": "restored" if seen else "restored_no_dump_seen", "tries": attempt, **counts,
            "restarted": done}  # fmt: skip


def restore(env: Any) -> dict[str, Any]:
    """Write each saved cert output dir back after a rollback recreated its dumper; return the ledger fact.

    Every dir is tried; the first restore failure of a saved copy is raised afterwards as ``CertOutputError`` (its
    code, every failed dir in the message), so the rollback reports it and stays retryable. A dir step 0 could not
    save (or a snapshot without a copy) is a checklist item, never a failure: a re-run could not fix it.
    """
    snap, say, led = env.ledger.run_dir / "v1", env.ctx.log, env.ledger
    man = load(snap)
    if man is None:
        say("cert output: the snapshot has no copy (taken before the cert-output copy existed); v1's cert output is left as it is")
        led.add_checklist(NO_COPY_HINT)
        fact = {"status": "no_copy"}
        led.note("cert_output", fact)
        return fact
    folders = man.get("folders") or []
    if not folders:
        say("cert output: v1 had no cert dumper output dir; nothing to restore")
        fact = {"status": "none"}
        led.note("cert_output", fact)
        return fact
    touched = touched_dumpers(led.data["facts"])
    out, errors, unprotected = [], [], 0
    for f in folders:
        top = f["dir"]
        consumers = ", ".join(f.get("consumers") or []) or "its consumers"
        if not set(f.get("dumpers") or []) & touched:
            say(f"cert output {top}: this run never stopped its dumper; left as it is")
            out.append({"dir": top, "status": "untouched"})
            continue
        if f.get("status") != "saved":
            say(f"cert output {top}: not saved at step 0 ({f.get('status')}); left as the dumper wrote it")
            led.add_checklist(NOT_SAVED_HINT.format(dir=top, status=f.get("status")))
            out.append({"dir": top, "status": f"not_saved_{f.get('status')}"})
            unprotected += 1
            continue
        try:
            res = _restore_one(env, snap, f)
        except (CertOutputError, OSError) as exc:
            code = getattr(exc, "code", type(exc).__name__)
            say(f"cert output {top}: restore failed ({code}: {exc})")
            led.add_checklist(HINT.format(dir=top, code=code, copy=snap / f["copy"], manifest=snap / MANIFEST,
                                          consumers=consumers))  # fmt: skip
            out.append({"dir": top, "status": "failed", "error": code})
            errors.append((code, top))
            continue
        if res["status"] == "restored_no_dump_seen":
            led.add_checklist(NO_DUMP_HINT.format(dir=top, copy=snap / f["copy"], manifest=snap / MANIFEST,
                                                  consumers=consumers))  # fmt: skip
            unprotected += 1
        out.append(res)
    status = "failed" if errors else "partial" if unprotected else "done"
    fact = {"status": status, "folders": out}
    led.note("cert_output", fact)
    if errors:
        raise CertOutputError(errors[0][0], ", ".join(t for _, t in errors))
    return fact
