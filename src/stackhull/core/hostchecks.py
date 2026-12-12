"""OS and state-directory doctor checks (WP-09 part b; SUPPORT.md rows, SECURITY S2)."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import stat
import sys
from pathlib import Path

from stackhull.core.checks import CheckContext, CheckResult, register_check

log = logging.getLogger(__name__)

_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
_ACME_UID = 65534
# a manager restore's stage and its kept pre-restore copy (WP-23): the moved parts keep their own rules
_RESTORE_DIR = re.compile(r"^\.(?:pre-)?restore-\d{8}T\d{6}Z$")
_MAX_LISTED = 8
# WP-341: a WAL this large means the nightly checkpoint is being starved by a long-lived reader or writer
WAL_WARN_BYTES = 256 * 1024 * 1024
# The first CPython of each line with the tarfile extraction-filter fixes (CVE-2025-4517, CVE-2025-4330,
# CVE-2025-4138, CVE-2024-12718, CVE-2025-4435): a restore extracts archives as root (WP-23). install.sh
# refuses a 3.12 below PYTHON_FLOORS[(3, 12)]; a later line than the newest listed has them from its start.
PYTHON_FLOORS = {(3, 12): (3, 12, 11), (3, 13): (3, 13, 4)}


def _uname(ctx: CheckContext, flag: str) -> str | None:
    out = ctx.host.run(["uname", flag])
    return out[1].strip() if out and out[0] == 0 and out[1].strip() else None


def check_systemd(ctx: CheckContext) -> CheckResult:
    """``/run/systemd/system`` must be a directory (the manager runs as a unit)."""
    out = ctx.host.run(["test", "-d", "/run/systemd/system"])
    if out is not None and out[0] == 0:
        return CheckResult("os.systemd", "ok", "systemd is running")
    return CheckResult("os.systemd", "fail", "systemd is required",
                       "Stackhull runs as a systemd service.")  # fmt: skip


def check_arch(ctx: CheckContext) -> CheckResult:
    """Require an amd64 or arm64 CPU."""
    machine = _uname(ctx, "-m") or "unknown"
    arch = _ARCH.get(machine.lower())
    if arch is None:
        return CheckResult("os.arch", "fail",
                           f"CPU architecture {machine} is not supported. Supported: amd64, arm64.",
                           data={"arch": machine})  # fmt: skip
    return CheckResult("os.arch", "ok", f"CPU architecture {arch}", data={"arch": arch})


def check_root(ctx: CheckContext) -> CheckResult:
    """Require an effective uid of 0."""
    if ctx.host.geteuid() == 0:
        return CheckResult("os.root", "ok", "running as root")
    return CheckResult("os.root", "fail", "Run as root (sudo).")


def check_kernel(ctx: CheckContext) -> CheckResult:
    """Report the kernel release; Docker's own floor decides (SUPPORT.md)."""
    release = _uname(ctx, "-r")
    return CheckResult("os.kernel", "ok", f"kernel {release or 'unknown'}", data={"release": release})


def check_time_sync(ctx: CheckContext) -> CheckResult:
    """Report NTP synchronisation: a TOTP admin is locked out once the clock drifts past 30 s (R56)."""
    out = ctx.host.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    state = out[1].strip().lower() if out is not None and out[0] == 0 else ""
    if state == "yes":
        return CheckResult("os.time_sync", "ok", "the clock is NTP-synchronised")
    if state != "no":
        return CheckResult("os.time_sync", "warn", "time synchronisation state unknown",
                           "install systemd-timesyncd or chrony and check `timedatectl`")  # fmt: skip
    return CheckResult("os.time_sync", "warn", "the host clock is not NTP-synchronised",
                       "enable systemd-timesyncd or chrony; a clock off by more than about 30 s "
                       "locks a TOTP admin out")  # fmt: skip


def python_result(implementation: str, version: tuple[int, ...]) -> CheckResult:
    """``python.version`` for an interpreter: a CPython below its line's floor (or not CPython) warns."""
    v = tuple(version[:3])
    text = ".".join(map(str, v))
    floor = PYTHON_FLOORS.get(v[:2], v if v[:2] > max(PYTHON_FLOORS) else min(PYTHON_FLOORS.values()))
    data = {"implementation": implementation, "version": text, "floor": ".".join(map(str, floor))}
    if implementation == "cpython" and v >= floor:
        return CheckResult("python.version", "ok", f"CPython {text}", data=data)
    summary = (f"CPython {text} is below {data['floor']}, which has the tarfile extraction fixes"
               if implementation == "cpython" else
               f"{implementation} {text} is not CPython; the tarfile extraction fixes are known for CPython only")  # fmt: skip
    return CheckResult("python.version", "warn", summary,
                       "a restore extracts archives as root; re-run install.sh for a current uv-managed CPython "
                       f"3.12 (--python needs CPython {data['floor']} or newer)", data)  # fmt: skip


def check_python(ctx: CheckContext) -> CheckResult:
    """Report the running interpreter against ``PYTHON_FLOORS`` (WP-104, WP-42 AUD-6)."""
    return python_result(sys.implementation.name, tuple(sys.version_info[:3]))


def _rule(parts: tuple[str, ...], is_dir: bool, pgid: int) -> tuple[tuple[int, ...], int | None, int | None]:
    """Return ``(allowed modes, required gid, required uid)`` for a path under the state dir."""
    if len(parts) >= 3 and parts[0] == "stacks" and parts[2] == "files":
        return ((0o750,) if is_dir else (0o640, 0o750)), pgid, None
    # an update's snapshot copies stacks/<app>/ verbatim so a rollback restores files/ exactly
    if len(parts) >= 5 and parts[0] == "snapshots" and parts[3:5] == ("stack", "files"):
        return ((0o750,) if is_dir else (0o640, 0o750)), pgid, None
    # the net.segment migration's copies (snapshots/_netseg/<app>/) do the same for its revert (WP-291)
    if len(parts) >= 4 and parts[0] == "snapshots" and parts[1] == "_netseg" and parts[3] == "files":
        return ((0o750,) if is_dir else (0o640, 0o750)), pgid, None
    if parts and parts[0] == "certs":
        return ((0o750,) if is_dir else (0o640,)), pgid, None
    if parts[:2] == ("acme", "webroot"):
        return (0o755,), None, _ACME_UID
    if parts[:2] == ("acme", "lego"):  # lego's data dir: it runs as 65534 (certs/lego.py acme_dirs)
        return ((0o700,) if is_dir else (0o600,)), None, _ACME_UID
    if len(parts) >= 3 and parts[:2] == ("acme", "run"):  # a DNS-01 run's token file, lego's while it runs
        return ((0o700,) if is_dir else (0o400, 0o600)), None, _ACME_UID
    return ((0o700,) if is_dir else (0o600,)), None, None


def check_perms(ctx: CheckContext) -> CheckResult:
    """Walk the state dir with ``lstat``: modes, owners and symlinks (S2)."""
    root, uid, pgid = ctx.paths.root, ctx.host.geteuid(), ctx.settings.media.pgid
    bad: list[dict[str, str]] = []
    checked = 0
    stack = [(root, ())]
    while stack:
        path, parts = stack.pop()
        try:
            st = os.lstat(path)
        except OSError:
            if not parts:
                return CheckResult("state.perms", "fail", f"state dir {root} is missing")
            continue
        rel = "/".join(parts) or "."
        rp = parts[1:] if len(parts) > 1 and _RESTORE_DIR.match(parts[0]) else parts
        if stat.S_ISLNK(st.st_mode):
            if not (len(rp) == 3 and rp[0] == "certs" and rp[2] == "current"):
                bad.append({"path": rel, "mode": "symlink", "expected": "no symlink"})
            continue
        checked += 1
        is_dir = stat.S_ISDIR(st.st_mode)
        modes, gid, owner = _rule(rp, is_dir, pgid)
        mode = stat.S_IMODE(st.st_mode)
        owner = uid if owner is None else owner
        if mode not in modes or st.st_uid != owner or (gid is not None and st.st_gid != gid):
            have, want = f"{mode:04o}", " or ".join(f"{m:04o}" for m in modes)
            if st.st_uid != owner or (gid is not None and st.st_gid != gid):  # the mode alone would read "0700, expected 0700"
                have += f" {st.st_uid}:{st.st_gid}"
                want += f" {owner}:{'*' if gid is None else gid}"
            bad.append({"path": rel, "mode": have, "expected": want})
        if is_dir and rp[:2] != ("acme", "webroot"):  # lego's tokens are public by design
            try:
                names = sorted(os.listdir(path))
            except OSError:
                continue
            stack.extend((path / n, (*parts, n)) for n in reversed(names))
    if not bad:
        return CheckResult("state.perms", "ok", f"{checked} paths have the expected modes",
                           data={"checked": checked, "bad": []})  # fmt: skip
    shown = "; ".join(f"{b['path']} is {b['mode']}, expected {b['expected']}" for b in bad[:_MAX_LISTED])
    more = f" (+{len(bad) - _MAX_LISTED} more)" if len(bad) > _MAX_LISTED else ""
    return CheckResult("state.perms", "fail", f"{len(bad)} paths are wrong: {shown}{more}",
                       "Fix the mode with chmod or the owner with chown, or remove a stray symlink.",
                       {"checked": checked, "bad": bad})  # fmt: skip


def check_secrets(ctx: CheckContext) -> CheckResult:
    """``secrets/`` and the index must agree; only names are listed."""
    if ctx.secrets is None:
        return CheckResult("state.secrets", "warn", "the secret store is not available")
    report = ctx.secrets.verify()
    if report.ok:
        return CheckResult("state.secrets", "ok", "secret files match the index")
    parts = []
    if report.orphan_files:
        parts.append(f"files without an index row: {', '.join(report.orphan_files)}")
    if report.missing_files:
        parts.append(f"index rows without a file: {', '.join(report.missing_files)}")
    return CheckResult("state.secrets", "fail", "; ".join(parts),
                       data={"orphan_files": report.orphan_files,
                             "missing_files": report.missing_files})  # fmt: skip


def _file_bytes(path: Path) -> int:
    """Return a file's size in bytes, or 0 when it does not exist."""
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _page_counts(ctx: CheckContext) -> tuple[int, int]:
    """Return ``(freelist_count, page_size)``; open a read-only connection only when none is carried."""
    if ctx.db is not None:
        conn, close = ctx.db.connection(), False
    elif ctx.paths is not None and ctx.paths.db.is_file():
        conn, close = sqlite3.connect(ctx.paths.db.resolve().as_uri() + "?mode=ro", uri=True), True  # never writes
    else:
        raise FileNotFoundError("no database")
    try:
        return (int(conn.execute("PRAGMA freelist_count").fetchone()[0]),
                int(conn.execute("PRAGMA page_size").fetchone()[0]))
    finally:
        if close:
            conn.close()


def check_db_size(ctx: CheckContext) -> CheckResult:
    """``db.size``: the database, its ``-wal`` and its free pages, in bytes (never a path or a secret).

    It reports ``ok`` with zero counts when the database is unavailable or unreadable, so it never
    fails; the only ``warn`` is a WAL above :data:`WAL_WARN_BYTES`.
    """
    path: Path | None = Path(ctx.db.path) if ctx.db is not None else (
        ctx.paths.db if ctx.paths is not None else None)
    try:
        free_pages, page_size = _page_counts(ctx)
    except (sqlite3.Error, OSError) as exc:  # unreadable: report zero counts, never a fail
        log.warning("db.size: could not read the database: %s", type(exc).__name__)
        return CheckResult("db.size", "ok", "the database is not available",
                           data={"db_bytes": 0, "wal_bytes": 0, "free_bytes": 0})
    db_bytes = _file_bytes(path) if path is not None else 0
    wal_bytes = _file_bytes(Path(str(path) + "-wal")) if path is not None else 0
    free_bytes = free_pages * page_size
    data = {"db_bytes": db_bytes, "wal_bytes": wal_bytes, "free_bytes": free_bytes}
    if wal_bytes > WAL_WARN_BYTES:
        return CheckResult("db.size", "warn",
                           f"wal {wal_bytes} bytes is over {WAL_WARN_BYTES} bytes; the checkpoint is starved",
                           "a long-running reader or writer keeps the WAL from being truncated", data)  # fmt: skip
    return CheckResult("db.size", "ok",
                       f"db {db_bytes} bytes, wal {wal_bytes} bytes, free {free_bytes} bytes", data=data)  # fmt: skip


def _quick_check(ctx: CheckContext) -> str:
    """Return the first line of ``PRAGMA quick_check``; open a read-only connection only when none is carried."""
    if ctx.db is not None:
        conn, close = ctx.db.connection(), False
    elif ctx.paths is not None and ctx.paths.db.is_file():
        conn, close = sqlite3.connect(ctx.paths.db.resolve().as_uri() + "?mode=ro", uri=True), True  # never writes
    else:
        raise FileNotFoundError("no database")
    try:
        row = conn.execute("PRAGMA quick_check").fetchone()
        return str(row[0]) if row else ""
    finally:
        if close:
            conn.close()


def check_db_integrity(ctx: CheckContext) -> CheckResult:
    """``db.integrity``: ``PRAGMA quick_check`` on the manager database; a damaged file fails.

    A missing database is ``ok`` (nothing to check yet); a file SQLite cannot read as a database fails.
    The summary never carries a path or a row value, only whether the check passed.
    """
    hint = ("the manager database is damaged: stop the manager, keep a copy of cs.db, and restore the "
            "manager from the newest backup set whose index shows manager/cs.db as online")  # fmt: skip
    try:
        first = _quick_check(ctx)
    except FileNotFoundError:
        return CheckResult("db.integrity", "ok", "the database is not available")
    except sqlite3.OperationalError as exc:  # locked, unopenable, busy: not proof of damage (it subclasses DatabaseError)
        log.warning("db.integrity: could not check the database: %s", type(exc).__name__)
        return CheckResult("db.integrity", "warn", "the manager database could not be checked")
    except sqlite3.DatabaseError as exc:  # a file SQLite will not read as a database: damaged
        log.warning("db.integrity: the database could not be read: %s", type(exc).__name__)
        return CheckResult("db.integrity", "fail", "the manager database could not be read", hint)
    except (sqlite3.Error, OSError) as exc:
        log.warning("db.integrity: could not check the database: %s", type(exc).__name__)
        return CheckResult("db.integrity", "warn", "the manager database could not be checked")
    if first == "ok":
        return CheckResult("db.integrity", "ok", "quick_check passed")
    return CheckResult("db.integrity", "fail", "the manager database failed quick_check", hint)


register_check("os.systemd", check_systemd, order=1, phases=["setup", "doctor"])
register_check("os.arch", check_arch, order=2, phases=["setup", "doctor"])
register_check("os.root", check_root, order=3, phases=["setup", "install", "doctor"])
register_check("os.kernel", check_kernel, order=4, phases=["doctor"])
register_check("state.perms", check_perms, order=5, phases=["doctor"])
register_check("state.secrets", check_secrets, order=6, phases=["doctor"])
register_check("os.time_sync", check_time_sync, order=7, phases=["doctor"])
register_check("python.version", check_python, order=8, phases=["doctor"])
register_check("db.size", check_db_size, order=9, phases=["doctor"])
register_check("db.integrity", check_db_integrity, order=9, phases=["doctor"])
