"""Self-update by venv swap, with rollback.

The ``system.self_update`` job resolves a target, builds ``venv-<new>`` (the package pinned to the
sha256 PyPI publishes for its wheel, the dependencies by the hash-checked argv), runs ``cs selftest``
there and starts the detached finisher (``finish``) from the OLD venv.
The finisher stops the unit, backs up ``cs.db``, swaps ``current``, starts the unit and waits for
``/api/health`` to report the new version; otherwise it swaps back and restores the database.
Its outcome is a result file that ``collect_results`` turns into an activity row and an event.

Also here: the manual rollback of the last update (``selfrollback``; its result files live in
``selfupdate/rollback/`` so a version without rollback support never reads them), the cached latest-release
lookup the status and the scheduled auto-update share, the bump class, the release's upload time, the
notified/seen record and the retention of the database backups (the newest three, plus the rollback point's).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess  # nosec B404 - argv lists only, no shell
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull import __version__
from stackhull.core import activity, naming
from stackhull.core.atomic import atomic_write
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.locks import LockBusy, acquire
from stackhull.core.paths import StatePaths, ensure_dir
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core.unit import UNIT_NAME
from stackhull.notify import emit
from stackhull.updates import selftest
from stackhull.updates.install_argv import check_lock

log = logging.getLogger(__name__)

KIND = "system.self_update"
LOCK = "self_update"
HEALTH_WAIT = 120  # seconds the new (and, after a rollback, the old) version has to report healthy
SETTLE = 3  # seconds the finisher lets the job and its stream finish before stopping the daemon
FINISHER_WAIT = 300  # seconds a pending plan waits for its finisher's first line before it reads failed
PYPI_URL = "https://pypi.org/pypi/stackhull/json"
PYPI_RELEASE_URL = "https://pypi.org/pypi/stackhull/{version}/json"  # the index uv installs from
PYPI_SIMPLE_URL = "https://pypi.org/simple/stackhull/"  # the file list uv installs from (PEP 691 JSON)
_SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
_WHEEL_VERSION = re.compile(r"stackhull-([^-]+)-[^/]*\.whl")
TERMINAL = ("ok", "rolled_back", "failed")
ROLLBACK_DIR = "rollback"  # selfupdate/rollback/<ts>.json: a rollback's result
NOTICES = "notices.state"  # versions notified and notes seen (not *.json: never read as a result)
KEEP_DB_BACKUPS = 3  # selfupdate/<ts>/ database backups kept, plus the rollback point's
_TS = re.compile(r"\d{8}T\d{6}Z")
_VERSION = re.compile(r"(\d+(?:\.\d+){0,3})(?:(a|b|rc)(\d+))?(?:\+([A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*))?")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_BASE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}

Run = Callable[[list[str], dict[str, str]], "subprocess.CompletedProcess[str]"]
Health = Callable[[], "dict[str, Any] | None"]


class SelfUpdateError(RuntimeError):
    """A self-update step failed; the message is short and carries no environment values."""


def migration_running(root: Path | None = None) -> bool:
    """Return whether a migration run is running (``migrate.ledger.is_running``).

    Self-update is refused (API: 409 ``conflict``; the job) while a migration run is running.
    """
    from stackhull.migrate import ledger  # deferred: migrate imports the update path

    return ledger.is_running(root)


def install_root() -> Path:
    """``/opt/stackhull`` (prefixed by ``CS_INSTALL_ROOT`` in tests, as in ``install.sh``)."""
    return Path(os.environ.get(naming.env("INSTALL_ROOT"), "") + "/opt/stackhull")


def version_key(version: str) -> tuple[Any, ...]:
    """Return a PEP 440 sort key for ``X.Y.Z[aN|bN|rcN][+local]``; a local label sorts higher than none."""
    m = _VERSION.fullmatch(version)
    if not m:
        raise SelfUpdateError(f"{version[:40]!r} is not a release version")
    release = tuple(int(x) for x in m[1].split("."))
    release += (0,) * (4 - len(release))
    pre = ({"a": 0, "b": 1, "rc": 2}[m[2]], int(m[3])) if m[2] else (3, 0)
    local = tuple((1, int(s), "") if s.isdigit() else (0, 0, s.lower()) for s in m[4].split(".")) if m[4] else ()
    return release, pre, local


def _simple_latest(opener: Any, timeout: float) -> str | None:
    """Return the newest final release with a wheel that is not yanked, from the simple index (``None``: none)."""
    req = urllib.request.Request(PYPI_SIMPLE_URL, headers={"Accept": _SIMPLE_JSON})
    with opener.open(req, timeout=timeout) as resp:  # nosec B310 - a fixed https URL
        doc = json.load(resp)
    best: tuple[tuple[Any, ...], str] | None = None
    for f in doc["files"]:
        m = _WHEEL_VERSION.fullmatch(str(f.get("filename", "")))
        if not m or f.get("yanked"):
            continue
        try:
            key = version_key(m[1])
        except SelfUpdateError:
            continue
        if key[1] == (3, 0) and not key[2] and (best is None or key > best[0]):  # a final release, no local label
            best = (key, m[1])
    return best[1] if best else None


def latest_version(timeout: float = 5.0) -> str:
    """Return the latest release on PyPI: the higher of the JSON API's answer and the simple index's.

    Right after a release, the JSON API's package page can keep naming the previous version for some
    minutes (it is served from a cache), while the simple index that uv installs from already lists the
    new wheel. Either source alone is enough; the call fails only when neither can be read.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    found: list[str] = []
    errors: list[Exception] = []
    try:
        with opener.open(PYPI_URL, timeout=timeout) as resp:  # nosec B310 - a fixed https URL
            found.append(str(json.load(resp)["info"]["version"]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(exc)
    try:
        if simple := _simple_latest(opener, timeout):
            found.append(simple)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append(exc)
    if not found:
        raise errors[0] if errors else OSError("PyPI lists no release")
    usable = []
    for v in found:
        with contextlib.suppress(SelfUpdateError):
            usable.append((version_key(v), v))
    return max(usable)[1] if usable else found[0]


def release_hashes(version: str, timeout: float = 10.0) -> list[str]:
    """Return the sha256 of every wheel PyPI publishes for ``stackhull==<version>``.

    The same index uv installs from (``pypi.org``, verified TLS, no proxy from the environment). Raises
    ``SelfUpdateError`` when the release cannot be read or publishes no wheel with a well-formed sha256.
    """
    version_key(version)  # a release version only: nothing else reaches the URL
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(PYPI_RELEASE_URL.format(version=version), timeout=timeout) as resp:  # nosec B310 - fixed https host
            doc = json.load(resp)
        if str(doc["info"]["version"]) != version:
            raise ValueError("another version")
        hashes = [str(f["digests"]["sha256"]) for f in doc["urls"]
                  if f.get("packagetype") == "bdist_wheel" and str(f.get("filename", "")).endswith(".whl")]  # fmt: skip
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SelfUpdateError(f"could not read the published hashes of {version} ({type(exc).__name__})") from None
    if not hashes or not all(_SHA256.fullmatch(h) for h in hashes):
        raise SelfUpdateError(f"PyPI publishes no wheel sha256 for {version}; nothing was installed")
    return hashes


@dataclass(frozen=True)
class Plan:
    """What a run will do: ``current`` and ``target`` are versions (``venv-<version>`` directories)."""

    ts: str
    current: str
    target: str
    wheel: str | None = None
    find_links: str | None = None
    auto: bool = False  # queued by the scheduled auto-update


def new_ts() -> str:
    """Return a UTC timestamp id for one run."""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def _wheel_version(wheel: str) -> str:
    try:
        with zipfile.ZipFile(wheel) as z:
            name = next(n for n in z.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n))
            for line in z.read(name).decode("utf-8", "replace").splitlines():
                if line.startswith("Version: "):
                    return line[9:].strip()
    except (OSError, StopIteration, zipfile.BadZipFile):
        pass
    raise SelfUpdateError("the wheel has no readable version")


def installed_version(opt: Path) -> str | None:
    """Return the version the ``current`` link points at (``venv-<version>``), or ``None``."""
    link = opt / "current"
    return os.readlink(link).removeprefix("venv-") if link.is_symlink() else None


def plan(
    opt: Path, *, version: str | None = None, wheel: str | None = None, find_links: str | None = None,
    ts: str | None = None, running: str = __version__, fetch: Callable[[], str] = latest_version,
) -> Plan:  # fmt: skip
    """Resolve the target (``--wheel``'s own version, ``--version``, else PyPI's latest) and refuse a non-upgrade."""
    try:
        target = _wheel_version(wheel) if wheel else (version or fetch())
    except (OSError, ValueError, KeyError) as exc:
        raise SelfUpdateError(f"could not look up the latest release ({type(exc).__name__})") from None
    if version_key(target) <= version_key(running):
        raise SelfUpdateError(f"{target} is not higher than the running version {running}")
    return Plan(ts or new_ts(), installed_version(opt) or running, target, wheel, find_links)


def _run(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603 - argv list, absolute programs, no shell
        argv, env=env, capture_output=True, text=True, timeout=900, check=False, stdin=subprocess.DEVNULL,
    )  # fmt: skip


def _exec(run: Run, argv: list[str], env: dict[str, str], emit_log: Callable[[str], None], what: str) -> str:
    done = run(argv, env)
    for line in ((done.stdout or "") + (done.stderr or "")).splitlines()[-60:]:
        emit_log(line)
    if done.returncode != 0:
        raise SelfUpdateError(f"{what} failed ({done.returncode})")
    return done.stdout or ""


# uv's own wording when the index it read does not list the pinned release (yet). Anything else that
# stops the resolve (requires-python, a yanked release, a hash) cannot be cured by waiting.
_NOT_LISTED = "there is no version of stackhull=="
_NOT_LAG = ("requires-python", "does not satisfy", "yanked", "hash")
INDEX_WAITS = (20.0, 40.0)  # a release PyPI's JSON already shows can lag on its simple index


def _install_release(
    run: Run, argv: list[str], env: dict[str, str], emit_log: Callable[[str], None], what: str,
    sleep: Callable[[float], None], waits: tuple[float, ...] = INDEX_WAITS,
) -> None:  # fmt: skip
    """Install the pinned release, waiting out an index that does not list it yet.

    Only uv's "no such version" answer is retried, twice, with ``--refresh-package`` in ``argv`` so each
    try reads the index again. A hash mismatch or any other failure is final at once.
    """
    for wait in (*waits, None):
        done = run(argv, env)
        out = (done.stdout or "") + (done.stderr or "")
        for line in out.splitlines()[-60:]:
            emit_log(line)
        if done.returncode == 0:
            return
        low = out.lower()
        if wait is None or _NOT_LISTED not in low or any(s in low for s in _NOT_LAG):
            raise SelfUpdateError(f"{what} failed ({done.returncode})")
        emit_log(f"the package index does not list the release yet; trying again in {wait:.0f}s")
        sleep(wait)


def _swap(opt: Path, name: str) -> None:
    """Point ``current`` at ``name`` (a relative ``venv-<version>``, as ``install.sh`` reads it) atomically."""
    tmp = opt / "current.new"
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    os.symlink(name, tmp)
    os.replace(tmp, opt / "current")


def _path(paths: StatePaths, ts: str, suffix: str = ".json") -> Path:
    if not _TS.fullmatch(ts):
        raise SelfUpdateError("invalid self-update id")
    return paths.selfupdate / f"{ts}{suffix}"


def result_file(paths: StatePaths, ts: str, rollback: bool = False) -> Path:
    """Return ``selfupdate/<ts>.json`` (an update) or ``selfupdate/rollback/<ts>.json`` (a rollback)."""
    p = _path(paths, ts)
    return p.parent / ROLLBACK_DIR / p.name if rollback else p


def _merge(target: Path, fields: dict[str, Any]) -> dict[str, Any]:
    if target.parent.name == ROLLBACK_DIR:
        ensure_dir(target.parent.parent)  # a fresh state tree has no selfupdate/ yet
    ensure_dir(target.parent)
    doc = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else {}
    doc.update(fields)
    atomic_write(target, json.dumps(doc, sort_keys=True).encode(), 0o600)
    return doc


def _save(paths: StatePaths, ts: str, **fields: Any) -> dict[str, Any]:
    """Merge ``fields`` into the 0600 result file ``selfupdate/<ts>.json``."""
    return _merge(result_file(paths, ts), fields)


def save_rollback(paths: StatePaths, ts: str, **fields: Any) -> dict[str, Any]:
    """Merge ``fields`` into the 0600 rollback result file ``selfupdate/rollback/<ts>.json``."""
    return _merge(result_file(paths, ts, rollback=True), fields)


def _never_started(doc: dict[str, Any], mtime: float) -> bool:
    """Return True for a plan still ``pending`` whose finisher wrote no line within ``FINISHER_WAIT`` seconds."""
    return doc.get("state") == "pending" and "finisher" not in doc and time.time() - mtime >= FINISHER_WAIT


def results(paths: StatePaths, rollback: bool = False) -> list[dict[str, Any]]:
    """Every update (or rollback) result file, oldest first, each with its ``ts`` and ``kind``.

    A plan whose finisher never started reads ``failed`` (reason ``finisher_not_started``).
    """
    base = paths.selfupdate / ROLLBACK_DIR if rollback else paths.selfupdate
    out = []
    for f in sorted(base.glob("*.json")) if base.is_dir() else []:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
            mtime = f.stat().st_mtime
        except (OSError, ValueError):
            log.warning("unreadable self-update result %s", f.name)
            continue
        if isinstance(doc, dict):
            if _never_started(doc, mtime):
                doc = {**doc, "state": "failed", "reason": "finisher_not_started"}
            out.append({**doc, "ts": f.stem, "kind": "rollback" if rollback else "update"})
    return out


def all_results(paths: StatePaths) -> list[dict[str, Any]]:
    """Return updates and rollbacks together, oldest first (by id)."""
    return sorted(results(paths) + results(paths, rollback=True), key=lambda d: (str(d["ts"]), str(d["kind"])))


def build_venv(
    p: Plan, opt: Path, paths: StatePaths, *, run: Run = _run, emit_log: Callable[[str], None] = log.info,
    python: str | None = None, hashes: Callable[[str], list[str]] = release_hashes,
    sleep: Callable[[float], None] = time.sleep,
) -> None:  # fmt: skip
    """Build ``venv-<target>`` hash-checked, rename it into place and run ``cs selftest`` there.

    From the index, the package is installed by a one-line requirement pinned to the wheel sha256s
    ``hashes`` returns, under ``--require-hashes``: a missing hash fails before anything is built, a
    mismatch fails in uv, both before any new code runs. The operator's own ``--wheel`` (local token
    only) is installed as given (SECURITY section 8). The dependencies always come from the hashed lock.
    Stale ``venv-*.tmp`` and an unused ``venv-<target>`` are removed first. A failure removes the new venv
    and leaves ``current`` alone.

    uv keeps its cache between updates, and it trusts a cached index page for as long as PyPI says it is
    fresh. So an online install revalidates it (``--refresh-package`` for the package, ``--refresh`` for
    the lock), or an update run minutes after a release would not find it. An offline
    ``--find-links`` install never touches the index and is left as it is.
    """
    env = {**_BASE_ENV, "UV_NO_CONFIG": "1", "UV_PYTHON_INSTALL_DIR": str(opt / "python"),
           "UV_CACHE_DIR": str(opt / ".staging" / "uv-cache")}  # fmt: skip
    uv, tmp, final = str(opt / "bin" / "uv"), opt / f"venv-{p.target}.tmp", opt / f"venv-{p.target}"
    for old in opt.glob("venv-*.tmp"):
        shutil.rmtree(old, ignore_errors=True)
    if final.exists() and installed_version(opt) != p.target:
        shutil.rmtree(final)  # left by an earlier rollback: rebuilt, never reused
    net = ["--offline", "--find-links", p.find_links] if p.find_links else []
    py, req = str(tmp / "bin" / "python"), _path(paths, p.ts, ".package.req")
    try:
        if p.wheel:  # the operator's own file: installed as given (section 8)
            pkg = [p.wheel]
        else:
            pins = " ".join(f"--hash=sha256:{h}" for h in hashes(p.target))
            ensure_dir(paths.selfupdate)
            atomic_write(req, f"stackhull=={p.target} {pins}\n".encode(), 0o600)
            pkg = [*([] if p.find_links else ["--refresh-package", "stackhull"]),
                   "--require-hashes", "-r", str(req)]  # fmt: skip
            emit_log(f"stackhull {p.target}: pinned to the published wheel sha256")
        _exec(run, [uv, "--no-config", "venv", "--python", python or str((opt / "current" / "bin" / "python").resolve()),
                    "--no-python-downloads", str(tmp)], env, emit_log, "creating the venv")  # fmt: skip
        install = [uv, "--no-config", "pip", "install", "--python", py, "--no-deps", *net, *pkg]
        if p.wheel:
            _exec(run, install, env, emit_log, "installing the package")
        else:
            _install_release(run, install, env, emit_log, "installing the package by its published sha256", sleep,
                             () if p.find_links else INDEX_WAITS)  # an offline directory does not catch up
        want = ["--python", py, *(["--offline", "--find-links", p.find_links] if p.find_links else [])]
        argv = _exec(run, [py, "-I", "-m", "stackhull.updates.install_argv", *want], env, emit_log,
                     "building the install argv").split()  # fmt: skip
        try:  # the lock of the NEW package: refuse a requirement without a hash before uv runs
            check_lock(Path(argv[-1]))
        except (ValueError, OSError) as exc:
            raise SelfUpdateError(str(exc)) from None
        if "--require-hashes" not in argv or argv[-2] != "-r":
            raise SelfUpdateError("the install argv is not hash-checked")
        if not p.find_links and argv[:2] == ["pip", "install"]:  # a pin published minutes ago
            argv = [*argv[:2], "--refresh", *argv[2:]]
        _exec(run, [uv, "--no-config", *argv], env, emit_log, "installing the dependencies")
        for f in (tmp / "bin").glob("*"):  # entry-point scripts carry the build path in their shebang
            if f.is_file() and not f.is_symlink() and (data := f.read_bytes()).startswith(b"#!"):
                f.write_bytes(data.replace(str(tmp).encode(), str(final).encode(), 1))
        os.replace(tmp, final)
        ensure_dir(paths.selfupdate)
        copy = paths.selfupdate / f"{p.ts}.selftest.db"
        if paths.db.is_file():
            selftest.copy_db(paths.db, copy)
        try:
            _exec(run, [str(final / "bin" / naming.INTERNAL_EXEC), "selftest", *(["--db-copy", str(copy)] if copy.exists() else [])],
                  env, emit_log, "selftest")  # fmt: skip
        finally:
            for suffix in ("", "-wal", "-shm"):
                with contextlib.suppress(FileNotFoundError):
                    Path(f"{copy}{suffix}").unlink()
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(final, ignore_errors=True)
        raise
    finally:
        with contextlib.suppress(FileNotFoundError):
            req.unlink()


def start(p: Plan, opt: Path, paths: StatePaths, systemd: Systemd | None = None) -> None:
    """Write the plan (``state: pending``) and start the finisher detached, from the old venv."""
    _save(paths, p.ts, **{"from": p.current, "to": p.target, "state": "pending", "collected": False,
                          "had_db": paths.db.is_file(), "auto": p.auto})  # fmt: skip
    try:
        (systemd or Systemd()).run_transient(
            naming.selfupdate_unit(p.ts),
            [str(opt / f"venv-{p.current}" / "bin" / naming.INTERNAL_EXEC), "_selfupdate-finish", p.ts])
    except SystemdError as exc:
        _save(paths, p.ts, state="failed", reason="finisher_not_started", collected=True)
        raise SelfUpdateError("could not start the finisher") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect instead of following it (a probe must never be sent somewhere else)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def http_health(port: int) -> Health:
    """Return a readiness probe for ``127.0.0.1:<port>`` (``None`` when nothing answers).

    It reads ``/api/health/ready`` first: 200 ``ready`` becomes the ``{"status": "ok", ...}`` document
    ``_wait_healthy`` accepts, and 503 means "keep waiting". A 404 (an older daemon, or the rollback target) or a
    200 that is not the ready document falls back to ``/api/health``, so a version without ``/ready`` still passes.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def get(path: str) -> tuple[int | None, bytes]:
        try:
            with opener.open(f"http://127.0.0.1:{port}{path}", timeout=3) as resp:  # nosec B310 - loopback http
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:  # an OSError subclass: read its status before the generic catch
            return exc.code, b""
        except (OSError, ValueError):
            return None, b""

    def probe() -> dict[str, Any] | None:
        status, raw = get("/api/health/ready")
        if status is None:
            return None  # the daemon is not listening: /api/health would not answer either
        if status == 503:
            return None  # not ready yet; ``_wait_healthy`` sleeps and probes again
        if status == 200:
            try:
                doc = json.loads(raw)
            except ValueError:
                doc = None  # a static-file fallback answering HTML for an unknown path
            if isinstance(doc, dict) and doc.get("status") == "ready":
                return {"status": "ok", "version": doc.get("version")}
        healthy, healthy_raw = get("/api/health")  # an older daemon: liveness is all it has
        if healthy != 200:
            return None
        try:
            return dict(json.loads(healthy_raw))
        except (ValueError, TypeError):
            return None

    return probe


def _wait_healthy(
    version: str, health: Health, systemd: Systemd, sleep: Callable[[float], None],
    clock: Callable[[], float], wait: float,
) -> str | None:  # fmt: skip
    """Return ``None`` once health reports ``status: ok`` and ``version``, else the failure reason."""
    deadline = clock() + wait
    while clock() < deadline:
        doc = health()
        if doc and doc.get("status") == "ok":
            try:
                same = version_key(str(doc.get("version"))) == version_key(version)
            except SelfUpdateError:
                same = False
            return None if same else "wrong_version"
        if not systemd.is_active(UNIT_NAME):
            return "unit_failed"
        sleep(2)
    return "timeout"


def _restore_db(paths: StatePaths, ts: str, had_db: bool) -> None:
    """Replace ``cs.db`` with the pre-swap backup (or drop a database the new version created); no -wal/-shm."""
    for suffix in ("-wal", "-shm"):
        with contextlib.suppress(FileNotFoundError):
            Path(f"{paths.db}{suffix}").unlink()
    if not had_db:
        with contextlib.suppress(FileNotFoundError):
            paths.db.unlink()
        return
    tmp = paths.db.with_name(f"{naming.DB_FILE}.restore")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600), "wb") as out:
        with open(paths.selfupdate / ts / naming.DB_FILE, "rb") as src:
            shutil.copyfileobj(src, out)
    os.replace(tmp, paths.db)


def _prune(opt: Path, keep: set[str]) -> None:
    for d in opt.glob("venv-*"):
        if d.name not in keep:
            shutil.rmtree(d, ignore_errors=True)


def last_ok_update(paths: StatePaths) -> dict[str, Any] | None:
    """Return the newest update result that ended ``ok`` (the rollback point's candidate), or ``None``."""
    ok = [d for d in results(paths) if d.get("state") == "ok"]
    return ok[-1] if ok else None


def prune_backups(paths: StatePaths, keep: int = KEEP_DB_BACKUPS, protect: set[str] | None = None) -> list[str]:
    """Remove the ``selfupdate/<ts>/`` database backups but the newest ``keep`` and ``protect``; return the removed.

    The newest successful update's backup (the rollback point's) is always kept, so a rollback can restore
    it however many failed tries or rollbacks came after it.
    """
    if not paths.selfupdate.is_dir():
        return []
    protect = set(protect or ())
    if (point := last_ok_update(paths)) is not None:
        protect.add(str(point["ts"]))
    dirs = sorted(d.name for d in paths.selfupdate.iterdir() if d.is_dir() and _TS.fullmatch(d.name))
    old = dirs[:-keep] if keep > 0 else dirs
    gone = [name for name in old if name not in protect]
    for name in gone:
        shutil.rmtree(paths.selfupdate / name, ignore_errors=True)
    return gone


def finish(
    ts: str, *, paths: StatePaths, opt: Path, health: Health, systemd: Systemd | None = None,
    sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
    wait: float = HEALTH_WAIT, settle: float = SETTLE, lock_timeout: float = 60,
) -> str:  # fmt: skip
    """Run the swap for the plan ``ts`` and return its final state: ``ok``, ``rolled_back`` or ``failed``.

    A plan in ``selfupdate/rollback/`` is a manual rollback: ``selfrollback.finish_rollback`` runs it.
    """
    systemd = systemd or Systemd()
    rollback = result_file(paths, ts, rollback=True).is_file()
    save = save_rollback if rollback else _save
    plan_file = result_file(paths, ts, rollback=rollback)
    with contextlib.suppress(OSError, ValueError):  # an unreadable plan fails later, where it always did
        doc = json.loads(plan_file.read_text(encoding="utf-8"))
        state = doc.get("state") if isinstance(doc, dict) else None
        if state in TERMINAL:
            return str(state)  # already settled: touch nothing
        if isinstance(doc, dict) and _never_started(doc, plan_file.stat().st_mtime):
            return "failed"  # it already reads failed; starting this late would race what the daemon reported
    save(paths, ts, finisher=time.time())  # the first line, before any work: the plan is no longer waiting
    try:
        with acquire(LOCK, timeout=lock_timeout, owner="selfupdate.finish", paths=paths):
            # The daemon's collector may have marked the plan failed (finisher_not_started) between the check
            # above and its first line; read it again now the lock is held, and never run a settled plan.
            with contextlib.suppress(OSError, ValueError):
                doc = json.loads(plan_file.read_text(encoding="utf-8"))
                if isinstance(doc, dict) and doc.get("state") in TERMINAL:
                    log.warning("self-update %s: the plan already reads %s; not run", ts, doc["state"])
                    return str(doc["state"])
            if rollback:
                from stackhull.updates import selfrollback  # selfrollback imports this module

                return selfrollback.finish_rollback(ts, paths, opt, health, systemd, sleep, clock, wait, settle)
            return _finish(ts, paths, opt, health, systemd, sleep, clock, wait, settle)
    except LockBusy:
        return str(save(paths, ts, state="failed", reason="busy")["state"])


def _finish(ts: str, paths: StatePaths, opt: Path, health: Health, systemd: Systemd,
            sleep: Callable[[float], None], clock: Callable[[], float], wait: float, settle: float) -> str:  # fmt: skip
    doc = _save(paths, ts)
    old, new, had_db = doc["from"], doc["to"], bool(doc.get("had_db"))
    sleep(settle)
    _save(paths, ts, state="running")
    reason, backed_up = None, False
    try:
        systemd.stop(UNIT_NAME)
        if had_db:
            ensure_dir(paths.selfupdate / ts)
            dest = paths.selfupdate / ts / naming.DB_FILE
            os.close(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
            selftest.copy_db(paths.db, dest)
            backed_up = True
        _save(paths, ts, swapped=True)  # from here a failure counts against this release (self_auto)
        _swap(opt, f"venv-{new}")
        systemd.start(UNIT_NAME)
        reason = _wait_healthy(new, health, systemd, sleep, clock, wait)
    except (SystemdError, OSError, SelfUpdateError, sqlite3.Error) as exc:
        log.warning("self-update %s: %s", ts, type(exc).__name__)
        reason = "unit_failed" if isinstance(exc, SystemdError) else "error"
    if reason is None:
        _prune(opt, {f"venv-{old}", f"venv-{new}"})  # one step back stays: the manual rollback's target
        _save(paths, ts, state="ok", finished=time.time())
        prune_backups(paths, protect={ts})
        return "ok"

    def put_back() -> None:
        _swap(opt, f"venv-{old}")
        if backed_up or not had_db:
            _restore_db(paths, ts, had_db)

    back = undo(systemd, put_back, lambda: _wait_healthy(old, health, systemd, sleep, clock, wait))
    if back is not None:  # the old version fails too: keep both venvs and the backup for debugging
        _save(paths, ts, state="failed", reason=reason, rollback_reason=back, finished=time.time())
        return "failed"
    shutil.rmtree(opt / f"venv-{new}", ignore_errors=True)
    _save(paths, ts, state="rolled_back", reason=reason, finished=time.time())
    return "rolled_back"


def undo(systemd: Systemd, put_back: Callable[[], Any], healthy: Callable[[], str | None]) -> str | None:
    """Stop the unit, ``put_back`` (swap and restore), always try to start it again, then wait for ``healthy``.

    Return ``None`` when the old version answers, else why not: ``unit_failed``, the health reason, or the
    class name of the error ``put_back`` raised (the unit is started all the same, in ``finally``).
    """
    with contextlib.suppress(SystemdError):
        systemd.stop(UNIT_NAME)
    error: str | None = None
    started = False
    try:
        put_back()
    except Exception as exc:  # the last line of defence: record it, never leave the unit stopped
        log.warning("self-update undo: %s", type(exc).__name__)
        error = type(exc).__name__
    finally:
        try:
            systemd.start(UNIT_NAME)
            started = True
        except SystemdError:
            pass
    if error is not None:
        return error
    if not started:
        return "unit_failed"
    try:
        return healthy()
    except SystemdError:
        return "unit_failed"


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    """Take ``_locks`` (resolved, acquired, verified), then run; fail closed when the set will not settle."""
    ok, _ = ctx.run_locked(lambda: _locks(params, ctx.runtime), lambda: _job_locked(ctx, params), label="self-update")
    if not ok:
        raise SelfUpdateError("the set of installed apps kept changing while the job waited for its locks; "
                              "nothing was changed")  # fmt: skip


def _job_locked(ctx: JobContext, params: dict[str, Any]) -> None:
    rt, opt = ctx.runtime, install_root()
    if migration_running(rt.paths.root):
        raise SelfUpdateError("a migration is running")
    if params.get("action") == "rollback":  # the same kind and lock
        from stackhull.updates import selfrollback  # selfrollback imports this module

        selfrollback.run_job(ctx, params, opt)
        return
    p = plan(opt, version=params.get("version"), wheel=params.get("wheel"),
             find_links=params.get("find_links"), ts=params["ts"])  # fmt: skip
    if params.get("auto"):
        p = Plan(p.ts, p.current, p.target, p.wheel, p.find_links, auto=True)
    ctx.log(f"self-update {p.current} -> {p.target}" + (" (automatic)" if p.auto else ""))
    try:
        build_venv(p, opt, rt.paths, emit_log=ctx.log)
    except Exception as exc:
        _save(rt.paths, p.ts, **{"from": p.current, "to": p.target, "state": "failed", "reason": type(exc).__name__,
                                 "collected": True, "auto": p.auto})  # fmt: skip
        raise
    from stackhull.updates import self_auto  # self_auto imports this module

    if (held := self_auto.recheck(rt, auto=p.auto, exclude_job=ctx.job_id)) is not None:
        shutil.rmtree(opt / f"venv-{p.target}", ignore_errors=True)  # current is untouched
        _save(rt.paths, p.ts, **{"from": p.current, "to": p.target, "state": "failed", "reason": held,
                                 "collected": True, "auto": p.auto})  # fmt: skip
        raise SelfUpdateError(f"not installed: {self_auto.RECHECK[held]}")
    ctx.log("selftest passed; starting the finisher")
    start(p, opt, rt.paths)
    ctx.log(f"the finisher {naming.selfupdate_unit(p.ts)} takes over; the service restarts shortly")


def in_progress(paths: StatePaths, stale: float = 900) -> bool:
    """Return True while a plan (an update or a rollback) is pending or running.

    One untouched for 15 minutes is a dead finisher; a pending one whose finisher never wrote its first line
    within ``FINISHER_WAIT`` seconds never started.
    """
    rb = paths.selfupdate / ROLLBACK_DIR
    files = [*paths.selfupdate.glob("*.json"), *rb.glob("*.json")] if paths.selfupdate.is_dir() else []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # unreadable, like results(): never block the page or a new update
            continue
        if not isinstance(doc, dict) or doc.get("state") in TERMINAL:
            continue
        mtime = f.stat().st_mtime
        if time.time() - mtime < stale and not _never_started(doc, mtime):
            return True
    return False


def collect_results(rt: Any) -> int:
    """Record each finished, uncollected result once: an activity row and an event. Returns how many.

    A rollback result becomes ``system.self_rollback``. Its finisher records a successful one itself (the
    version it starts may predate rollbacks), so only the others reach this. Then the backups are pruned.
    """
    n = 0
    for doc in results(rt.paths, rollback=True):
        if doc.get("state") not in TERMINAL or doc.get("collected"):
            continue
        save_rollback(rt.paths, doc["ts"], collected=True, **_settled(doc))
        activity.record(rt.db, actor="system", action="system.self_rollback", target=str(doc.get("to")),
                        detail=rollback_detail(doc))  # fmt: skip
        if doc["state"] != "ok":
            try:
                emit("job_failed", kind=KIND)
            except Exception:
                log.exception("self_rollback sink failed")
        n += 1
    for doc in results(rt.paths):
        if doc.get("state") not in TERMINAL or doc.get("collected"):
            continue
        _save(rt.paths, doc["ts"], collected=True, **_settled(doc))  # first, so a crash never reports twice
        detail = {"from": doc.get("from"), "to": doc.get("to"), "result": doc["state"], "reason": doc.get("reason"),
                  "auto": bool(doc.get("auto"))}  # fmt: skip
        activity.record(rt.db, actor="system", action="system.self_update", target=str(doc.get("to")), detail=detail)
        try:
            if doc["state"] == "ok":
                emit("self_update", version=doc.get("to"))
            else:  # a rollback or a double failure is not "updated": tell the operator it failed
                emit("job_failed", kind=KIND)
        except Exception:
            log.exception("self_update sink failed")
        n += 1
    if not in_progress(rt.paths):
        prune_backups(rt.paths)
    return n


def _settled(doc: dict[str, Any]) -> dict[str, Any]:
    """Return the fields that write down a state ``results`` only read (a finisher that never started)."""
    return {"state": doc["state"], "reason": doc["reason"]} if doc.get("reason") == "finisher_not_started" else {}


def rollback_detail(doc: dict[str, Any]) -> dict[str, Any]:
    """Return the activity detail of a rollback result: versions, outcome, the update undone, the restore."""
    return {"from": doc.get("from"), "to": doc.get("to"), "result": doc.get("state"), "reason": doc.get("reason"),
            "update": doc.get("update_ts"), "db_restore": bool(doc.get("db_restore"))}  # fmt: skip


def start_collector(rt: Any) -> None:
    """Startup hook: collect now, and keep collecting while a finisher is still running (up to 10 minutes)."""
    collect_results(rt)

    def watch() -> None:
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline and any(d.get("state") not in TERMINAL for d in all_results(rt.paths)):
            time.sleep(5)
            collect_results(rt)
        collect_results(rt)

    if any(d.get("state") not in TERMINAL for d in all_results(rt.paths)):
        threading.Thread(target=watch, name="selfupdate-collector", daemon=True).start()


# -- the shared latest-release cache, the bump class, the release document, the notices

_LATEST: dict[str, Any] = {"at": 0.0, "version": None}
LATEST_TTL = 3600.0  # seconds PyPI's answer is reused


def cached_latest(refresh: bool = False) -> str | None:
    """Return PyPI's newest release, cached for an hour; ``None`` when it cannot be reached."""
    if refresh or _LATEST["at"] == 0.0 or time.monotonic() - _LATEST["at"] > LATEST_TTL:
        _LATEST["at"] = time.monotonic()
        try:
            _LATEST["version"] = latest_version()
        except Exception:  # offline hosts are normal: the status says so
            _LATEST["version"] = None
    return _LATEST["version"]


def peek_latest() -> str | None:
    """Return the cached latest version without asking the network (``None`` while the cache is cold)."""
    return _LATEST["version"]


def newer(version: str | None, running: str = __version__) -> bool:
    """Return True when ``version`` is a release above ``running``; an unknown or unreadable one is not."""
    try:
        return version is not None and version_key(version) > version_key(running)
    except SelfUpdateError:
        return False


def bump(running: str, target: str | None) -> str | None:
    """Return ``major``, ``minor`` or ``patch`` for ``running -> target``; ``None`` when it is not an upgrade.

    By the release numbers: another ``X`` is major, another ``Y`` minor, anything else above is a patch. (A
    patch number that wraps past 99 into the next ``Y`` reads as minor, which auto-applies all the same.)
    """
    if target is None or not newer(target, running):
        return None
    a, b = version_key(running)[0], version_key(target)[0]
    return "major" if a[0] != b[0] else "minor" if a[1] != b[1] else "patch"


def release_doc(version: str, timeout: float = 10.0) -> dict[str, Any]:
    """Return PyPI's JSON for ``stackhull==<version>`` (verified TLS, no proxy from the environment)."""
    version_key(version)  # a release version only: nothing else reaches the URL
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(PYPI_RELEASE_URL.format(version=version), timeout=timeout) as resp:  # nosec B310 - fixed https host
        doc = json.load(resp)
    if not isinstance(doc, dict) or str(doc["info"]["version"]) != version:
        raise ValueError("another version")
    return doc


_RELEASE_INFO: dict[str, tuple[float, dict[str, Any] | None]] = {}  # version -> (when read, info or unknown)
UNKNOWN_TTL = 300.0  # seconds an unreadable release document is not asked again


def _parse_time(text: str) -> float | None:
    from datetime import datetime  # the module otherwise works in epoch seconds

    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def release_info(version: str, doc: Callable[[str], dict[str, Any]] | None = None, *,
                 cached_only: bool = False) -> dict[str, Any] | None:  # fmt: skip
    """Return ``{"uploaded": epoch seconds, "yanked": bool}`` for ``version`` on PyPI; ``None`` when unknown.

    ``uploaded`` is the newest wheel's upload, so a wheel uploaded later restarts the 24-hour hold; ``yanked``
    is True when any file of the release is yanked. A known answer is reused for ``LATEST_TTL`` (an hour,
    then read again: a file can be yanked later), an unknown one for ``UNKNOWN_TTL``. ``cached_only`` never
    asks PyPI (the status page): a version never read is ``None``.
    """
    hit = _RELEASE_INFO.get(version)
    if hit is not None and (cached_only or time.monotonic() - hit[0] < (LATEST_TTL if hit[1] else UNKNOWN_TTL)):
        return hit[1]
    if cached_only:
        return None
    info: dict[str, Any] | None = None
    try:
        files = (doc or release_doc)(version)["urls"]
        times = [_parse_time(str(f.get("upload_time_iso_8601", ""))) for f in files
                 if f.get("packagetype") == "bdist_wheel"]  # fmt: skip
        yanked = any(bool(f.get("yanked")) for f in files)
        known = [t for t in times if t is not None]
        if known:
            info = {"uploaded": max(known), "yanked": yanked}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, SelfUpdateError):
        info = None
    _RELEASE_INFO[version] = (time.monotonic(), info)
    return info


def release_info_cached(version: str) -> bool:
    """Return True when ``release_info`` has an answer (known or unknown) for ``version`` without asking PyPI."""
    return version in _RELEASE_INFO


def uploaded_at(version: str, doc: Callable[[str], dict[str, Any]] | None = None) -> float | None:
    """Return when the newest wheel of ``version`` was uploaded to PyPI (epoch seconds); ``None`` when unknown."""
    info = release_info(version, doc)
    return float(info["uploaded"]) if info else None


def notices(paths: StatePaths) -> dict[str, list[str]]:
    """Return ``{"notified": [...], "seen": [...]}``: versions notified once, release notes marked seen."""
    try:
        doc = json.loads((paths.selfupdate / NOTICES).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc = {}
    if not isinstance(doc, dict):
        doc = {}
    return {k: [v for v in doc.get(k) or [] if isinstance(v, str)][-50:] for k in ("notified", "seen")}


@contextlib.contextmanager
def _notices_lock(paths: StatePaths) -> Any:
    """Hold ``selfupdate/notices.lock`` (``flock``) around a read-modify-write of the notices.

    The daemon (the tick, the "seen" route) and ``cs`` both write the file. Linux only at runtime: where
    ``fcntl`` is missing (the Windows test host) the lock is a no-op.
    """
    ensure_dir(paths.selfupdate)
    fd = os.open(paths.selfupdate / "notices.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl
        except ImportError:  # pragma: no cover - Windows test hosts only
            fcntl = None  # type: ignore[assignment]
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the flock


def mark_notice(paths: StatePaths, key: str, version: str) -> bool:
    """Record ``version`` under ``key`` (``notified`` or ``seen``); return False when it was there already."""
    if key not in ("notified", "seen"):
        raise ValueError(key)
    with _notices_lock(paths):
        doc = notices(paths)
        if version in doc[key]:
            return False
        doc[key] = [*doc[key], version][-50:]
        atomic_write(paths.selfupdate / NOTICES, json.dumps(doc, sort_keys=True).encode(), 0o600)
    return True


def _locks(params: dict[str, Any], rt: Any) -> list[str]:
    """``[LOCK]``; a rollback on a segmented host also takes ``network`` and every app, in the canonical order.

    the rollback reverts the stack networks (recreating every app), so it needs the locks the
    ``net.segment`` job holds. ``core/locks`` orders ``self_update`` < ``network`` < ``app:*``, the order they
    are taken in. The update path never runs with ``action == rollback``, so its lock list is unchanged.
    The app locks are exactly ``net.segment``'s (the shared tunnel's ``app:vpn`` included). A ledger that cannot be
    read fails the rollback closed: a revert without the network and app locks would race every app job.
    """
    if params.get("action") != "rollback":
        return [LOCK]
    try:
        from stackhull.lifecycle import segment, stack_net  # lifecycle imports this tree

        if not stack_net.rows(rt.db.connection()):
            return [LOCK]
        return [LOCK, *segment._lock_names(rt)]  # the single source; ``_job`` re-verifies it under the locks
    except Exception as exc:
        log.error("self-update rollback: the stack-network locks could not be computed (%s)", type(exc).__name__)
        raise SelfUpdateError("the rollback could not take the network and app locks; nothing was changed") from exc


# ``_job`` takes its locks itself (``_locks``, verified under them); the runner waits for none
register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
