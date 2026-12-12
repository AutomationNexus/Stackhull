"""Self-update by venv swap, the finisher's rollback, and the result events."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import subprocess
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from _http_stub import Stub

from stackhull.core import activity, jobs
from stackhull.core.db import Database
from stackhull.core.locks import acquire
from stackhull import notify
from stackhull.updates import selfupdate as su
from stackhull.updates.install_argv import LOCK, check_lock, lock_install_argv

TS = "20261023T100000Z"


def ok(out: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], 0, out, "")


PUBLISHED = "c" * 64  # the wheel sha256 the fake index publishes


class Uv:
    """A recording ``run`` that plays uv: the venv appears, the new package prints its install argv.

    A hashed package requirement (``-r`` other than the lock) is checked like uv's ``--require-hashes``:
    the install fails unless the wheel the index ``served`` matches one of its hashes.
    """

    def __init__(self, fail_on: str | None = None, served: str = PUBLISHED) -> None:
        self.calls: list[list[str]] = []
        self.reqs: list[str] = []
        self.fail_on, self.served = fail_on, served

    def __call__(self, argv, env):
        self.calls.append(list(argv))
        if self.fail_on and self.fail_on in argv:
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        if "-r" in argv and argv[-1] != str(LOCK):
            self.reqs.append(Path(argv[-1]).read_text(encoding="utf-8"))
            if "--require-hashes" not in argv or f"--hash=sha256:{self.served}" not in self.reqs[-1]:
                return subprocess.CompletedProcess(argv, 1, "", "Hash mismatch for stackhull==1.1.0")
        if "venv" in argv[:3]:
            Path(argv[-1], "bin").mkdir(parents=True)
            return ok()
        if "stackhull.updates.install_argv" in argv:
            return ok("\n".join(lock_install_argv("/py")))
        return ok()


@pytest.fixture
def opt(tmp_path):
    root = tmp_path / "opt"
    (root / "venv-1.0.0" / "bin").mkdir(parents=True)
    return root


def link(opt, monkeypatch=None, name="venv-1.0.0"):
    try:
        os.symlink(name, opt / "current")
    except OSError:
        pytest.skip("symlinks need privileges on this host")


def target(opt) -> str:
    return os.readlink(opt / "current")


def plan(wheel=None, find_links=None):
    return su.Plan(TS, "1.0.0", "1.1.0", wheel, find_links)


def build(opt, state_dir, run, p=None, hashes=lambda version: [PUBLISHED]):
    su.build_venv(p or plan(), opt, state_dir, run=run, python="/py", hashes=hashes)


# --- planning ---------------------------------------------------------------------------------


def test_version_key_orders_releases_pre_releases_and_local_labels():
    k = su.version_key
    assert k("1.1.1") > k("1.1.0") > k("1.1.0rc1") > k("1.1.0b2") > k("1.1.0a9")
    assert k("1.1.0+cs1") > k("1.1.0") and k("1.2") > k("1.1.99")
    with pytest.raises(su.SelfUpdateError):
        k("not a version")


def test_plan_refuses_a_downgrade_and_an_equal_version(opt):
    for target_version in ("1.0.0", "0.9.0"):
        with pytest.raises(su.SelfUpdateError, match="not higher"):
            su.plan(opt, version=target_version, running="1.0.0")
    assert su.plan(opt, version="1.2.0", running="1.0.0", ts=TS).target == "1.2.0"
    assert su.plan(opt, running="1.0.0", fetch=lambda: "1.5.0").target == "1.5.0"


def test_plan_reads_the_version_of_a_wheel(tmp_path, opt):
    wheel = tmp_path / "stackhull-2.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("stackhull-2.0.0.dist-info/METADATA", "Name: stackhull\nVersion: 2.0.0\n")
    assert su.plan(opt, wheel=str(wheel), running="1.0.0").target == "2.0.0"
    wheel.write_bytes(b"not a zip")
    with pytest.raises(su.SelfUpdateError, match="no readable version"):
        su.plan(opt, wheel=str(wheel), running="1.0.0")


def test_an_unreachable_pypi_is_a_plain_error(opt):
    def down():
        raise OSError("no route")

    with pytest.raises(su.SelfUpdateError, match="could not look up"):
        su.plan(opt, running="1.0.0", fetch=down)


# --- the hash-checked install ----------------------------------------------------------------


def test_install_is_hash_checked(opt, state_dir):
    uv = Uv()
    build(opt, state_dir, uv)
    package, deps = (c for c in uv.calls if "--require-hashes" in c)  # the package, then the lock
    for argv in (package, deps):
        assert {"--require-hashes", "--no-deps", "--no-config"} <= set(argv) and argv[-2] == "-r"
    assert deps[-1] == str(LOCK) and uv.reqs == [f"stackhull==1.1.0 --hash=sha256:{PUBLISHED}\n"]
    assert all("--index-url" not in c and "-i" not in c for c in uv.calls)
    assert all(c[1] == "--no-config" for c in uv.calls if c[0].endswith("uv"))
    assert (opt / "venv-1.1.0").is_dir() and not (opt / "venv-1.1.0.tmp").exists()
    assert uv.calls[-1][1:] == ["selftest"]  # the new venv's own command, with no copy: there is no database yet
    assert uv.calls[-1][0] == str(opt / "venv-1.1.0" / "bin" / "stackhull")  # the long entry point of the NEW venv
    assert not list(state_dir.selfupdate.glob("*.req"))  # the one-line requirement is removed again


def test_a_package_hash_mismatch_fails_before_install_argv_runs(opt, state_dir):
    uv = Uv(served="d" * 64)  # the index serves a wheel that is not the one PyPI published
    with pytest.raises(su.SelfUpdateError, match="installing the package by its published sha256 failed"):
        build(opt, state_dir, uv)
    assert not any("stackhull.updates.install_argv" in c or "selftest" in c for c in uv.calls)
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"]
    assert not list(state_dir.selfupdate.glob("*.req"))


def test_a_release_without_a_published_hash_builds_nothing(opt, state_dir):
    def none(version):
        raise su.SelfUpdateError(f"PyPI publishes no wheel sha256 for {version}; nothing was installed")

    uv = Uv()
    with pytest.raises(su.SelfUpdateError, match="no wheel sha256 for 1.1.0"):
        build(opt, state_dir, uv, hashes=none)
    assert uv.calls == [] and sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"]


def test_the_operator_wheel_is_installed_as_given(opt, state_dir):
    asked = []
    uv = Uv()
    build(opt, state_dir, uv, plan(wheel="/srv/stackhull-1.1.0-py3-none-any.whl"), hashes=asked.append)
    package = next(c for c in uv.calls if "--no-deps" in c)
    assert package[-1] == "/srv/stackhull-1.1.0-py3-none-any.whl" and "--require-hashes" not in package
    assert asked == [] and uv.reqs == []  # no index lookup for the operator's own file (SECURITY section 8)


class Index:
    """A fake ``urllib`` opener for PyPI's per-release JSON API: no network."""

    def __init__(self, doc=None, error: Exception | None = None) -> None:
        self.doc, self.error, self.urls = doc, error, []

    def open(self, url, timeout):
        url = getattr(url, "full_url", url)  # a Request (the simple index) or a plain URL
        self.urls.append(url)
        if self.error:
            raise self.error
        return io.BytesIO(json.dumps(self.doc).encode())


def release(version="1.1.0", *files):
    return {"info": {"version": version}, "urls": list(files)}


WHEEL_ROW = {"packagetype": "bdist_wheel", "filename": "stackhull-1.1.0-py3-none-any.whl",
             "digests": {"sha256": PUBLISHED}}  # fmt: skip
SDIST_ROW = {"packagetype": "sdist", "filename": "stackhull-1.1.0.tar.gz", "digests": {"sha256": "e" * 64}}


def test_release_hashes_takes_the_wheel_sha256_from_the_index_json(monkeypatch):
    index = Index(release("1.1.0", SDIST_ROW, WHEEL_ROW))
    monkeypatch.setattr(su.urllib.request, "build_opener", lambda *handlers: index)
    assert su.release_hashes("1.1.0") == [PUBLISHED]  # the sdist is never installable
    assert index.urls == ["https://pypi.org/pypi/stackhull/1.1.0/json"]


@pytest.mark.parametrize(
    ("index", "needle"),
    [
        (Index(release("1.1.0", SDIST_ROW)), "no wheel sha256 for 1.1.0"),
        (Index(release("1.1.0", {**WHEEL_ROW, "digests": {"sha256": "XYZ"}})), "no wheel sha256"),
        (Index(release("1.2.0", WHEEL_ROW)), "published hashes of 1.1.0 \\(ValueError\\)"),
        (Index({"info": {}}), "published hashes of 1.1.0 \\(KeyError\\)"),
        (Index(error=OSError("no route")), "published hashes of 1.1.0 \\(OSError\\)"),
    ],
)  # fmt: skip
def test_release_hashes_refuses_a_release_it_cannot_pin(monkeypatch, index, needle):
    monkeypatch.setattr(su.urllib.request, "build_opener", lambda *handlers: index)
    with pytest.raises(su.SelfUpdateError, match=needle):
        su.release_hashes("1.1.0")


def test_release_hashes_never_puts_a_non_version_in_the_url(monkeypatch):
    index = Index(release("1.1.0", WHEEL_ROW))
    monkeypatch.setattr(su.urllib.request, "build_opener", lambda *handlers: index)
    with pytest.raises(su.SelfUpdateError, match="not a release version"):
        su.release_hashes("1.1.0/../../evil")
    assert index.urls == []


def test_a_lock_line_without_a_hash_is_refused_before_uv_installs(opt, state_dir, tmp_path, monkeypatch):
    bad = tmp_path / "requirements.lock"
    bad.write_text("# header\nfastapi==0.100.0 \\\n    --hash=sha256:" + "a" * 64 + "\nuvicorn==0.30.0\n")
    with pytest.raises(ValueError, match="uvicorn.*no --hash"):
        check_lock(bad)
    uv = Uv()
    monkeypatch.setattr(su, "check_lock", lambda p: check_lock(bad))
    with pytest.raises(su.SelfUpdateError, match="no --hash"):
        build(opt, state_dir, uv)
    assert not any(str(LOCK) in c for c in uv.calls)  # the dependency install never ran
    assert not (opt / "venv-1.1.0").exists() and not (opt / "venv-1.1.0.tmp").exists()


def test_check_lock_refuses_option_lines_and_an_empty_lock(tmp_path):
    lock = tmp_path / "l"
    lock.write_text("--index-url https://example.com/simple\na==1 --hash=sha256:" + "b" * 64 + "\n")
    with pytest.raises(ValueError, match="option line"):
        check_lock(lock)
    lock.write_text("# nothing\n")
    with pytest.raises(ValueError, match="no requirements"):
        check_lock(lock)
    check_lock(LOCK)  # the shipped lock passes


def test_a_failed_selftest_removes_the_new_venv_and_leaves_current(opt, state_dir, monkeypatch):
    link(opt, monkeypatch)
    with pytest.raises(su.SelfUpdateError, match="selftest failed"):
        build(opt, state_dir, Uv(fail_on="selftest"))
    assert target(opt) == "venv-1.0.0"
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"]


def test_selftest_gets_a_copy_of_the_database_and_never_the_live_file(opt, state_dir):
    Database(state_dir.db).migrate()
    uv = Uv()
    build(opt, state_dir, uv)
    argv = uv.calls[-1]
    assert argv[1:3] == ["selftest", "--db-copy"] and argv[3] != str(state_dir.db)
    assert not list(state_dir.selfupdate.glob("*.selftest.db*"))  # removed again


def test_a_retry_removes_a_leftover_tmp_and_a_stale_new_venv(opt, state_dir):
    (opt / "venv-1.1.0.tmp").mkdir()
    (opt / "venv-1.1.0.tmp" / "junk").write_text("x")
    (opt / "venv-1.1.0" / "bin").mkdir(parents=True)  # left by an earlier rollback
    (opt / "venv-1.1.0" / "stale").write_text("x")
    build(opt, state_dir, Uv())
    assert not (opt / "venv-1.1.0.tmp").exists() and not (opt / "venv-1.1.0" / "stale").exists()


# --- the finisher -----------------------------------------------------------------------------


class Host:
    """A fake systemd and health endpoint over a real ``opt`` tree; ``bad`` is how the new version misbehaves."""

    def __init__(self, opt, state_dir, bad: str | None = None) -> None:
        self.opt, self.paths, self.bad, self.t, self.calls = opt, state_dir, bad, 0.0, []
        self.db_at_start: list[str] = []

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s

    def stop(self, unit):
        self.calls.append("stop")

    def start(self, unit):
        self.calls.append("start:" + target(self.opt))
        if target(self.opt) == "venv-1.1.0":  # the new version migrates the database before it dies or lives
            with sqlite3.connect(self.paths.db) as c:
                c.execute("INSERT INTO schema_version VALUES (9990, '2026-01-01T00:00:00Z')")

    def is_active(self, unit):
        return True

    def health(self):
        if target(self.opt) == "venv-1.1.0":
            return {"status": "ok", "version": "1.0.0"} if self.bad == "wrong_version" else None
        return {"status": "ok", "version": "1.0.0"}

    def run(self, **kw):
        return su.finish(TS, paths=self.paths, opt=self.opt, health=self.health, systemd=self,
                         sleep=self.sleep, clock=self.now, wait=20, settle=0, **kw)  # fmt: skip


@pytest.fixture
def host(opt, state_dir, monkeypatch):
    link(opt, monkeypatch)
    (opt / "venv-1.1.0" / "bin").mkdir(parents=True)
    db = Database(state_dir.db)
    db.migrate()
    db.close()
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "pending", "had_db": True, "collected": False})
    return Host(opt, state_dir)


def schema_ids(path) -> list[int]:
    with sqlite3.connect(path) as c:
        return [r[0] for r in c.execute("SELECT version FROM schema_version ORDER BY version")]


def test_a_healthy_new_version_ends_ok_and_prunes_to_two_venvs(host, opt, state_dir):
    (opt / "venv-0.9.0" / "bin").mkdir(parents=True)
    host.health = lambda: {"status": "ok", "version": "1.1.0"}
    assert su.finish(TS, paths=state_dir, opt=opt, health=host.health, systemd=host, sleep=host.sleep,
                     clock=host.now, wait=20, settle=0) == "ok"  # fmt: skip
    assert target(opt) == "venv-1.1.0"
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0", "venv-1.1.0"]
    assert not (opt / "current.new").exists()
    assert su.results(state_dir)[0]["state"] == "ok"
    if os.name != "nt":
        assert (state_dir.selfupdate / f"{TS}.json").stat().st_mode & 0o077 == 0


def test_failed_health_check_rolls_back(host, opt, state_dir):
    assert host.run() == "rolled_back"
    assert target(opt) == "venv-1.0.0"  # the relative link, back on the old version
    assert not (opt / "venv-1.1.0").exists()
    assert host.calls == ["stop", "start:venv-1.1.0", "stop", "start:venv-1.0.0"]
    assert not (state_dir.db.with_name("cs.db-wal")).exists() and not (state_dir.db.with_name("cs.db-shm")).exists()
    assert 9990 not in schema_ids(state_dir.db)  # the new version's migration is undone
    doc = su.results(state_dir)[0]
    assert (doc["state"], doc["reason"]) == ("rolled_back", "timeout")


def test_the_database_is_restored_byte_equal_to_the_backup(host, opt, state_dir):
    assert host.run() == "rolled_back"
    assert state_dir.db.read_bytes() == (state_dir.selfupdate / TS / "cs.db").read_bytes()
    assert schema_ids(state_dir.selfupdate / TS / "cs.db") == schema_ids(state_dir.db)


def test_a_new_version_reporting_the_wrong_version_rolls_back(host, opt):
    host.bad = "wrong_version"
    assert host.run() == "rolled_back"
    assert target(opt) == "venv-1.0.0"
    assert su.results(host.paths)[0]["reason"] == "wrong_version"


def test_a_failing_old_version_is_failed_and_both_venvs_are_kept(host, opt, state_dir):
    host.health = lambda: None
    assert host.run() == "failed"
    assert (opt / "venv-1.1.0").is_dir() and (opt / "venv-1.0.0").is_dir()
    assert su.results(state_dir)[0]["state"] == "failed"


def test_a_start_that_systemd_refuses_rolls_back(host, opt):
    real = host.start

    def start(unit):
        if target(opt) == "venv-1.1.0":
            raise su.SystemdError("systemctl start failed (1)")
        real(unit)

    host.start = start
    assert host.run() == "rolled_back"
    assert su.results(host.paths)[0]["reason"] == "unit_failed"


def test_an_undo_that_fails_still_starts_the_unit_and_records_the_error(host, opt, monkeypatch):
    """F-234a 6: the restore raises during the undo; the old version is started all the same."""

    def broken(paths, ts, had_db):
        raise PermissionError("denied")

    monkeypatch.setattr(su, "_restore_db", broken)
    assert host.run() == "failed"
    assert host.calls == ["stop", "start:venv-1.1.0", "stop", "start:venv-1.0.0"]
    doc = su.results(host.paths)[0]
    assert (doc["state"], doc["reason"], doc["rollback_reason"], doc["swapped"]) == (
        "failed", "timeout", "PermissionError", True)  # fmt: skip


def test_a_second_finisher_is_refused_while_one_holds_the_lock(host, state_dir):
    held, release = threading.Event(), threading.Event()

    def hold():  # another thread, as another process would be: a same-thread acquire is a lock-order error
        with acquire(su.LOCK, timeout=1, owner="test", paths=state_dir):
            held.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    assert held.wait(5)
    try:
        assert host.run(lock_timeout=0.2) == "failed"
    finally:
        release.set()
        t.join()
    assert host.calls == []  # it never touched the unit
    assert su.results(state_dir)[0]["reason"] == "busy"


def test_swap_is_a_relative_link_replaced_atomically(opt):
    try:
        os.symlink("venv-1.0.0", opt / "current")
    except OSError:
        pytest.skip("symlinks need privileges on this host")
    su._swap(opt, "venv-1.1.0")
    assert target(opt) == "venv-1.1.0" and not (opt / "current.new").exists()


# --- the result becomes one event and one activity row ----------------------------------------


@pytest.fixture
def seen(monkeypatch):
    got: list[tuple[str, dict]] = []
    monkeypatch.setattr(notify, "SINKS", [lambda name, data: got.append((name, data))])
    return got


def runtime(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    return SimpleNamespace(db=db, paths=state_dir)


def test_emits_self_update_event(state_dir, seen):
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "ok", "collected": False})
    rt = runtime(state_dir)
    assert su.collect_results(rt) == 1
    assert seen == [("self_update", {"version": "1.1.0"})]
    rows = activity.list_recent(rt.db, action="system.self_update")
    assert len(rows) == 1 and rows[0].detail["result"] == "ok"
    assert su.collect_results(rt) == 0 and len(seen) == 1  # collected exactly once
    rt.db.close()


def test_a_rollback_is_reported_as_a_failure_not_as_updated(state_dir, seen):
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "rolled_back", "reason": "timeout",
                               "collected": False})  # fmt: skip
    rt = runtime(state_dir)
    su.collect_results(rt)
    assert [n for n, _ in seen] == ["job_failed"] and seen[0][1]["kind"] == su.KIND
    rt.db.close()


def test_an_unfinished_result_is_not_collected_yet(state_dir, seen):
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "running", "collected": False})
    rt = runtime(state_dir)
    assert su.collect_results(rt) == 0 and seen == []
    rt.db.close()


def test_in_progress_ignores_finished_and_long_dead_plans(state_dir):
    assert not su.in_progress(state_dir)
    su._save(state_dir, TS, state="pending")
    assert su.in_progress(state_dir)
    assert not su.in_progress(state_dir, stale=-1)  # untouched for longer than the limit: a dead finisher
    su._save(state_dir, TS, state="ok")
    assert not su.in_progress(state_dir)


def test_in_progress_skips_an_unreadable_result_file(state_dir):
    state_dir.selfupdate.mkdir(parents=True, exist_ok=True)
    (state_dir.selfupdate / f"{TS}.json").write_text("{cut short", encoding="utf-8")
    assert not su.in_progress(state_dir)


def age(path, seconds):
    then = time.time() - seconds
    os.utime(path, (then, then))


def test_pending_without_finisher_heartbeat_reads_failed(state_dir, seen):
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "pending", "collected": False})
    plan_file = state_dir.selfupdate / f"{TS}.json"
    age(plan_file, su.FINISHER_WAIT - 30)
    assert su.in_progress(state_dir) and su.results(state_dir)[0]["state"] == "pending"  # still within the wait
    age(plan_file, su.FINISHER_WAIT + 1)
    assert not su.in_progress(state_dir)
    doc = su.results(state_dir)[0]
    assert (doc["state"], doc["reason"]) == ("failed", "finisher_not_started")
    rt = runtime(state_dir)
    assert su.collect_results(rt) == 1 and [n for n, _ in seen] == ["job_failed"]
    on_disk = json.loads(plan_file.read_text(encoding="utf-8"))
    assert (on_disk["state"], on_disk["reason"], on_disk["collected"]) == ("failed", "finisher_not_started", True)
    assert su.collect_results(rt) == 0
    rt.db.close()


def test_a_rollback_plan_without_finisher_heartbeat_reads_failed(state_dir):
    su.save_rollback(state_dir, TS, **{"from": "1.1.0", "to": "1.0.0", "state": "pending", "collected": False})
    age(su.result_file(state_dir, TS, rollback=True), su.FINISHER_WAIT + 1)
    assert not su.in_progress(state_dir)
    assert su.results(state_dir, rollback=True)[0]["reason"] == "finisher_not_started"


def test_a_pending_plan_with_its_finisher_line_stays_in_progress(state_dir):
    su._save(state_dir, TS, state="pending", finisher=time.time())
    age(state_dir.selfupdate / f"{TS}.json", su.FINISHER_WAIT + 1)
    assert su.in_progress(state_dir) and su.results(state_dir)[0]["state"] == "pending"


def test_the_finisher_writes_its_first_line_before_any_work(host, state_dir):
    seen_at_settle = []
    real = host.sleep

    def sleep(s):
        seen_at_settle.append(su.results(state_dir)[0])
        real(s)

    host.sleep = sleep
    host.run()
    first = seen_at_settle[0]  # the settle pause comes before the unit is stopped
    assert first["state"] == "pending" and isinstance(first["finisher"], float)


def test_a_finisher_that_starts_too_late_touches_nothing(host, state_dir):
    age(state_dir.selfupdate / f"{TS}.json", su.FINISHER_WAIT + 1)
    assert host.run() == "failed"
    assert host.calls == [] and target(host.opt) == "venv-1.0.0"
    assert "finisher" not in json.loads((state_dir.selfupdate / f"{TS}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("rollback", [False, True])
def test_a_plan_settled_while_the_finisher_waits_for_the_lock_is_not_run(opt, state_dir, monkeypatch, rollback):
    """The collector can mark a plan failed after the finisher's first check: the re-check under the lock wins."""
    save = su.save_rollback if rollback else su._save
    save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "pending", "had_db": False, "collected": False,
                           "update_ts": TS})  # fmt: skip
    real = su.acquire

    @contextlib.contextmanager
    def racing(*a, **k):
        save(state_dir, TS, state="failed", reason="finisher_not_started", collected=True)  # the collector wins
        with real(*a, **k):
            yield

    monkeypatch.setattr(su, "acquire", racing)
    calls = []
    systemd = SimpleNamespace(**{n: (lambda *a, n=n: calls.append(n)) for n in ("stop", "start", "is_active")})
    assert su.finish(TS, paths=state_dir, opt=opt, health=lambda: {}, systemd=systemd, sleep=lambda s: None,
                     wait=1, settle=0) == "failed"  # fmt: skip
    assert calls == []
    doc = json.loads(su.result_file(state_dir, TS, rollback=rollback).read_text(encoding="utf-8"))
    assert (doc["state"], doc["reason"]) == ("failed", "finisher_not_started")


def test_a_finisher_for_a_settled_plan_touches_nothing(host, state_dir):
    su._save(state_dir, TS, state="failed", reason="finisher_not_started")
    assert host.run() == "failed"
    assert host.calls == [] and target(host.opt) == "venv-1.0.0"


# --- the job ----------------------------------------------------------------------------------


def test_the_job_refuses_while_a_migration_runs(opt, state_dir, monkeypatch):
    monkeypatch.setenv("CS_INSTALL_ROOT", str(opt.parent.parent))
    monkeypatch.setattr(su, "migration_running", lambda root=None: True)
    ctx = SimpleNamespace(runtime=SimpleNamespace(paths=state_dir), log=lambda _: None)
    with pytest.raises(su.SelfUpdateError, match="migration is running"):
        su._job_locked(ctx, {"ts": TS})


def test_the_job_kind_is_single_flight_and_holds_the_self_update_lock():
    spec = jobs._KINDS[su.KIND]
    # ``_job`` takes its locks itself (resolved, acquired, verified); the update path's set is still [LOCK]
    assert spec.single_flight and spec.locks({}, None) == [] and su._locks({}, None) == [su.LOCK]


def test_start_records_the_plan_and_launches_the_finisher_from_the_old_venv(opt, state_dir):
    calls = []
    systemd = SimpleNamespace(run_transient=lambda unit, argv: calls.append((unit, argv)))
    su.start(plan(), opt, state_dir, systemd)
    # The long entry point: every published venv ships it, so the old venv can always start its finisher.
    assert calls == [(f"cs-selfupdate-{TS}", [str(opt / "venv-1.0.0" / "bin" / "stackhull"), "_selfupdate-finish", TS])]
    doc = su.results(state_dir)[0]
    assert (doc["state"], doc["from"], doc["to"], doc["had_db"]) == ("pending", "1.0.0", "1.1.0", False)


# --- a release minutes old -----------------------------------------------------------


class LaggingIndex(Uv):
    """uv answers "no such version" for the first ``misses`` package installs."""

    def __init__(self, misses: int, stderr: str = "") -> None:
        super().__init__()
        self.misses = misses
        self.stderr = stderr or (
            "error: No solution found when resolving dependencies\n"
            "  cause: Because there is no version of stackhull==1.1.0 and you require stackhull==1.1.0"
        )

    def __call__(self, argv, env):
        if "-r" in argv and argv[-1] != str(LOCK) and self.misses:
            self.misses -= 1
            self.calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", self.stderr)
        return super().__call__(argv, env)


def build_lag(opt, state_dir, uv, slept, p=None):
    su.build_venv(p or plan(), opt, state_dir, run=uv, python="/py", hashes=lambda v: [PUBLISHED], sleep=slept.append)


def test_an_online_install_revalidates_the_cached_index(opt, state_dir):
    uv = Uv()
    build(opt, state_dir, uv)
    package, deps = (c for c in uv.calls if "--require-hashes" in c)
    assert package[package.index("--refresh-package") + 1] == "stackhull"
    assert deps[2:5] == ["pip", "install", "--refresh"] and deps[-2] == "-r" and deps[-1] == str(LOCK)


def test_an_offline_install_never_refreshes(opt, state_dir, tmp_path):
    uv = Uv()
    build(opt, state_dir, uv, plan(find_links=str(tmp_path)))
    assert not any("--refresh" in c or "--refresh-package" in c for c in uv.calls)


def test_the_operator_wheel_gets_no_package_refresh(opt, state_dir):
    uv = Uv()
    build(opt, state_dir, uv, plan(wheel="/srv/stackhull-1.1.0-py3-none-any.whl"))
    package = next(c for c in uv.calls if "--no-deps" in c and c[-1].endswith(".whl"))
    assert "--refresh-package" not in package


def test_a_release_the_index_does_not_list_yet_is_retried(opt, state_dir):
    uv, slept = LaggingIndex(misses=2), []
    build_lag(opt, state_dir, uv, slept)
    assert slept == list(su.INDEX_WAITS) and (opt / "venv-1.1.0").is_dir()
    assert sum("-r" in c and c[-1] != str(LOCK) for c in uv.calls) == 3


def test_an_index_that_never_lists_it_fails_after_the_last_try(opt, state_dir):
    uv, slept = LaggingIndex(misses=9), []
    with pytest.raises(su.SelfUpdateError, match="installing the package by its published sha256 failed"):
        build_lag(opt, state_dir, uv, slept)
    assert slept == list(su.INDEX_WAITS)
    assert sorted(p.name for p in opt.glob("venv-*")) == ["venv-1.0.0"]


def test_a_hash_mismatch_is_never_retried(opt, state_dir):
    uv, slept = Uv(served="d" * 64), []
    with pytest.raises(su.SelfUpdateError, match="installing the package by its published sha256 failed"):
        build_lag(opt, state_dir, uv, slept)
    assert slept == []


def test_an_offline_directory_without_the_wheel_is_not_retried(opt, state_dir, tmp_path):
    uv, slept = LaggingIndex(misses=9), []
    with pytest.raises(su.SelfUpdateError):
        build_lag(opt, state_dir, uv, slept, plan(find_links=str(tmp_path)))
    assert slept == []


@pytest.mark.parametrize("cause", [
    "the current Python version (3.11.2) does not satisfy Python>=3.12 and stackhull==1.1.0 depends on Python>=3.12",
    "stackhull==1.1.0 was yanked (reason: broken)",
    "no wheels with a matching hash",
])
def test_a_resolve_failure_waiting_cannot_cure_is_not_retried(opt, state_dir, cause):
    uv = LaggingIndex(misses=9, stderr="error: No solution found when resolving dependencies:\n"
                      "  Because there is no version of stackhull==1.1.0 ... " + cause)
    slept = []
    with pytest.raises(su.SelfUpdateError):
        build_lag(opt, state_dir, uv, slept)
    assert slept == []


def test_no_solution_without_the_missing_version_is_not_retried(opt, state_dir):
    uv, slept = LaggingIndex(misses=9, stderr="error: No solution found when resolving dependencies"), []
    with pytest.raises(su.SelfUpdateError):
        build_lag(opt, state_dir, uv, slept)
    assert slept == []


# --- latest_version: the higher of the JSON API and the simple index (the JSON page lags a release) ------


class TwoSources:
    """A fake opener answering the JSON API and the simple index separately; ``None`` means unreachable."""

    def __init__(self, info_version, simple_files) -> None:
        self.info_version, self.simple_files, self.accept = info_version, simple_files, None

    def open(self, url, timeout):
        if isinstance(url, su.urllib.request.Request):
            self.accept = url.get_header("Accept")
            assert url.full_url == su.PYPI_SIMPLE_URL
            if self.simple_files is None:
                raise OSError("down")
            return io.BytesIO(json.dumps({"files": self.simple_files}).encode())
        assert url == su.PYPI_URL
        if self.info_version is None:
            raise OSError("down")
        return io.BytesIO(json.dumps({"info": {"version": self.info_version}}).encode())


def whl(version, **extra):
    return {"filename": f"stackhull-{version}-py3-none-any.whl", **extra}


def use(monkeypatch, opener):
    monkeypatch.setattr(su.urllib.request, "build_opener", lambda *handlers: opener)
    return opener


def test_a_lagging_json_page_is_overruled_by_the_simple_index(monkeypatch):
    o = use(monkeypatch, TwoSources("1.1.6", [whl("1.1.5"), whl("1.1.6"), whl("1.1.7"),
                                              {"filename": "stackhull-1.1.7.tar.gz"}]))  # fmt: skip
    assert su.latest_version() == "1.1.7"
    assert o.accept == "application/vnd.pypi.simple.v1+json"


def test_the_simple_index_skips_prereleases_yanked_and_odd_files(monkeypatch):
    files = [whl("1.1.6"), whl("1.1.8rc1"), whl("1.1.7", yanked="broken"), whl("1.2.0+local"),
             {"filename": "stackhull-latest.whl"}, {"filename": "other-9.0.0-py3-none-any.whl"}]  # fmt: skip
    use(monkeypatch, TwoSources("1.1.6", files))
    assert su.latest_version() == "1.1.6"


def test_the_json_page_wins_when_it_is_newer(monkeypatch):
    use(monkeypatch, TwoSources("1.1.7", [whl("1.1.6")]))
    assert su.latest_version() == "1.1.7"


@pytest.mark.parametrize(("info", "files", "want"), [(None, [whl("1.1.7")], "1.1.7"), ("1.1.6", None, "1.1.6")])
def test_one_source_down_still_answers(monkeypatch, info, files, want):
    use(monkeypatch, TwoSources(info, files))
    assert su.latest_version() == want


def test_both_sources_down_raises(monkeypatch):
    use(monkeypatch, TwoSources(None, None))
    with pytest.raises(OSError):
        su.latest_version()


# --- the probe prefers readiness and falls back to liveness ------------------------------


def _wait(health, wait: float = 20) -> str | None:
    t = {"now": 0.0}
    systemd = SimpleNamespace(is_active=lambda unit: True)
    return su._wait_healthy("1.1.0", health, systemd, lambda s: t.update(now=t["now"] + s),
                            lambda: t["now"], wait)  # fmt: skip


def test_the_probe_prefers_ready_and_waits_through_a_503():
    stub = Stub({"/api/health/ready": [(503, b""), (503, b""), (200, b'{"status":"ready","version":"1.1.0"}')],
                 "/api/health": [(200, b'{"status":"ok","version":"1.1.0"}')]})  # fmt: skip
    try:
        assert _wait(su.http_health(stub.port)) is None
    finally:
        stub.close()
    assert stub.seen.count("/api/health/ready") == 3 and "/api/health" not in stub.seen


@pytest.mark.parametrize("ready_answer", [(404, b""), (200, b"<html>not the api</html>")])
def test_the_probe_falls_back_to_liveness_for_an_older_daemon(ready_answer):
    """The rollback-to-an-old-version case: no ``/ready`` (404), or a static-file HTML answer."""
    stub = Stub({"/api/health/ready": [ready_answer],
                 "/api/health": [(200, b'{"status":"ok","version":"1.1.0"}')]})  # fmt: skip
    try:
        assert su.http_health(stub.port)() == {"status": "ok", "version": "1.1.0"}
    finally:
        stub.close()
    assert "/api/health" in stub.seen


def test_a_ready_503_is_not_healthy_even_while_liveness_says_ok():
    stub = Stub({"/api/health/ready": [(503, b"")],
                 "/api/health": [(200, b'{"status":"ok","version":"1.1.0"}')]})  # fmt: skip
    try:
        assert _wait(su.http_health(stub.port), wait=5) == "timeout"
    finally:
        stub.close()
    assert "/api/health" not in stub.seen  # liveness alone is never accepted while /ready says 503
