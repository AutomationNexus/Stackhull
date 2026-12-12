"""The storage.ownership job kind and the app-dirs provider binding."""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.core import jobs
from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records
from stackhull.lifecycle.install import install_app
from stackhull.storage import ownership, ownership_job
from stackhull.storage.ownership import ApplyReport, OwnershipCancelled


@pytest.fixture
def rt(state_dir, rt):
    """The shared ``rt`` plus the settings the job reads."""
    from _render_helpers import settings

    rt.settings = settings(media={"puid": 1234, "pgid": 4321})
    return rt


@pytest.fixture
def seen(monkeypatch):
    """Replace ``apply``; the stub records its arguments and reports progress once."""
    box = SimpleNamespace(args=None, raises=None)

    def fake_apply(roots, uid, gid, **kw):
        box.args = (roots, uid, gid, kw)
        kw["progress"](50, 100, "/srv/cs/data")
        if box.raises:
            raise box.raises
        return ApplyReport(roots=[str(r) for r in roots], seen=7, changed=3, vanished=1, skipped_mounts=2)

    monkeypatch.setattr(ownership_job, "apply", fake_apply)
    monkeypatch.setattr(ownership_job, "resolve_roots", lambda s, dirs: [f"root:{d}" for d in dirs])
    monkeypatch.setattr(ownership, "_app_dirs_provider", lambda: ["Sonarr"])
    return box


def test_the_job_applies_the_media_ids_and_logs_the_report(rt, seen):
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("storage.ownership", {"cross_mounts": True}, actor="operator")
        assert rec.status == "succeeded", rec.error
        log = (rt.paths.root / rec.log_path).read_text(encoding="utf-8")
    finally:
        runner.stop(timeout=5)
    roots, uid, gid, kw = seen.args
    assert (roots, uid, gid) == (["root:Sonarr"], 1234, 4321)
    assert kw["cross_mounts"] is True
    assert kw["checkpoint_dir"] == rt.paths.root / "ownership"
    assert isinstance(kw["cancel"], ownership.CancelToken)
    assert "ownership: 7 seen, 3 changed, 1 vanished, 2 mounts skipped" in log


def test_cross_mounts_default_off(rt, seen):
    runner = JobRunner(rt)
    try:
        runner.run_inline("storage.ownership", {}, actor="operator")
    finally:
        runner.stop(timeout=5)
    assert seen.args[3]["cross_mounts"] is False


def test_a_cancelled_apply_is_a_cancelled_job(rt, seen):
    seen.raises = OwnershipCancelled()
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("storage.ownership", {}, actor="operator")
    finally:
        runner.stop(timeout=5)
    assert rec.status == "cancelled"


def test_the_kind_is_single_flight_and_takes_no_locks(rt):
    spec = jobs._KINDS["storage.ownership"]
    assert spec.single_flight is True
    assert spec.locks({}, rt) == []


def test_progress_is_a_percentage(rt):
    ctx = SimpleNamespace(progress=lambda pct, note: calls.append((pct, note)))
    calls: list = []
    report = ownership_job._progress(ctx)
    report(50, 100, "/x")
    report(5, None, "/x")
    report(500, 100, "/x")
    assert [c[0] for c in calls] == [50, 0, 99]


def test_register_providers_binds_installed_puid_apps(life, monkeypatch):
    srv, port = serve()
    try:
        runtime = life.build(web={"port": port, "runs_as": "lsio"})
        monkeypatch.setattr(ownership, "_app_dirs_provider", list)
        records.register_providers(runtime.db, runtime.registry)
        assert ownership.app_dirs() == []  # not installed yet
        install_app(StubCtx(runtime), "web")
        assert ownership.app_dirs() == ["Web"]  # runs_as lsio: a puid:pgid app
    finally:
        srv.shutdown()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd")
def test_the_job_never_chowns_a_managed_secret_render(rt, tmp_path, monkeypatch):
    """The real walk under the job skips a 0:<pgid> 0640 render and fixes its siblings."""
    root = tmp_path / "CrossSeed"
    (root / "config").mkdir(parents=True)
    js = root / "config" / "config.js"
    js.write_text("module.exports = {};\n")
    os.chmod(js, 0o640)
    real = os.stat

    def fake_stat(path, *a, **kw):  # a non-root test cannot chown to 0: present it as 0:4321
        st = real(path, *a, **kw)
        if kw.get("dir_fd") is not None and path == "config.js":
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 4321, st.st_size,
                                   int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
        return st

    chowned: list = []
    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "chown", lambda name, uid, gid, **kw: chowned.append((name, uid, gid)))
    monkeypatch.setattr(ownership_job, "resolve_roots", lambda s, dirs: [root])
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("storage.ownership", {}, actor="operator")
    finally:
        runner.stop(timeout=5)
    assert rec.status == "succeeded", rec.error
    assert chowned == [("config", 1234, 4321)]
