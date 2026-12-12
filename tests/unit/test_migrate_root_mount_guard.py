"""Step 0 refuses when a v1 root is no longer on the mount the dry-run saw.

The prod shape: ``data_root`` is a subdirectory of an NFS export the operator did not confirm in the
``--mounts`` answers (the legacy path). The dry-run records each root's covering mount (point, type,
a digest of the source) and its resolved path; step 0 compares the live table through the same
``HostEnv.proc`` seam first, then stats only what it must, on a thread with a timeout, before it
measures, probes, backs up or snapshots anything. Fixtures use ``example.com`` sources only.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.core import mountinfo, redaction
from stackhull.core.db import Database
from stackhull.migrate import apply as A
from stackhull.migrate import mount_policy as M
from stackhull.migrate.apply import Seams, StepError, run_apply
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.reports import get_report, store_report
from stackhull.migrate.steps import s00_preconditions as S0

NAS = "nas.example.com:/export/media"


class Ctx:
    def __init__(self):
        self.logs = []

    def log(self, msg):
        self.logs.append(msg)

    def step(self, name):
        pass

    def progress(self, pct, note=None):
        pass

    def check_cancel(self):
        pass

    @contextmanager
    def locked(self, *names):
        yield


def write_table(fx, *rows, root=("ext4", "rootfs")):
    """Write ``proc/self/mountinfo``: ``/`` (type, source) plus ``(mount_point, fstype, source)`` rows; later rows win ties."""
    text = f"22 1 0:20 / / rw shared:1 - {root[0]} {root[1]} rw\n" + "".join(
        f"{40 + i} 22 0:{50 + i} / {mp} rw shared:{3 + i} - {fs} {src} rw\n" for i, (mp, fs, src) in enumerate(rows))
    path = fx.root / "proc" / "self" / "mountinfo"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def export(fx):
    return fx.data_root.parent.as_posix()


def data(fx):
    return fx.data_root.as_posix()


@pytest.fixture
def fx(tmp_path):
    fx = build_v1(Path(os.path.realpath(tmp_path)))  # resolved paths: no Windows 8.3 short names
    write_table(fx, (export(fx), "nfs4", NAS))  # data_root is a subdirectory of the export
    return fx


def dry_run(fx, tmp_path):
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    doc = rep.to_dict()
    doc["blockers"], doc["generated_at"] = [], datetime.now(UTC).isoformat()
    return doc


def section3(doc):
    return next(s for s in doc["sections"] if s["n"] == 3)


@pytest.fixture
def report(fx, tmp_path):
    return dry_run(fx, tmp_path)


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "cs.db")
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def rt(tmp_path, fx, db):
    root = tmp_path / "state"
    root.mkdir()
    return SimpleNamespace(paths=SimpleNamespace(root=root), docker=fx.docker, registry=Registry.load(),
                           db=db, bootstrap=SimpleNamespace(port=8801), host=object())  # fmt: skip


@pytest.fixture
def ran(monkeypatch):
    """Step 0 alone, with every later stage of it recorded: disk, probes, backup, snapshot."""
    calls = []
    monkeypatch.setattr(A, "STEPS", [S0.STEP])
    real_disk, real_snap = S0.disk_check, S0.take_snapshot
    monkeypatch.setattr(S0, "disk_check", lambda env: calls.append("disk") or real_disk(env))
    monkeypatch.setattr(S0, "take_snapshot", lambda *a, **k: calls.append("snapshot") or real_snap(*a, **k))
    return calls


def run0(rt, fx, report, calls):
    ctx = Ctx()
    seams = Seams(probes=lambda env: calls.append("probes") or {"root_squash": (True, "ok"), "hardlink": (True, "ok"),
                                                                "bridge_host": (True, "ok")},
                  backup=lambda env: calls.append("backup") or "set-1", free_bytes=lambda p: 1 << 60)  # fmt: skip
    try:
        run_apply(rt, ctx, report, host=fx.env, seams=seams)
    finally:
        run0.ctx = ctx
    return Ledger.newest(rt.paths.root)


def refused(rt, fx, report, calls):
    """Assert step 0 stopped with ``root_mount_changed`` before anything else in it ran; return the message and log."""
    with pytest.raises(StepError) as exc:
        run0(rt, fx, report, calls)
    led = Ledger.newest(rt.paths.root)
    assert exc.value.code == "root_mount_changed"
    assert calls == []  # before the disk check, the probes, the backup and the snapshot
    assert led.state == "stopped" and led.step("s0")["error"] == "root_mount_changed"
    assert not (led.run_dir / "v1").exists()
    assert not any(NAS in m for m in run0.ctx.logs)  # a source never reaches the log
    return str(exc.value), run0.ctx.logs


def passed(rt, fx, report, calls):
    led = run0(rt, fx, report, calls)
    assert led.state == "applied" and led.step("s0")["state"] == "done"
    assert calls == ["disk", "probes", "backup", "snapshot"]


def trigger_on_stat(monkeypatch, path, then):
    """A stat that, on ``path``, runs ``then()`` first (an automount firing), then stats for real."""
    def stat(p, *a, **k):
        if Path(p).as_posix() == path:
            then()
        return os.stat(p, *a, **k)

    monkeypatch.setattr(M, "_stat", stat)


# ------------------------------------------------------------------ the dry-run records


def test_the_dry_run_records_each_roots_covering_mount_with_a_source_digest(fx, report):
    roots = report["plan"]["mounts"]["roots"]
    assert roots == {
        "config_root": {"path": fx.config_root.as_posix(), "resolved": fx.config_root.as_posix(), "mount_point": "/",
                        "fstype": "ext4", "source_digest": M.source_digest("rootfs"), "exists": True},
        "data_root": {"path": data(fx), "resolved": data(fx), "mount_point": export(fx), "fstype": "nfs4",
                      "source_digest": M.source_digest(NAS), "exists": True},
    }  # fmt: skip
    assert len(roots["data_root"]["source_digest"]) == 16 and NAS not in str(roots)
    assert report["plan"]["mounts"]["declarations"] == {}  # not confirmed: the legacy path
    assert M.declarations(report["plan"]) == {}  # the new key is never a declaration


def test_no_table_at_the_dry_run_records_no_roots(tmp_path):
    fx = build_v1(Path(os.path.realpath(tmp_path)))  # no proc/self/mountinfo
    assert "roots" not in dry_run(fx, tmp_path)["plan"]["mounts"]


def test_a_truncated_table_at_the_dry_run_records_no_roots_and_warns(fx, tmp_path, monkeypatch):
    monkeypatch.setattr(mountinfo, "MAX_RECORDS", 1)
    doc = dry_run(fx, tmp_path)
    assert "roots" not in doc["plan"]["mounts"]
    assert M.TRUNCATED_WARNING in section3(doc)["warnings"]


def test_the_dry_run_looks_a_symlinked_root_up_by_its_resolved_path(fx, tmp_path, monkeypatch):
    elsewhere = fx.root / "elsewhere"
    elsewhere.mkdir()
    write_table(fx, (export(fx), "nfs4", NAS), (elsewhere.as_posix(), "nfs4", "nas2.example.com:/export/x"))
    monkeypatch.setattr(M, "_realpath", lambda p: elsewhere.as_posix() if Path(p).as_posix() == data(fx) else os.path.realpath(p))
    got = dry_run(fx, tmp_path)["plan"]["mounts"]["roots"]["data_root"]
    assert got["path"] == data(fx) and got["resolved"] == elsewhere.as_posix() and got["mount_point"] == elsewhere.as_posix()


def test_the_dry_run_records_a_root_that_does_not_answer_as_missing(fx, tmp_path, monkeypatch):
    monkeypatch.setattr(M, "STAT_TIMEOUT", 0.1)
    trigger_on_stat(monkeypatch, data(fx), lambda: time.sleep(1.0))
    doc = dry_run(fx, tmp_path)
    roots = doc["plan"]["mounts"]["roots"]
    assert roots["data_root"]["exists"] is False and roots["data_root"]["mount_point"] == export(fx)
    assert roots["config_root"]["exists"] is True
    assert any(w.startswith(f"data_root {data(fx)} does not answer") for w in section3(doc)["warnings"])


def test_the_dry_run_records_the_mount_an_automount_stat_triggers(fx, tmp_path, monkeypatch):
    write_table(fx, (export(fx), "autofs", "systemd-1"))  # idle automount
    trigger_on_stat(monkeypatch, data(fx), lambda: write_table(fx, (export(fx), "autofs", "systemd-1"),
                                                                 (export(fx), "nfs4", NAS)))  # fmt: skip
    got = dry_run(fx, tmp_path)["plan"]["mounts"]["roots"]["data_root"]
    assert got["fstype"] == "nfs4" and got["source_digest"] == M.source_digest(NAS)


# ------------------------------------------------------------------ step 0 refuses: data_root


def test_step_0_refuses_when_the_export_is_gone_even_with_a_stub_dir(rt, fx, report, ran):
    write_table(fx)  # only "/" now; data_root still exists as a directory on the root filesystem
    assert fx.data_root.is_dir()
    _, logs = refused(rt, fx, report, ran)
    line = next(m for m in logs if m.startswith("data_root "))
    assert f"data_root {data(fx)} was on {export(fx)} (nfs4) at the dry-run, now on / (ext4)" in line
    assert "run the dry-run again" in line


@pytest.mark.parametrize("now", [
    ("nfs4", "nas2.example.com:/export/media"),  # another export on the same point
    ("cifs", NAS),                               # another filesystem type
])  # fmt: skip
def test_step_0_refuses_when_the_mount_identity_changed(rt, fx, report, ran, now):
    write_table(fx, (export(fx), *now))
    _, logs = refused(rt, fx, report, ran)
    assert any(m.startswith("data_root ") and "at the dry-run, now on" in m for m in logs)
    assert not any("nas2.example.com" in m for m in logs)


def test_step_0_refuses_when_only_the_mount_point_changed(rt, fx, report, ran):
    write_table(fx, (data(fx), "nfs4", NAS))  # the same export and type, now mounted on data_root itself
    _, logs = refused(rt, fx, report, ran)
    assert any(m.startswith("data_root ") and f"now on {data(fx)} (nfs4)" in m for m in logs)


def test_step_0_refuses_when_another_mount_now_covers_the_root(rt, fx, report, ran):
    write_table(fx, (export(fx), "nfs4", NAS), (data(fx), "nfs4", NAS))
    refused(rt, fx, report, ran)


def test_step_0_refuses_when_the_table_is_unreadable(rt, fx, report, ran):
    (fx.root / "proc" / "self" / "mountinfo").unlink()
    _, logs = refused(rt, fx, report, ran)
    assert any("mount table is unavailable" in m for m in logs)


def test_step_0_refuses_a_truncated_table(rt, fx, report, ran, monkeypatch):
    monkeypatch.setattr(mountinfo, "MAX_RECORDS", 1)
    msg, logs = refused(rt, fx, report, ran)
    assert "cut short" in msg and any("cut short" in m for m in logs)


def test_step_0_refuses_when_the_root_directory_vanished(rt, fx, report, ran, tmp_path):
    shutil.move(str(fx.data_root), str(tmp_path / "moved-away"))
    _, logs = refused(rt, fx, report, ran)
    assert any(m.startswith("data_root ") and "is gone now" in m for m in logs)


def test_a_stat_oserror_reads_as_gone(rt, fx, report, ran, monkeypatch):
    def boom():
        raise PermissionError("denied")

    trigger_on_stat(monkeypatch, data(fx), boom)
    msg, _ = refused(rt, fx, report, ran)
    assert "data_root is gone" in msg


def test_a_root_that_does_not_answer_refuses_within_the_timeout(rt, fx, report, ran, monkeypatch):
    monkeypatch.setattr(M, "STAT_TIMEOUT", 0.1)
    released = threading.Event()  # the stat blocks until the test is done (at most 20 s), never on a fixed sleep
    trigger_on_stat(monkeypatch, data(fx), lambda: released.wait(20.0))
    t0 = time.monotonic()
    try:
        msg, _ = refused(rt, fx, report, ran)
        assert time.monotonic() - t0 < 15.0  # the step did not wait for the blocked stat (load-tolerant bound)
    finally:
        released.set()
    assert msg.startswith("data_root does not answer (a hard NFS mount whose server is down?)")


def test_step_0_refuses_when_the_root_resolves_elsewhere_now(rt, fx, report, ran, monkeypatch):
    elsewhere = fx.data_root.parent / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setattr(M, "_realpath", lambda p: elsewhere.as_posix() if Path(p).as_posix() == data(fx) else os.path.realpath(p))
    msg, logs = refused(rt, fx, report, ran)
    assert "resolves to another directory" in msg
    assert any(f"now to {elsewhere.as_posix()}" in m for m in logs)


def test_an_idle_automount_is_triggered_and_the_reread_table_matches(rt, fx, report, ran, monkeypatch):
    write_table(fx, (export(fx), "autofs", "systemd-1"))  # expired since the dry-run
    trigger_on_stat(monkeypatch, data(fx), lambda: write_table(fx, (export(fx), "autofs", "systemd-1"),
                                                                 (export(fx), "nfs4", NAS)))  # fmt: skip
    passed(rt, fx, report, ran)


def test_an_automount_that_does_not_come_up_refuses(rt, fx, report, ran):
    write_table(fx, (export(fx), "autofs", "systemd-1"))
    _, logs = refused(rt, fx, report, ran)
    assert any(f"now on {export(fx)} (autofs)" in m for m in logs)


# ------------------------------------------------------------------ the root filesystem (config_root)


def test_a_changed_root_device_on_slash_passes(rt, fx, report, ran):
    write_table(fx, (export(fx), "nfs4", NAS), root=("ext4", "/dev/sdb1"))  # device names move across reboots
    passed(rt, fx, report, ran)


def test_step_0_refuses_when_slash_changed_type(rt, fx, report, ran):
    write_table(fx, (export(fx), "nfs4", NAS), root=("xfs", "rootfs"))
    _, logs = refused(rt, fx, report, ran)
    assert any(m.startswith("config_root ") and "was on / (ext4)" in m and "now on / (xfs)" in m for m in logs)


def test_step_0_refuses_when_config_root_moved_from_slash_to_a_mount(rt, fx, report, ran):
    write_table(fx, (export(fx), "nfs4", NAS), (fx.config_root.as_posix(), "nfs4", "nas.example.com:/export/config"))
    _, logs = refused(rt, fx, report, ran)
    assert any(m.startswith("config_root ") and f"now on {fx.config_root.as_posix()} (nfs4)" in m for m in logs)


def test_step_0_refuses_when_config_root_vanished(rt, fx, report, ran, tmp_path):
    shutil.move(str(fx.config_root), str(tmp_path / "config-away"))
    msg, _ = refused(rt, fx, report, ran)
    assert "config_root is gone" in msg


# ------------------------------------------------------------------ a report that cannot be compared


@pytest.mark.parametrize("damage", [
    lambda r: "not a mapping",
    lambda r: {**r, "data_root": "nope"},
    lambda r: {**r, "data_root": {k: v for k, v in r["data_root"].items() if k != "source_digest"}},
    lambda r: {**r, "data_root": {**r["data_root"], "exists": "yes"}},
    lambda r: {**r, "data_root": {**r["data_root"], "mount_point": ""}},
    lambda r: {**r, "backup_root": r["data_root"]},
])  # fmt: skip
def test_a_malformed_roots_entry_fails_closed_with_a_clear_message(rt, fx, report, ran, damage):
    mounts = report["plan"]["mounts"]
    mounts["roots"] = damage(mounts["roots"])
    msg, logs = refused(rt, fx, report, ran)
    assert msg == M.INCOMPARABLE
    assert any("malformed" in m and "roll back and re-run the dry-run" in m for m in logs)


def test_the_stored_report_round_trips_and_passes(rt, fx, report, ran, db):
    stored = get_report(db, store_report(db, report, "cli")["id"])
    assert stored["plan"]["mounts"]["roots"] == report["plan"]["mounts"]["roots"]
    passed(rt, fx, stored, ran)


def test_a_root_path_masked_by_the_report_redaction_cannot_be_compared(rt, fx, report, ran, db):
    part = fx.data_root.parent.name  # "storage": a registered secret value that a root path happens to contain
    assert redaction.register_secret_value(part)
    try:
        stored = get_report(db, store_report(db, report, "cli")["id"])
    finally:
        redaction.reset()
    assert redaction.MASK in stored["plan"]["mounts"]["roots"]["data_root"]["path"]
    msg, logs = refused(rt, fx, stored, ran)
    assert msg == M.INCOMPARABLE and any("masked" in m for m in logs)


# ------------------------------------------------------------------ step 0 passes


def test_step_0_passes_when_nothing_changed(rt, fx, report, ran):
    passed(rt, fx, report, ran)


def test_an_older_report_without_roots_is_not_checked(rt, fx, report, ran):
    del report["plan"]["mounts"]["roots"]
    (fx.root / "proc" / "self" / "mountinfo").unlink()  # even with no table at all
    passed(rt, fx, report, ran)


def test_a_root_missing_at_the_dry_run_is_checked_for_its_mount_only(rt, fx, report, ran, tmp_path, monkeypatch):
    report["plan"]["mounts"]["roots"]["data_root"]["exists"] = False
    shutil.move(str(fx.data_root), str(tmp_path / "moved-away"))
    stats = []
    trigger_on_stat(monkeypatch, data(fx), lambda: stats.append(1))
    passed(rt, fx, report, ran)
    assert stats == []  # never stat'ed: the dry-run did not see it as a directory


def test_a_resume_rechecks_and_passes_once_the_export_is_back(rt, fx, report, ran):
    write_table(fx)
    refused(rt, fx, report, ran)
    write_table(fx, (export(fx), "nfs4", NAS))  # the operator mounted it again
    passed(rt, fx, report, ran)  # the same report resumes the stopped run


# ------------------------------------------------------------------ follow-ups


def test_the_dry_run_skips_a_root_the_report_redaction_would_mask(fx, tmp_path):
    assert redaction.register_secret_value(fx.data_root.parent.name)
    try:
        doc = dry_run(fx, tmp_path)
    finally:
        redaction.reset()
    roots = doc["plan"]["mounts"]["roots"]
    assert "data_root" not in roots and "config_root" in roots
    assert any("reads like a secret" in w for w in section3(doc)["warnings"])


def test_a_renamed_local_disk_passes_but_a_changed_type_does_not(rt, fx, ran, tmp_path):
    write_table(fx, (export(fx), "ext4", "/dev/sdb1"))
    report = dry_run(fx, tmp_path)
    write_table(fx, (export(fx), "ext4", "/dev/sdc1"))  # the same disk, renumbered after a reboot
    passed(rt, fx, report, ran)


def test_a_stat_that_raises_anything_reads_as_gone_not_as_a_hang(rt, fx, report, ran, monkeypatch):
    def boom():
        raise RuntimeError("unexpected")

    trigger_on_stat(monkeypatch, data(fx), boom)
    msg, _ = refused(rt, fx, report, ran)
    assert "data_root is gone" in msg
