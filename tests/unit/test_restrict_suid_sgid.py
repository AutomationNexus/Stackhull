"""Copies inside ``cs serve`` never chmod a setuid/setgid bit (the unit's ``RestrictSUIDSGID=yes``).

``restrict_suid_sgid`` models the unit's seccomp filter: any chmod whose mode holds ``S_ISUID`` or
``S_ISGID`` fails with EPERM, as on host B where s0's ``copytree`` of v1's setgid
state root failed. Plain test runs never saw it: they run outside the unit and had no setgid dirs.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest
from test_backups import go, world  # noqa: F401
from test_backups_restore import calls, live, restore_job  # noqa: F401
from test_migrate_rollback import cut_over, x  # noqa: F401
from test_migrate_rollback import run as run_migrate_rollback
from test_updates_rollback import applied_update, run_rollback
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.backups import restore
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import take_snapshot

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="setuid/setgid bits exist on POSIX only")

HIGH = stat.S_ISUID | stat.S_ISGID


def _refuse(real):
    def call(target, mode, *a, **k):
        if mode & HIGH:
            raise PermissionError(errno.EPERM, "Operation not permitted (RestrictSUIDSGID)", str(target))
        return real(target, mode, *a, **k)

    return call


@pytest.fixture
def restrict_suid_sgid(monkeypatch):
    """Call it to make ``os.chmod``/``fchmod``/``lchmod`` and ``Path.chmod`` refuse S_ISUID|S_ISGID with EPERM."""

    def harden():
        for name in ("chmod", "fchmod", "lchmod"):
            if hasattr(os, name):
                monkeypatch.setattr(os, name, _refuse(getattr(os, name)))
        monkeypatch.setattr(Path, "chmod", _refuse(Path.chmod))

    return harden


def mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_the_fixture_reproduces_the_host_b_failure(tmp_path, restrict_suid_sgid):
    """Model check: a plain ``copytree`` of a setgid dir fails under the fixture exactly as in the unit."""
    src = tmp_path / "src"
    src.mkdir()
    src.chmod(0o2775)
    restrict_suid_sgid()
    with pytest.raises(shutil.Error, match="Operation not permitted"):
        shutil.copytree(src, tmp_path / "dst", symlinks=True)


# -- item 1: the v1 snapshot ------------------------------------------------------------------


def setgid_state_root(fx) -> Path:
    """Give the v1 fixture's state root host B's shape: setgid root and locks/, a setgid subdir, a link."""
    state = fx.state_path.parent
    (state / "locks" / "inner").mkdir(parents=True)
    (state / "locks" / "inner" / "held").write_text("x", encoding="utf-8")
    (state / "audit.log").write_text("line\n", encoding="utf-8")
    (state / "audit.log").chmod(0o600)
    (state / "current").symlink_to(fx.state_path.name)
    (state / "locks" / "inner").chmod(0o2770)
    (state / "locks").chmod(0o2770)
    state.chmod(0o2775)
    return state


def test_the_snapshot_copies_a_setgid_state_root_under_the_hardening(tmp_path, restrict_suid_sgid):
    """Fails on 3ef3553 (``shutil.Error`` EPERM from s0's copytree), passes with the fix."""
    fx = build_v1(tmp_path)
    plan = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                       state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None)).to_dict()["plan"]  # fmt: skip
    state = setgid_state_root(fx)
    before = {p: mode(p) for p in (state, state / "locks", state / "locks" / "inner")}
    run = tmp_path / "run"
    run.mkdir()
    restrict_suid_sgid()
    take_snapshot(plan, run, docker=fx.docker, registry=Registry.load())
    copy = run / "v1" / "state"
    assert (copy / fx.state_path.name).read_bytes() == fx.state_path.read_bytes()
    assert (copy / "locks" / "inner" / "held").read_text(encoding="utf-8") == "x"
    assert (copy / "current").is_symlink() and os.readlink(copy / "current") == fx.state_path.name
    for base, _dirs, files in os.walk(run / "v1"):
        assert mode(Path(base)) == 0o700, base
        for name in files:
            p = Path(base, name)
            if not p.is_symlink():
                assert mode(p) == 0o600, p
    assert {p: mode(p) for p in before} == before  # v1's own modes are never touched


# -- item 2: rollback never rewrites the v1 state root -------------------------------------------


def test_rollback_leaves_the_live_setgid_state_root_alone(x, tmp_path, restrict_suid_sgid):  # noqa: F811
    """Guard for the item 2 finding; passes on 3ef3553 too (rollback never restores v1/state)."""
    state = tmp_path / "v1state"
    (state / "locks").mkdir(parents=True)
    (state / "state.json").write_text("{}", encoding="utf-8")
    (state / "locks").chmod(0o2770)
    state.chmod(0o2775)
    x.env.report["plan"]["v1_state_path"] = str(state / "state.json")
    cut_over(x)
    restrict_suid_sgid()
    assert run_migrate_rollback(x).state == "rolled_back"
    assert (mode(state), mode(state / "locks")) == (0o2775, 0o2770)
    assert (state / "state.json").read_text(encoding="utf-8") == "{}"


# -- item 3: the review fixes ------------------------------------------------------------------


def test_carry_over_copies_a_setgid_dir_under_the_hardening(tmp_path, restrict_suid_sgid):
    """Fails on 3ef3553 (``copytree``'s copystat chmods 02775), passes with the fix."""
    src, stage = tmp_path / "live", tmp_path / "stage"
    (src / "cache" / "sub").mkdir(parents=True)
    (src / "cache" / "sub" / "f.bin").write_text("x", encoding="utf-8")
    (src / "cache" / "sub" / "f.bin").chmod(0o640)
    (src / "cache" / "link").symlink_to("sub/f.bin")
    (src / "cache" / "sub").chmod(0o2770)
    (src / "cache").chmod(0o2775)
    os.utime(src / "cache" / "sub" / "f.bin", (1_000_000, 1_000_000))
    stage.mkdir()
    restrict_suid_sgid()
    restore.carry_over(src, stage, ["cache"])
    got = stage / "cache"
    assert (mode(got), mode(got / "sub"), mode(got / "sub" / "f.bin")) == (0o775, 0o770, 0o640)
    assert (got / "sub" / "f.bin").read_text(encoding="utf-8") == "x"
    assert os.stat(got / "sub" / "f.bin").st_mtime == 1_000_000
    assert (got / "link").is_symlink() and os.readlink(got / "link") == "sub/f.bin"


def test_carry_over_copies_a_setuid_file_under_the_hardening(tmp_path, restrict_suid_sgid):
    """Fails on 3ef3553 (``copy2`` chmods 04755), passes with the fix."""
    src, stage = tmp_path / "live", tmp_path / "stage"
    src.mkdir()
    (src / "tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (src / "tool").chmod(0o4755)
    stage.mkdir()
    restrict_suid_sgid()
    restore.carry_over(src, stage, ["tool"])
    assert mode(stage / "tool") == 0o755


def test_a_backup_restore_of_a_setgid_config_dir_works_under_the_hardening(world, calls, restrict_suid_sgid):  # noqa: F811
    """Fails on 3ef3553 (``os.chmod(stage, 02775)`` is EPERM), passes with the fix."""
    assert go(world.rt, ["alpha"]).status == "succeeded"
    (d,) = world.set_dirs()
    live(world).chmod(0o2775)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    restrict_suid_sgid()
    rec = restore_job(world, d.name)
    assert rec.status == "succeeded", rec.error
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert mode(live(world)) == 0o775  # the rwx bits come back; a setgid bit cannot be set in the unit


def test_an_update_rollback_of_a_setgid_config_dir_works_under_the_hardening(upd, restrict_suid_sgid):
    """Fails on 3ef3553 (``_put_config``'s ``os.chmod(stage, 02775)`` is EPERM), passes with the fix."""
    upd.cfg.chmod(0o2775)
    restrict_suid_sgid()
    applied_update(upd)
    rec = run_rollback(upd)
    assert rec.status == "succeeded", rec.error
    assert not (upd.cfg / "marker").exists()
    assert mode(upd.cfg) == 0o775
