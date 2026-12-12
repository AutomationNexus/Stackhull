"""Per-file stack baselines recorded at deploy completion and compared report-only."""

from __future__ import annotations

import hashlib
import os
import stat
from types import SimpleNamespace

import pytest

from stackhull.core.db import Database
from stackhull.lifecycle import records, stackfiles

COMPOSE = b"services: {web: {}}\n"
ENV = b"CS_SECRET__PW='hunter2'\n"


@pytest.fixture
def rt(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SimpleNamespace(db=db, paths=state_dir)
    db.close()


def deploy(rt, app="web"):
    records.upsert_app(rt.db, app, options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(rt.db, app, 1)
    records.insert_deployment(rt.db, app, rev=1, image_refs={}, render_hash="sha256:" + "a" * 64, status="active")
    return records.active_deployment(rt.db, app)


def build(rt, app="web", *, compose=COMPOSE, env=ENV, files=None, hooks=None):
    root = rt.paths.stacks / app
    (root / "files" / "conf").mkdir(parents=True, exist_ok=True)
    (root / "compose.yml").write_bytes(compose)
    (root / ".env").write_bytes(env)
    for rel, data in (files or {}).items():
        p = root / "files" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    if os.name == "posix":
        os.chmod(root / "compose.yml", 0o600)
        os.chmod(root / ".env", 0o600)
        os.chmod(root / "files" / "conf", 0o750)
    if hooks is not None:
        (root / ".hook-files").write_text("\n".join(hooks) + "\n", encoding="utf-8")
    return root


def harvest(rt, dep, app="web"):
    return stackfiles.harvest(rt, app, dep.id)


def drift(rt, dep, app="web", skip=frozenset()):
    return stackfiles.file_drift(rt, app, dep, skip=skip)


def test_harvest_records_compose_env_and_nested_files(rt):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"db_pass = x\n", "entrypoint.sh": b"#!/bin/sh\n"})
    if os.name == "posix":
        os.chmod(root / "files" / "conf" / "app.conf", 0o640)
    assert harvest(rt, dep) == 4
    rows = {r.path: r for r in records.deployment_files(rt.db, dep.id)}
    assert set(rows) == {".env", "compose.yml", "files/conf/app.conf", "files/entrypoint.sh"}
    conf = rows["files/conf/app.conf"]
    assert (conf.sha256, conf.size) == (hashlib.sha256(b"db_pass = x\n").hexdigest(), 12)
    assert conf.mode == stat.S_IMODE((root / "files" / "conf" / "app.conf").stat().st_mode)
    if os.name == "posix":
        assert rows[".env"].mode == 0o600 and rows["compose.yml"].mode == 0o600
        assert conf.mode == 0o640


def test_a_hook_owned_path_is_never_recorded(rt):
    dep = deploy(rt)
    build(rt, files={"conf/app.conf": b"x", "managed.conf": b"hook wrote me"}, hooks=["managed.conf"])
    harvest(rt, dep)
    paths = {r.path for r in records.deployment_files(rt.db, dep.id)}
    assert "files/managed.conf" not in paths and "files/conf/app.conf" in paths


@pytest.mark.parametrize("entry", ["/etc/passwd", "../outside", "conf/../../escape"])
def test_an_absolute_or_dotdot_hook_entry_is_ignored(rt, entry):
    dep = deploy(rt)
    build(rt, files={"conf/app.conf": b"x"}, hooks=[entry, "conf/app.conf"])
    harvest(rt, dep)
    paths = {r.path for r in records.deployment_files(rt.db, dep.id)}
    assert "files/conf/app.conf" not in paths  # the normal entry is honoured
    assert all(".." not in p and not p.startswith("files//") for p in paths)


def test_a_second_harvest_replaces_stale_rows(rt):
    dep = deploy(rt)
    root = build(rt, files={"old.conf": b"gone soon"})
    harvest(rt, dep)
    (root / "files" / "old.conf").unlink()
    (root / "files" / "new.conf").write_bytes(b"fresh")
    harvest(rt, dep)
    paths = {r.path for r in records.deployment_files(rt.db, dep.id)}
    assert "files/old.conf" not in paths and "files/new.conf" in paths


def test_no_baseline_reads_none_and_a_match_reads_empty(rt):
    dep = deploy(rt)
    build(rt)
    assert drift(rt, dep) is None
    harvest(rt, dep)
    assert drift(rt, dep) == []


@pytest.mark.parametrize("target", ["compose.yml", ".env", "files/conf/app.conf"])
def test_an_edited_tracked_file_is_reported_by_its_relative_path(rt, target):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"db_pass = x\n"})
    harvest(rt, dep)
    path = root / target
    path.write_bytes(path.read_bytes().replace(b"x", b"y") if target.endswith(".conf") else b"changed\n")
    assert drift(rt, dep) == [target]


def test_a_size_difference_alone_is_reported(rt):
    dep = deploy(rt)
    build(rt)
    harvest(rt, dep)
    rows = records.deployment_files(rt.db, dep.id)
    fake = [records.FileRecord(r.path, r.sha256, r.size + 1, r.mode) if r.path == ".env" else r for r in rows]
    records.replace_deployment_files(rt.db, dep.id, fake)
    assert drift(rt, dep) == [".env"]


def test_an_unreadable_tracked_file_is_reported_not_raised(rt, monkeypatch):
    dep = deploy(rt)
    build(rt)
    harvest(rt, dep)

    def boom(_path):
        raise OSError("read refused")

    monkeypatch.setattr(stackfiles, "_digest", boom)
    assert drift(rt, dep) == [".env", "compose.yml"]


def test_a_missing_tracked_file_is_reported(rt):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"x"})
    harvest(rt, dep)
    (root / "files" / "conf" / "app.conf").unlink()
    assert drift(rt, dep) == ["files/conf/app.conf"]


def test_a_non_regular_file_where_a_tracked_one_was_is_reported(rt):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"x"})
    harvest(rt, dep)
    path = root / "files" / "conf" / "app.conf"
    try:
        path.unlink()
        path.symlink_to(root / "compose.yml")
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    assert drift(rt, dep) == ["files/conf/app.conf"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only")
def test_a_mode_difference_is_reported(rt):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"x"})
    harvest(rt, dep)
    path = root / "files" / "conf" / "app.conf"
    os.chmod(path, (path.stat().st_mode & 0o777) ^ 0o040)  # flip a bit off the umask-derived baseline
    assert drift(rt, dep) == ["files/conf/app.conf"]


def test_an_extra_file_under_files_is_reported(rt):
    dep = deploy(rt)
    root = build(rt)
    harvest(rt, dep)
    (root / "files" / "intruder.conf").write_bytes(b"planted")
    assert drift(rt, dep) == ["files/intruder.conf"]


def test_an_extra_hook_owned_file_is_not_reported(rt):
    dep = deploy(rt)
    root = build(rt)
    harvest(rt, dep)
    (root / "files" / "managed.conf").write_bytes(b"a hook wrote this later")
    (root / ".hook-files").write_text("managed.conf\n", encoding="utf-8")
    assert drift(rt, dep) == []


def test_a_hook_owned_tracked_path_is_skipped_when_a_hook_takes_it_over(rt):
    dep = deploy(rt)
    root = build(rt, files={"conf/app.conf": b"x"})
    harvest(rt, dep)
    (root / "files" / "conf" / "app.conf").write_bytes(b"the hook rewrote it")
    (root / ".hook-files").write_text("conf/app.conf\n", encoding="utf-8")
    assert drift(rt, dep) == []


def test_a_symlink_under_files_is_drift_and_never_read_through(rt, tmp_path, monkeypatch):
    dep = deploy(rt)
    root = build(rt)
    harvest(rt, dep)
    outside = tmp_path / "outside-secret"
    outside.write_bytes(b"never hash this")
    link = root / "files" / "link"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    seen = []
    real = stackfiles._digest
    monkeypatch.setattr(stackfiles, "_digest", lambda p: seen.append(p) or real(p))
    assert drift(rt, dep) == ["files/link"]
    assert link not in seen


def test_a_symlinked_directory_under_files_is_drift_and_not_descended(rt, tmp_path):
    dep = deploy(rt)
    root = build(rt)
    harvest(rt, dep)
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "planted.conf").write_bytes(b"out of tree")
    try:
        (root / "files" / "dir").symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    assert drift(rt, dep) == ["files/dir"]


def test_skip_hides_paths_already_reported(rt):
    dep = deploy(rt)
    root = build(rt)
    harvest(rt, dep)
    (root / "compose.yml").write_bytes(b"edited\n")
    (root / "files" / "extra.conf").write_bytes(b"x")
    assert drift(rt, dep, skip=frozenset({"compose.yml"})) == ["files/extra.conf"]


def test_harvest_never_raises_and_stores_nothing_partial(rt, monkeypatch):
    dep = deploy(rt)
    build(rt, files={"conf/app.conf": b"x"})
    records.replace_deployment_files(rt.db, dep.id, [records.FileRecord(".env", "sha256:x", 1, 0o600)])
    before = records.deployment_files(rt.db, dep.id)

    def boom(path):
        raise OSError("unreadable")

    monkeypatch.setattr(stackfiles, "_digest", boom)
    assert harvest(rt, dep) is None
    assert records.deployment_files(rt.db, dep.id) == before  # the previous baseline is untouched


def test_harvest_without_a_deployment_records_nothing(rt):
    build(rt)
    assert stackfiles.harvest(rt, "web", None) is None


def test_harvest_logs_and_continues_when_the_database_fails(rt, monkeypatch):
    dep = deploy(rt)
    build(rt)
    lines = []

    def boom(*a, **k):
        raise RuntimeError("db gone")

    monkeypatch.setattr(records, "replace_deployment_files", boom)
    assert stackfiles.harvest(rt, "web", dep.id, ctx=SimpleNamespace(log=lines.append)) is None
    assert lines and "not recorded" in lines[0] and "hunter2" not in lines[0]
