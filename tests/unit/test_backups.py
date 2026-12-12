"""WP-23 part a2: backup sets, preflights, retention, reindex, the schedule and the job."""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import re
import sqlite3
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import StubCtx
from test_updates_check import OLD, deploy

from stackhull import __version__, notify
from stackhull.backups import archive, keys, run
from stackhull.core.jobs import JobCancelled
from stackhull.core.locks import LockBusy
from stackhull.core.scheduler import Daily
from stackhull.core.settings import Retention, Settings
from stackhull.docker.controller import ComposeResult, ContainerSummary, DockerUnavailable
from stackhull.lifecycle import records
from stackhull.lifecycle.health import HealthGateFailed

KEY = b"synthetic-backups-key-bytes-0001"
ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


class World:
    """A runtime with two installed apps, config dirs, a state dir and a backup target."""

    def __init__(self, rt, tmp_path, settings):
        self.rt, self.settings = rt, settings
        self.cfg, self.data, self.target = tmp_path / "cfg", tmp_path / "data", tmp_path / "target"

    def conf(self, group, **kw):
        """Set settings fields without validation (the paths are native, not POSIX, on Windows)."""
        for k, v in kw.items():
            object.__setattr__(getattr(self.settings, group), k, v)

    def set_dirs(self):
        return sorted(d for d in self.target.iterdir() if run.SET_RE.match(d.name)) if self.target.is_dir() else []


@pytest.fixture
def world(cli, tmp_path, monkeypatch):
    rt = configure(cli.build(apps={"alpha": {}, "beta": {}}))
    settings = rt.settings
    monkeypatch.setattr(type(rt), "settings", property(lambda self: settings))
    w = World(rt, tmp_path, settings)
    w.conf("paths", config_root=str(w.cfg), data_root=str(w.data), backup_target=str(w.target))
    # WP-54a flipped the default to on (ADR-067); these cases are about the plain path, and the
    # encrypted ones set the flag themselves.
    w.conf("backups", encrypt=False)
    for app, name in (("alpha", "Alpha"), ("beta", "Beta")):
        deploy(rt, app, {"main": (f"example.test/{app}", "1", OLD)})
        (w.cfg / name).mkdir(parents=True)
        (w.cfg / name / "config.txt").write_text(f"{app} config\n", encoding="utf-8")
    st = rt.paths.root
    rt.secrets.set("alpha_password", "synthetic-alpha-secret-value", kind="password")
    (st / "secrets" / "backups.key").write_bytes(KEY)
    for rel, text in {
        "local-token": "synthetic-local-token", "traefik/dynamic.yml": "http: {}\n",
        "certs/default/fullchain.pem": "synthetic cert\n", "stacks/alpha/compose.yml": "services: {}\n",
        "snapshots/s1/data": "x", "backups/old/data": "x", "docker-config/config.json": "{}",
    }.items():
        (st / rel).parent.mkdir(parents=True, exist_ok=True)
        (st / rel).write_text(text, encoding="utf-8")
    return w


@pytest.fixture
def events(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def go(rt, apps=None, *, pinned=False, actor="operator"):
    params = {"apps": apps or [], "pinned": pinned, "label": None, "actor": actor}
    return rt.runner.run_inline(run.KIND, params, actor=actor)


def index(d: Path) -> dict:
    return json.loads((d / "index.json").read_text(encoding="utf-8"))


def members(path: Path) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(path) as tf:
        return {m.name: m for m in tf.getmembers()}


def log_text(rt, rec) -> str:
    return rt.runner.log_path(rec.id).read_text(encoding="utf-8")


def row(rt, set_id):
    return rt.db.connection().execute("SELECT * FROM backups WHERE id = ?", (set_id,)).fetchone()


def activity_text(rt) -> str:
    return json.dumps([tuple(r) for r in rt.db.connection().execute("SELECT * FROM activity")], default=str)


# -- the set ----------------------------------------------------------------------------------


def run_backup_with(world, monkeypatch, app, snap, files):
    """Create ``files`` under ``<config_root>/<App>``, back up ``app`` and return the tar members."""
    rt, base = world.rt, world.cfg / app.title()
    for rel, blob in files.items():
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    real = rt.registry.get(app)
    manifest = SimpleNamespace(name=real.name, snapshot=real.snapshot.model_copy(update=snap))
    monkeypatch.setattr(run, "_app_base", lambda _rt, _app: (base, manifest, base))
    go(rt, [app])
    return members(world.set_dirs()[-1] / "apps" / f"{app}.tar.gz")


def backup_index_entry(world, app):
    setdir = world.set_dirs()[-1]
    return next(f for f in index(setdir)["files"] if f["file"] == f"apps/{app}.tar.gz")


@pytest.mark.parametrize(("globs", "scratch"), [
    (["transcode/**"], ["transcode/session.ts"]),
    (["temp"], ["temp/session"]),
    (["cache", "generated"], ["cache/art.jpg", "generated/thumb.jpg"]),
])  # fmt: skip
def test_a_sibling_scratch_dir_declared_by_a_glob_is_excluded(world, monkeypatch, globs, scratch):
    """Defect A: Plex `transcode/**`, Threadfin `temp` and Stash `cache`/`generated` are app-root
    globs. Re-keying them onto the config mount archived scratch data on every backup."""
    files = {"config.txt": b"keep\n", **{rel: b"x" * 64 for rel in scratch}}
    names = run_backup_with(world, monkeypatch, "alpha", {"exclude": globs, "sqlite": []}, files)
    tops = {rel.split("/")[0] for rel in scratch}
    assert "config.txt" in names
    assert not [n for n in names if n.split("/")[0] in tops]
    assert backup_index_entry(world, "alpha")["excludes"] == globs


def test_excludes_under_a_config_subdir_are_honoured(world, monkeypatch):
    """Sonarr mounts <App>/config: its excludes and logs.db are declared app-root-relative, so
    MediaCover is not archived and logs.db, undeclared, does not make every backup stop the app."""
    rt, base = world.rt, world.cfg / "Alpha"
    cfg = base / "config"
    (cfg / "MediaCover").mkdir(parents=True)
    (cfg / "MediaCover" / "poster.jpg").write_bytes(b"x" * 64)
    for name in ("app.db", "logs.db"):
        con = sqlite3.connect(cfg / name)
        con.execute("CREATE TABLE t (x)")
        con.commit()
        con.close()
    real = rt.registry.get("alpha")
    snap = real.snapshot.model_copy(
        update={"sqlite": ["config/app.db"], "exclude": ["config/MediaCover", "config/logs.db*"]}
    )
    manifest = SimpleNamespace(name=real.name, snapshot=snap)
    monkeypatch.setattr(run, "_app_base", lambda _rt, _app: (base, manifest, base))
    rec = go(rt, ["alpha"])
    text = log_text(rt, rec)
    assert "sqlite alpha config/app.db: method=online quick_check=ok" in text
    assert "undeclared" not in text
    setdir = world.set_dirs()[-1]
    names = members(setdir / "apps" / "alpha.tar.gz")
    assert "config/app.db" in names
    assert not [n for n in names if "MediaCover" in n or "logs.db" in n]
    entry = next(f for f in index(setdir)["files"] if f["file"] == "apps/alpha.tar.gz")
    assert entry["excludes"] == ["config/MediaCover", "config/logs.db*"]


def test_a_declared_database_at_the_app_base_is_copied_online(world, monkeypatch):
    rt, base = world.rt, world.cfg / "Alpha"
    con = sqlite3.connect(base / "app.db")
    con.execute("CREATE TABLE t (x)")
    con.commit()
    con.close()
    real = rt.registry.get("alpha")
    manifest = SimpleNamespace(name=real.name, snapshot=real.snapshot.model_copy(update={"sqlite": ["app.db"]}))
    monkeypatch.setattr(run, "_app_base", lambda _rt, _app: (base, manifest, base))
    rec = go(rt, ["alpha"])
    assert "sqlite alpha app.db: method=online quick_check=ok" in log_text(rt, rec)
    assert "undeclared" not in log_text(rt, rec)


def test_set_layout_and_index_fields(world, events):
    rt = world.rt
    rec = go(rt)
    assert rec.status == "succeeded" and events == []
    (d,) = world.set_dirs()
    assert sorted(p.name for p in d.iterdir()) == ["apps", "index.json", "manager.tar.gz"]
    assert sorted(p.name for p in (d / "apps").iterdir()) == ["alpha.tar.gz", "beta.tar.gz"]
    idx = index(d)
    assert idx["set_id"] == d.name and idx["cs_version"] == __version__ and idx["schema_version"] > 0
    assert ISO.match(idx["started_at"]) and ISO.match(idx["finished_at"])
    assert idx["apps"] == ["alpha", "beta"] and idx["status"] == "ok"
    assert idx["app_details"]["alpha"]["images"]["main"]["digest"] == OLD
    assert "rev" in idx["app_details"]["beta"]
    by = {f["file"]: f for f in idx["files"]}
    assert set(by) == {"manager.tar.gz", "apps/alpha.tar.gz", "apps/beta.tar.gz"}
    for name, f in by.items():
        blob = (d / name).read_bytes()
        assert f["sha256"] == hashlib.sha256(blob).hexdigest() and f["size"] == len(blob)
        assert "excludes" in f and "sqlite" in f
    assert by["manager.tar.gz"]["sqlite"] == {"cs.db": "online"}
    r = row(rt, d.name)
    assert (r["status"], r["scope"], r["pinned"]) == ("ok", "all", 0)
    assert r["size"] == sum(f["size"] for f in by.values()) and r["path"] == str(d)
    text = log_text(rt, rec)
    assert text.index("-- manager") < text.index("-- app alpha") < text.index("-- app beta")
    assert "sqlite manager cs.db: method=online quick_check=ok" in text
    assert '"backup.run"' in activity_text(rt) or "backup.run" in activity_text(rt)


def test_the_manager_part_holds_exactly_the_explicit_list(world):
    go(world.rt)
    (d,) = world.set_dirs()
    names = set(members(d / "manager.tar.gz"))
    assert {"cs.db", "secrets/alpha_password", "stacks/alpha/compose.yml", "traefik/dynamic.yml",
            "certs/default/fullchain.pem"} <= names  # fmt: skip
    for banned in ("local-token", "jobs", "snapshots", "backups", "docker-config", "locks", "acme"):
        assert not any(n == banned or n.startswith(banned + "/") for n in names), banned
    assert not any(n.startswith("cs.db-") for n in names)  # the live -wal/-shm stay out
    assert "secrets/backups.key" not in names
    with tarfile.open(d / "manager.tar.gz") as tf:
        copy = d.parent / "copy.db"
        copy.write_bytes(tf.extractfile("cs.db").read())
    con = sqlite3.connect(copy)
    assert con.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    assert con.execute("SELECT count(*) FROM backups").fetchone()[0] >= 1  # the run's own row
    con.close()
    copy.unlink()


def test_a_manager_db_that_fails_the_checked_copy_makes_the_set_partial(world, monkeypatch, events):
    monkeypatch.setattr(archive, "online_copy", lambda source, dest: False)
    monkeypatch.setattr(archive, "_pinned_copy", lambda dirs, entry, tmp, say: False)
    rec = go(world.rt)
    text = log_text(world.rt, rec)
    assert rec.status == "failed", text
    (d,) = world.set_dirs()
    assert index(d)["status"] == "partial" and index(d)["sqlite"]["manager/cs.db"] == "plain"
    assert row(world.rt, d.name)["status"] == "partial"
    assert "manager: failed (manager_db)" in text and "db.integrity" in text
    assert ("backup_failed", {"job_id": rec.id, "error": "manager_db"}) in events


def test_the_db_integrity_check_passes_a_sound_database_and_fails_a_damaged_one(tmp_path):
    from stackhull.core import checks, hostchecks

    assert set(checks._REGISTRY["db.integrity"].phases) == {"doctor"}
    db = tmp_path / "cs.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT)")
    conn.execute("CREATE INDEX ix ON t(x)")
    conn.executemany("INSERT INTO t(x) VALUES (?)", [(f"row-{i:06d}" * 8,) for i in range(4000)])
    conn.commit()
    page = conn.execute("PRAGMA page_size").fetchone()[0]
    conn.close()
    ctx = SimpleNamespace(db=None, paths=SimpleNamespace(db=db))
    assert hostchecks.check_db_integrity(ctx).status == "ok"
    with open(db, "r+b") as f:  # overwrite three pages in the middle of the file
        f.seek(page * 5)
        f.write(b"\xff" * page * 3)
    res = hostchecks.check_db_integrity(ctx)
    assert res.status == "fail" and res.hint and str(tmp_path) not in res.summary
    missing = SimpleNamespace(db=None, paths=SimpleNamespace(db=tmp_path / "no.db"))
    assert hostchecks.check_db_integrity(missing).status == "ok"


def test_the_db_integrity_check_warns_on_a_locked_or_unopenable_database(tmp_path, monkeypatch):
    from stackhull.core import hostchecks

    sound = tmp_path / "cs.db"
    sqlite3.connect(sound).close()
    holder = sqlite3.connect(sound, timeout=0)
    holder.execute("PRAGMA locking_mode=EXCLUSIVE")
    holder.execute("BEGIN EXCLUSIVE")
    try:
        res = hostchecks.check_db_integrity(SimpleNamespace(db=None, paths=SimpleNamespace(db=sound)))
        assert res.status == "warn" and res.hint is None  # locked is not proof of damage
    finally:
        holder.rollback()
        holder.close()
    for exc in (sqlite3.OperationalError("unable to open database file"),
                sqlite3.DatabaseError("file is not a database")):
        monkeypatch.setattr(hostchecks, "_quick_check", lambda ctx, e=exc: (_ for _ in ()).throw(e))
        res = hostchecks.check_db_integrity(SimpleNamespace(db=None, paths=SimpleNamespace(db=sound)))
        assert res.status == ("warn" if isinstance(exc, sqlite3.OperationalError) else "fail")


def test_the_backups_key_never_reaches_the_target_with_encryption_off(world):
    go(world.rt)
    (d,) = world.set_dirs()
    assert "secrets/backups.key" not in members(d / "manager.tar.gz")
    for f in d.rglob("*"):
        if f.is_file():
            blob = f.read_bytes()
            assert KEY not in blob
            if f.name.endswith(".tar.gz"):
                with tarfile.open(f) as tf:
                    assert all(KEY not in tf.extractfile(m).read() for m in tf.getmembers() if m.isfile())


def test_include_manager_db_false_leaves_out_only_cs_db(world):
    world.conf("backups", include_manager_db=False)
    assert go(world.rt).status == "succeeded"
    (d,) = world.set_dirs()
    names = set(members(d / "manager.tar.gz"))
    assert not any(n.startswith("cs.db") for n in names) and "secrets/alpha_password" in names
    assert index(d)["files"][0]["sqlite"] == {}


def test_a_scoped_run_archives_only_those_apps_and_no_manager(world):
    assert go(world.rt, ["beta"]).status == "succeeded"
    (d,) = world.set_dirs()
    assert not (d / "manager.tar.gz").exists() and (d / "apps" / "beta.tar.gz").exists()
    assert not (d / "apps" / "alpha.tar.gz").exists()
    assert index(d)["apps"] == ["beta"] and row(world.rt, d.name)["scope"] == "beta"


def test_an_app_without_a_config_dir_is_skipped_with_a_log_line(world):
    import shutil

    shutil.rmtree(world.cfg / "Beta")
    rec = go(world.rt)
    assert rec.status == "succeeded" and "beta: no config dir" in log_text(world.rt, rec)
    (d,) = world.set_dirs()
    assert index(d)["apps"] == ["alpha"]


@pytest.mark.linux
def test_backup_files_modes(world):
    go(world.rt)
    (d,) = world.set_dirs()
    me = os.geteuid()
    for p in [d, d / "apps", *d.rglob("*")]:
        st = p.lstat()
        assert st.st_uid == me, p
        assert (st.st_mode & 0o777) == (0o700 if p.is_dir() else 0o600), p


@pytest.mark.linux
def test_the_data_root_is_not_archived_through_a_symlink(world):
    (world.data / "movies").mkdir(parents=True)
    (world.data / "movies" / "film.mkv").write_bytes(b"MEDIA" * 100)
    os.symlink(world.data / "movies", world.cfg / "Alpha" / "media")
    go(world.rt)
    (d,) = world.set_dirs()
    got = members(d / "apps" / "alpha.tar.gz")
    # an absolute link is left out: restore's filter refuses it, and the index says so
    assert "media" not in got and not any(n.startswith("media/") for n in got)
    entry = next(f for f in index(d)["files"] if f["file"] == "apps/alpha.tar.gz")
    assert entry["skipped_links"] == ["media"]


def test_every_archive_call_passes_encrypt_false_explicitly(world, monkeypatch):
    seen = []
    real = archive.archive_dir

    def spy(*a, **k):
        seen.append(k)
        return real(*a, **k)

    monkeypatch.setattr(run.archive, "archive_dir", spy)
    assert go(world.rt).status == "succeeded"
    assert len(seen) == 3 and all(k["encrypt"] is False for k in seen)


def test_key_never_written_to_target(world, events):
    world.conf("backups", encrypt=True)
    rec = go(world.rt)
    assert rec.status == "succeeded" and events == []
    (d,) = world.set_dirs()
    idx = index(d)
    assert idx["encrypted"] is True and idx["key_id"] == keys.key_id(KEY) and KEY.decode() not in json.dumps(idx)
    recovery = keys.recovery_text(KEY)
    for p in (q for q in d.rglob("*") if q.is_file()):
        raw = p.read_bytes()
        assert KEY not in raw and recovery.encode() not in raw and recovery.replace("-", "").encode() not in raw, p.name
        if p.suffix == ".gz":
            assert raw.startswith(archive.MAGIC) and b"alpha config" not in raw
    with archive._open_source(d / "manager.tar.gz", encrypt=True, key=KEY) as f, tarfile.open(fileobj=f, mode="r|gz") as tf:
        names = {m.name for m in tf}
    assert "cs.db" in names and "secrets/backups.key" not in names and "secrets/alpha_password" in names
    assert recovery not in log_text(world.rt, rec) + activity_text(world.rt)


def test_an_encrypted_set_decrypts_only_with_its_key(world):
    world.conf("backups", encrypt=True)
    assert go(world.rt, ["alpha"]).status == "succeeded"
    (d,) = world.set_dirs()
    with archive._open_source(d / "apps/alpha.tar.gz", encrypt=True, key=KEY) as f, tarfile.open(fileobj=f, mode="r|gz") as tf:
        assert {m.name for m in tf if m.isfile()} == {"config.txt"}
    with pytest.raises(archive.DecryptError), archive._open_source(d / "apps/alpha.tar.gz", encrypt=True, key=b"k" * 32) as f:
        f.read()
    assert index(d)["files"][0]["sha256"] == hashlib.sha256((d / "apps/alpha.tar.gz").read_bytes()).hexdigest()


def test_the_key_is_created_on_first_use_with_mode_0600(world):
    key_file = world.rt.paths.root / "secrets" / "backups.key"
    key_file.unlink()
    world.conf("backups", encrypt=True)
    assert go(world.rt, ["alpha"]).status == "succeeded"
    made = key_file.read_bytes()
    assert len(made) == 32 and index(world.set_dirs()[0])["key_id"] == keys.key_id(made)
    if os.name == "posix":
        assert key_file.stat().st_mode & 0o777 == 0o600
    assert go(world.rt, ["alpha"]).status == "succeeded" and key_file.read_bytes() == made  # kept, not rotated


def test_encryption_on_without_a_usable_key_fails_closed(world, events):
    (world.rt.paths.root / "secrets" / "backups.key").write_bytes(b"short")  # damaged: never replaced
    world.conf("backups", encrypt=True)
    rec = go(world.rt)
    assert rec.status == "failed" and "backups.key" in rec.error
    assert world.set_dirs() == [] and [(e, d["error"]) for e, d in events] == [("backup_failed", "preflight_key")]


def test_a_plain_set_has_no_encryption_fields(world):
    assert go(world.rt, ["alpha"]).status == "succeeded"
    assert "encrypted" not in index(world.set_dirs()[0]) and "key_id" not in index(world.set_dirs()[0])


# -- preflights -------------------------------------------------------------------------------


def failed_preflight(w, events, error):
    assert [(e, d["error"]) for e, d in events] == [("backup_failed", error)]
    assert set(events[0][1]) == {"job_id", "error"}
    assert w.set_dirs() == [] and not list(w.target.glob("*")) if w.target.exists() else True
    (r,) = w.rt.db.connection().execute("SELECT * FROM backups").fetchall()
    assert (r["status"], r["path"], r["size"]) == ("failed", "", 0)
    assert "backup.failed" in activity_text(w.rt)


def test_a_target_under_config_root_is_refused(world, events):
    bad = world.cfg / "backups"
    world.conf("paths", backup_target=str(bad))
    rec = go(world.rt)
    assert rec.status == "failed" and "backup target" in rec.error
    assert not bad.exists()  # nothing was created in the tree it would back up
    assert [(e, d["error"]) for e, d in events] == [("backup_failed", "preflight_target")]


def test_a_relative_target_is_refused(world, events):
    world.conf("paths", backup_target="relative/dir")
    assert go(world.rt).status == "failed"
    assert [d["error"] for _, d in events] == ["preflight_target"]


def test_the_default_target_is_backups_in_the_state_dir(world):
    world.conf("paths", backup_target=None)
    assert go(world.rt).status == "succeeded"
    (d,) = sorted(p for p in (world.rt.paths.root / "backups").iterdir() if run.SET_RE.match(p.name))
    assert (d / "index.json").exists()
    assert not any(n.startswith("backups") for n in members(d / "manager.tar.gz"))  # not into itself


def test_the_free_space_preflight_writes_nothing_and_emits(world, events, monkeypatch):
    monkeypatch.setattr(run, "_free_bytes", lambda path: 0)
    rec = go(world.rt)
    assert rec.status == "failed" and "free space" in rec.error
    failed_preflight(world, events, "preflight_space")


def test_the_free_space_rule_is_1_1x_plus_256_mib(world, monkeypatch):
    sizes = []
    monkeypatch.setattr(archive, "estimate", lambda src, ex=(): 1000)
    monkeypatch.setattr(run.archive, "estimate", lambda src, ex=(): 1000)
    need = int(3 * 1000 * 1.1) + 256 * 1024 * 1024  # manager + two apps
    monkeypatch.setattr(run, "_free_bytes", lambda path: sizes.append(1) or need - 1)
    assert go(world.rt).status == "failed"
    monkeypatch.setattr(run, "_free_bytes", lambda path: need)
    assert go(world.rt).status == "succeeded"


def test_a_target_that_does_not_give_root_ownership_fails_closed(world, events, monkeypatch):
    monkeypatch.setattr(run, "_owned", lambda st: False)  # a root-squashed export
    rec = go(world.rt)
    assert rec.status == "failed"
    failed_preflight(world, events, "preflight_target")
    assert list(world.target.iterdir()) == []  # the probe file is gone


@pytest.mark.linux
def test_the_probe_compares_with_the_process_uid(world, events, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 4242)
    assert go(world.rt).status == "failed"
    assert [d["error"] for _, d in events] == ["preflight_target"]


def test_sharing_a_disk_with_config_root_warns(world, monkeypatch):
    monkeypatch.setattr(run, "_same_disk", lambda a, b: True)
    rec = go(world.rt)
    assert rec.status == "succeeded" and "one disk failure loses both" in log_text(world.rt, rec)


# -- locks, partial sets, health ---------------------------------------------------------------


def spy_acquire(monkeypatch, busy=()):
    real, seen, depth = run.acquire, [], {"n": 0}

    @contextlib.contextmanager
    def spy(*names, **kw):
        assert depth["n"] == 0, "two locks held at once"
        if names[0] in busy:
            raise LockBusy(names[0])
        seen.append(names)
        depth["n"] += 1
        try:
            with real(*names, **kw):
                yield
        finally:
            depth["n"] -= 1

    monkeypatch.setattr(run, "acquire", spy)
    return seen


def test_one_lock_at_a_time_manager_under_edge_then_apps_in_sorted_order(world, monkeypatch):
    seen = spy_acquire(monkeypatch)
    assert go(world.rt).status == "succeeded"
    assert seen == [("edge",), ("app:alpha",), ("app:beta",)]


def test_a_busy_app_is_skipped_and_the_set_is_partial(world, events, monkeypatch):
    spy_acquire(monkeypatch, busy=("app:beta",))
    rec = go(world.rt)
    assert rec.status == "failed"  # a partial set fails the job (the CLI exits 1)
    assert "beta: skipped (busy)" in log_text(world.rt, rec)
    (d,) = world.set_dirs()
    idx = index(d)
    assert idx["status"] == "partial" and idx["apps"] == ["alpha"]
    assert row(world.rt, d.name)["status"] == "partial"
    assert [(e, d["error"], d["app"]) for e, d in events] == [("backup_failed", "lock_busy", "beta")]
    assert set(events[0][1]) == {"job_id", "error", "app"}


def test_backup_failed_marks_the_job_so_job_failed_is_not_also_sent(world, events, monkeypatch):
    spy_acquire(monkeypatch, busy=("app:alpha",))
    ctx = Ctx(world.rt)
    with pytest.raises(RuntimeError, match="partial"):
        run._job(ctx, {"apps": [], "actor": "operator"})
    assert ctx.emitted == {"backup_failed"} and events[0][1]["job_id"] == 7


def test_one_failure_one_message_even_with_several_failed_apps(world, events, monkeypatch):
    spy_acquire(monkeypatch, busy=("app:alpha", "app:beta"))
    go(world.rt)
    assert len(events) == 1


def test_a_failing_sink_does_not_break_the_job_and_still_marks_it(world, monkeypatch):
    def bad(event, data):
        raise RuntimeError("sink down")

    monkeypatch.setattr(notify, "SINKS", [bad])
    spy_acquire(monkeypatch, busy=("app:beta",))
    ctx = Ctx(world.rt)
    with pytest.raises(RuntimeError, match="partial"):
        run._job(ctx, {"apps": [], "actor": "operator"})
    assert ctx.emitted == {"backup_failed"}


@pytest.mark.parametrize(("refused", "partial"), [("app.db", True), ("logs/app.log", False)])
def test_a_database_refused_even_on_the_stop_path_makes_the_set_partial(world, events, monkeypatch, refused, partial):
    """WP-106 N-2: a database left out of the archive is a run error; a refused log file is not."""
    real = archive.archive_dir

    def refusing(*a, **k):
        res = real(*a, **k)
        if k.get("label") != "alpha":
            return res
        return dataclasses.replace(res, methods={**res.methods, "app.db": "stop"}, refused=(refused,))

    monkeypatch.setattr(run.archive, "archive_dir", refusing)
    rec = go(world.rt)
    (d,) = world.set_dirs()
    entry = next(f for f in index(d)["files"] if f["file"] == "apps/alpha.tar.gz")
    assert entry["refused"] == [refused] and index(d)["apps"] == ["alpha", "beta"]
    if partial:
        assert rec.status == "failed" and index(d)["status"] == "partial"
        assert "alpha: failed (refused)" in log_text(world.rt, rec)
        assert [(e, x["error"], x["app"]) for e, x in events] == [("backup_failed", "refused", "alpha")]
    else:
        assert rec.status == "succeeded" and index(d)["status"] == "ok" and events == []


def test_every_part_failing_makes_the_set_failed_with_no_index(world, events, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk gone")

    monkeypatch.setattr(run.archive, "archive_dir", boom)
    rec = go(world.rt)
    assert rec.status == "failed"
    (d,) = world.set_dirs()
    assert not (d / "index.json").exists() and row(world.rt, d.name)["status"] == "failed"
    assert [d["error"] for _, d in events] == ["archive"]


def test_an_index_write_failure_after_the_archives_emits_backup_failed_archive(world, events, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(run, "_write_index", boom)
    ctx = Ctx(world.rt)
    with pytest.raises(OSError, match="disk full"):
        run._job(ctx, {"apps": [], "actor": "operator"})
    assert [(e, d["error"]) for e, d in events] == [("backup_failed", "archive")]
    assert ctx.emitted == {"backup_failed"}


class Ctx(StubCtx):
    """A job context for calling ``_job`` directly; ``step`` honours ``cancel_on`` like the real one."""

    job_id = 7

    def __init__(self, runtime):
        super().__init__(runtime)
        self.emitted = set()

    def step(self, name):
        super().step(name)
        self.check_cancel()


def test_the_job_is_cancellable_between_apps(world):
    ctx = Ctx(world.rt)
    ctx.cancel_on = "app beta"
    with pytest.raises(JobCancelled):
        run._job(ctx, {"apps": [], "actor": "operator"})
    (d,) = world.set_dirs()
    assert (d / "apps" / "alpha.tar.gz").exists() and not (d / "apps" / "beta.tar.gz").exists()
    assert not (d / "index.json").exists() and row(world.rt, d.name)["status"] == "incomplete"


class Docker:
    """Records compose calls; ``list_containers`` reports the app's containers, ``compose_stop`` its result."""

    def __init__(self, calls, *, running=True, stop_fails=False, stop_result=None, sidecar_running=False):
        self.calls, self.running = calls, running
        self.stop_fails, self.sidecar_running = stop_fails, sidecar_running
        self.stop_result = stop_result or ComposeResult(True, 0, (), 0.0)

    def inspect_container(self, name, **kw):
        return {"State": {"Running": self.running}} if name == "cs-alpha" else None

    def list_containers(self, labels, all=True):
        states = ["running" if self.running else "exited"]
        if self.sidecar_running:
            states.append("running")
        name = labels["com.docker.compose.project"]
        return [ContainerSummary(f"{name}-{i}", "", "", state, "") for i, state in enumerate(states)]

    def compose_stop(self, project, stack_dir, **kw):
        self.calls.append(("stop", str(project)))
        if self.stop_fails:
            raise RuntimeError("compose stop failed part-way")
        if self.stop_result.ok:
            self.running = self.sidecar_running = False
        return self.stop_result

    def compose_start(self, project, stack_dir, **kw):
        self.calls.append(("start", str(project)))
        return ComposeResult(True, 0, (), 0.0)


def force_stop_alpha(monkeypatch):
    real = archive.archive_dir

    def forced(*a, **k):
        if k.get("label") == "alpha":
            k["force_stop"] = True
        return real(*a, **k)

    monkeypatch.setattr(run.archive, "archive_dir", forced)


def test_the_stop_path_stops_then_starts_then_runs_the_health_gate(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls)
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded"
    assert [c[0] for c in calls] == ["stop", "start", "gate"] and calls[2][1] == "alpha"


def test_a_failed_health_gate_after_the_restart_keeps_the_archive_and_makes_the_set_partial(
    world, events, monkeypatch
):
    calls = []
    world.rt.docker = Docker(calls)

    def gate(ctx, manifest, **k):
        raise HealthGateFailed("not healthy")

    monkeypatch.setattr(run, "health_gate", gate)
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "failed" and "alpha: failed (restart_health)" in log_text(world.rt, rec)
    assert [c[0] for c in calls] == ["stop", "start"]  # start ran, in a finally
    (d,) = world.set_dirs()
    assert (d / "apps" / "alpha.tar.gz").exists() and index(d)["status"] == "partial"
    assert "apps/alpha.tar.gz" in {f["file"] for f in index(d)["files"]}
    assert [(e, x["error"], x["app"]) for e, x in events] == [("backup_failed", "restart_health", "alpha")]



def test_a_stop_that_fails_part_way_still_starts_the_app(world, events, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, stop_fails=True)
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "failed" and "alpha: failed (RuntimeError)" in log_text(world.rt, rec)
    assert [c[0] for c in calls] == ["stop", "start", "gate"]
    assert [(e, x["error"], x["app"]) for e, x in events] == [("backup_failed", "archive", "alpha")]


@pytest.mark.parametrize("result", [
    ComposeResult(False, 1, ("error",), 0.5),
    ComposeResult(False, None, ("compose stop timed out",), 300.0, True),
])
def test_a_stop_that_did_not_stop_the_app_is_a_failed_app_part(world, events, monkeypatch, result):
    """A non-zero or timed-out `compose stop` leaves the app up; it is not archived as if stopped."""
    calls = []
    world.rt.docker = Docker(calls, stop_result=result)
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "failed" and "alpha: failed (_StopFailed)" in log_text(world.rt, rec)
    assert [c[0] for c in calls] == ["stop", "start", "gate"]  # started again, in a finally
    (d,) = world.set_dirs()
    idx = index(d)
    assert idx["status"] == "partial"
    assert "apps/alpha.tar.gz" not in {f["file"] for f in idx["files"]}
    assert not any(k.startswith("alpha/") for k in idx["sqlite"])  # nothing recorded as copied while stopped
    assert [(e, x["error"], x["app"]) for e, x in events] == [("backup_failed", "archive", "alpha")]


def test_a_running_sidecar_counts_as_the_app_running(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, running=False, sidecar_running=True)  # main down, sidecar up
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded" and [c[0] for c in calls] == ["stop", "start", "gate"]
    assert "not running" not in log_text(world.rt, rec)


def test_an_app_recorded_as_stopped_is_not_started_again_by_the_backup(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, running=False, sidecar_running=True)  # main down, a sidecar still up
    records.set_desired_state(world.rt.db, "alpha", "stopped")
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded" and [c[0] for c in calls] == ["stop"]  # stopped for the copy, not restarted
    assert "alpha: not restarted; recorded as stopped and only a sidecar was up" in log_text(world.rt, rec)


def test_an_app_found_running_is_started_again_whatever_its_recorded_intent(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, running=True)  # the main container is up although recorded as stopped
    records.set_desired_state(world.rt.db, "alpha", "stopped")
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded" and [c[0] for c in calls] == ["stop", "start", "gate"]
    assert "not restarted" not in log_text(world.rt, rec)


def test_the_restart_is_kept_when_the_daemon_cannot_say_whether_the_main_container_runs(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, running=False, sidecar_running=True)

    def unknown(name, **kw):
        raise DockerUnavailable("daemon did not answer")

    world.rt.docker.inspect_container = unknown
    records.set_desired_state(world.rt.db, "alpha", "stopped")
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded" and [c[0] for c in calls] == ["stop", "start", "gate"]
    assert "alpha: Docker could not report the main container" in log_text(world.rt, rec)


def test_an_app_the_operator_stopped_is_archived_and_left_stopped(world, monkeypatch):
    calls = []
    world.rt.docker = Docker(calls, running=False)
    monkeypatch.setattr(run, "health_gate", lambda ctx, manifest, **k: calls.append(("gate", manifest.id)))
    force_stop_alpha(monkeypatch)
    rec = go(world.rt)
    assert rec.status == "succeeded" and calls == []
    assert "alpha: not running; archived as is, left stopped" in log_text(world.rt, rec)
    (d,) = world.set_dirs()
    assert (d / "apps" / "alpha.tar.gz").exists() and index(d)["status"] == "ok"


# -- retention and reindex ---------------------------------------------------------------------


def fake_set(w, stamp, *, status="ok", pinned=False, index_file=True, suffix="ab12", row_too=True):
    set_id = f"{stamp}-{suffix}"
    d = w.target / set_id
    d.mkdir(parents=True)
    when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
    if index_file:
        run._write_index(d, {"set_id": set_id, "files": [], "apps": ["alpha"], "started_at": when,
                             "finished_at": when, "status": status, "pinned": pinned})  # fmt: skip
    if row_too:
        run._upsert(w.rt, set_id, ts=when, scope="all", path=str(d), size=0, status=status, pinned=int(pinned))
    return set_id


def classes(w):
    return {r["id"]: r["retention_class"] for r in w.rt.db.connection().execute("SELECT * FROM backups")}


def test_gfs_retention_across_day_week_and_month_boundaries(world):
    world.conf("backups", retention=Retention(daily=2, weekly=2, monthly=2))
    a = fake_set(world, "20260610T030000Z")  # Wed, ISO week 24, June
    b = fake_set(world, "20260609T030000Z", status="partial")  # Tue, same week as a
    c = fake_set(world, "20260602T030000Z")  # week 23
    d = fake_set(world, "20260526T030000Z")  # week 22, May
    e = fake_set(world, "20260512T030000Z")  # week 20, May: not the newest of May
    f = fake_set(world, "20260414T030000Z")  # April: a third month
    g = fake_set(world, "20260310T030000Z")
    gone = run.prune(world.rt)
    assert sorted(gone) == sorted([e, f, g])
    assert classes(world) == {a: "monthly", b: "daily", c: "weekly", d: "monthly"}
    assert all((world.target / s).is_dir() for s in (a, b, c, d))
    assert not any((world.target / s).exists() for s in (e, f, g))


def test_pinned_sets_are_never_pruned_and_do_not_use_up_a_daily_slot(world):
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    pinned = fake_set(world, "20240101T030000Z", pinned=True)
    new = fake_set(world, "20260610T030000Z")
    old = fake_set(world, "20260609T030000Z")
    assert run.prune(world.rt) == [old]
    assert classes(world) == {pinned: "pinned", new: "daily"}
    assert (world.target / pinned).is_dir()


def test_failed_and_incomplete_sets_older_than_24h_are_pruned(world):
    now = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    old_failed = fake_set(world, "20250101T030000Z", status="failed", index_file=False)
    old_incomplete = fake_set(world, "20250102T030000Z", status="incomplete", index_file=False)
    fresh = fake_set(world, now, status="incomplete", index_file=False)
    ok = fake_set(world, "20260610T030000Z")
    assert sorted(run.prune(world.rt)) == sorted([old_failed, old_incomplete])
    assert set(classes(world)) == {fresh, ok} and (world.target / fresh).is_dir()


def test_prune_runs_at_the_end_of_a_successful_run(world):
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    old = fake_set(world, "20250101T030000Z")
    assert go(world.rt).status == "succeeded"
    assert not (world.target / old).exists() and len(world.set_dirs()) == 1


def test_single_app_sets_never_use_up_the_slots_of_full_sets(world):
    world.conf("backups", retention=Retention(daily=2, weekly=1, monthly=1))
    full = [fake_set(world, "20260601T030000Z"), fake_set(world, "20260602T030000Z", suffix="cd34")]
    apps = [fake_set(world, f"2026061{i}T030000Z", suffix="ef56") for i in range(3)]
    with world.rt.db.transaction() as conn:
        conn.executemany("UPDATE backups SET scope = 'alpha' WHERE id = ?", [(s,) for s in apps])
    gone = run.prune(world.rt)
    assert apps[0] in gone and not set(full) & set(gone)
    assert all((world.target / s).is_dir() for s in full)
    assert set(classes(world)) == {*full, apps[1], apps[2]}


def test_prune_also_runs_at_the_end_of_a_partial_run(world, monkeypatch):
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    old = fake_set(world, "20250101T030000Z")
    real = run._archive_app

    def broken(ctx, rt, app_id, *a, **k):
        if app_id == "beta":
            raise OSError("synthetic")
        return real(ctx, rt, app_id, *a, **k)

    monkeypatch.setattr(run, "_archive_app", broken)
    rec = go(world.rt)
    assert rec.status == "failed"
    (d,) = world.set_dirs()
    assert index(d)["status"] == "partial" and not (world.target / old).exists()
    assert row(world.rt, old) is None and row(world.rt, d.name)["retention_class"] == "daily"


def test_prune_never_touches_a_path_outside_the_target(world):
    victim = world.target.parent / "victim"
    victim.mkdir()
    run._upsert(world.rt, "../victim", ts="2020-01-01T00:00:00Z", scope="all", path=str(victim), size=0, status="failed")
    run.prune(world.rt)
    assert victim.is_dir()


def test_reindex_readds_an_orphan_set_with_a_valid_index(world):
    orphan = fake_set(world, "20260610T030000Z", pinned=True, row_too=False)
    fake_set(world, "20260609T030000Z", index_file=False, row_too=False, suffix="cd34")  # no index: ignored
    bad = world.target / "20260608T030000Z-ef56"
    bad.mkdir()
    (bad / "index.json").write_text(json.dumps({"set_id": "other", "files": []}), encoding="utf-8")
    assert run.reindex(world.rt) == 1 and run.reindex(world.rt) == 0
    r = row(world.rt, orphan)
    assert (r["status"], r["pinned"], r["scope"], r["path"]) == ("ok", 1, "alpha", str(world.target / orphan))


def test_reindex_survives_a_corrupt_file_entry_and_still_settles_the_row(world):
    s = fake_set(world, "20260610T030000Z", status="incomplete")
    (world.target / s / "index.json").write_text(json.dumps(
        {"set_id": s, "status": "ok", "apps": ["alpha"],
         "files": ["not-an-entry", {"file": "alpha.tar.gz", "size": None}, {"file": "b", "size": "x"},
                   {"file": "c", "size": 1234}, {"file": "d", "size": float("inf")}]}),
        encoding="utf-8")  # fmt: skip
    run.prune(world.rt)  # a corrupt size must not stop retention
    r = row(world.rt, s)
    assert (r["status"], r["scope"], r["size"]) == ("ok", "alpha", 1234)  # valid sizes still count


def test_reindex_counts_an_imported_set_with_a_manager_archive_as_a_full_set(world):
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    full = fake_set(world, "20260610T030000Z", row_too=False)
    (world.target / full / "index.json").write_text(json.dumps(
        {"set_id": full, "apps": ["alpha"], "files": [{"file": "manager.tar.gz"}]}), encoding="utf-8")
    scoped = fake_set(world, "20260611T030000Z", row_too=False, suffix="cd34")
    assert run.reindex(world.rt) == 2
    assert (row(world.rt, full)["scope"], row(world.rt, scoped)["scope"]) == ("all", "alpha")
    assert run.prune(world.rt) == []  # the newer single-app set must not evict the imported full one
    assert (world.target / full).is_dir() and row(world.rt, full)["retention_class"] == "daily"


def test_list_reindexes_and_has_exactly_the_cli_fields(world):
    orphan = fake_set(world, "20260610T030000Z", row_too=False)
    bare = fake_set(world, "20260611T030000Z", status="incomplete", index_file=False)
    rows = run.list_sets(world.rt)
    assert [r["id"] for r in rows] == [bare, orphan]  # newest first
    assert set(rows[0]) == {"id", "status", "apps", "path", "size", "started_at", "finished_at", "pinned",
                            "retention_class", "encrypted", "key_id"}  # fmt: skip
    assert (rows[0]["apps"], rows[0]["finished_at"]) == (None, None)
    assert (rows[0]["encrypted"], rows[0]["key_id"]) == (False, None)  # WP-54a: a bare set reads as plain
    assert rows[1]["apps"] == ["alpha"] and ISO.match(rows[1]["finished_at"])
    assert rows[1]["pinned"] is False


# -- run_backup, schedule ----------------------------------------------------------------------


def test_a_second_run_while_one_is_queued_returns_its_id_and_ignores_pinned(world):
    rt = world.rt
    first = run.run_backup(rt, pinned=False)
    again = run.run_backup(rt, ["alpha"], pinned=True, label="late")
    assert again == first and rt.runner.get(first).kind == "backup.run"
    assert rt.runner.get(first).status == "queued"


def test_a_pinned_run_is_marked_and_classed_pinned(world):
    rec = go(world.rt, pinned=True)
    assert rec.status == "succeeded"
    (d,) = world.set_dirs()
    r = row(world.rt, d.name)
    assert r["pinned"] == 1 and r["retention_class"] == "pinned" and index(d)["pinned"] is True


class Sched:
    def __init__(self):
        self.entries = {}

    def register(self, name, trigger, action):
        self.entries[name] = (trigger, action)


def test_register_schedule_uses_the_daily_setting(world):
    s = Sched()
    run.register_schedule(s)
    trigger, action = s.entries["backups.run"]
    spec = trigger(Settings())
    assert isinstance(spec, Daily) and spec.at == "03:30" and spec.jitter == run.JITTER_SECONDS
    assert trigger(Settings(backups={"schedule": "04:15"})).at == "04:15"
    assert trigger(Settings(backups={"schedule": None})) is None
    job_id = action(world.rt)
    assert world.rt.runner.get(job_id).actor == "scheduler"


def test_the_scheduler_actor_is_recorded(world):
    rec = go(world.rt, actor="scheduler")
    assert rec.actor == "scheduler" and "scheduler" in activity_text(world.rt)


# -- S1 ---------------------------------------------------------------------------------------


SENTINEL = "S3NTINEL-backup-secret-7f3a9c"


def test_a_secret_value_never_reaches_the_log_activity_or_event(world, events, monkeypatch):
    world.rt.secrets.set("sentinel_secret", SENTINEL, kind="token")
    (world.cfg / "Alpha" / "notes.txt").write_text(SENTINEL, encoding="utf-8")
    real = archive.archive_dir

    def failing(*a, **k):
        if k.get("label") == "beta":
            raise OSError(f"cannot read {SENTINEL}")
        return real(*a, **k)

    monkeypatch.setattr(run.archive, "archive_dir", failing)
    rec = go(world.rt)
    assert rec.status == "failed"
    blob = log_text(world.rt, rec) + activity_text(world.rt) + json.dumps(events) + str(rec.error)
    assert "beta: failed (OSError)" in blob and SENTINEL not in blob
    assert events and all(SENTINEL not in json.dumps(d) for _, d in events)
