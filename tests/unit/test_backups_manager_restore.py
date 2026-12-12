"""The manager restore (CLI, in-process, injected systemctl and health)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from types import SimpleNamespace

import pytest
from test_backups import go, index, world  # noqa: F401

from stackhull.backups import restore, run
from stackhull.core import activity
from stackhull.core.db import Database
from stackhull.docker.controller import ContainerSummary
from stackhull.lifecycle import records
from stackhull.lifecycle.health import PROJECT_LABEL, container_name

TOKEN = b"synthetic-local-token-bytes\n"


class Host:
    """A fresh live state dir (own migrated DB) plus recorders for systemctl and the health probe."""

    def __init__(self, tmp_path, world, *, healthy=True):  # noqa: F811
        assert go(world.rt).status == "succeeded"
        (self.setdir,) = world.set_dirs()
        self.state = tmp_path / "live"
        self.state.mkdir(mode=0o700)
        db = Database(self.state / "cs.db")
        db.migrate()
        activity.record(db, actor="operator", action="live.marker")
        db.close()
        for rel, data in {
            "local-token": TOKEN, "secrets/live-only": b"live secret", "secrets/backups.key": b"live-key",
            "stacks/live/compose.yml": b"live: 1\n", "traefik/live.yml": b"live", "certs/live.pem": b"live",
            "docker-config/config.json": b"live-config",
        }.items():
            (self.state / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.state / rel).write_bytes(data)
        self.calls: list[str] = []
        self.ok = healthy
        self.host = restore.ManagerHost(
            state=self.state, systemctl=self._ctl, healthy=lambda: self.ok, docker=None, lchown=None,
            is_root=lambda: True)  # fmt: skip
        self.out: list[str] = []

    def _ctl(self, action):
        self.calls.append(action)
        return 0

    def go(self, *, dry_run=False, confirm=None, ref=None):
        return restore.restore_manager(
            ref or str(self.setdir), dry_run=dry_run, confirm=confirm, host=self.host, out=self.out.append)

    def snapshot(self):
        snap = {}
        for root, _, files in os.walk(self.state):
            for f in (f for f in files if not f.endswith(("-wal", "-shm"))):
                p = os.path.join(root, f)
                snap[os.path.relpath(p, self.state)] = hashlib.sha256(open(p, "rb").read()).hexdigest()
        return snap

    def activities(self):
        conn = sqlite3.connect(self.state / "cs.db")
        try:
            return [r[0] for r in conn.execute("SELECT action FROM activity")]
        finally:
            conn.close()

    @property
    def text(self):
        return "\n".join(self.out)


@pytest.fixture
def h(world, tmp_path):  # noqa: F811
    return Host(tmp_path, world)


def retarget(h, **changes):
    idx = index(h.setdir)
    idx.update(changes)
    run._write_index(h.setdir, idx)


# -- preview and refusals ---------------------------------------------------------------------


def test_dry_run_changes_nothing_and_reports(h):
    before = h.snapshot()
    assert h.go(dry_run=True) == 0, h.text
    assert h.calls == [] and h.snapshot() == before
    assert sorted(p.name for p in h.state.iterdir() if p.name.startswith(".")) == []
    assert "integrity ok" in h.text and "apps in the set: alpha, beta" in h.text and "dry run" in h.text


def test_a_newer_schema_version_is_refused_before_anything_stops(h):
    retarget(h, schema_version=9999)
    before = h.snapshot()
    assert h.go() == 1
    assert h.calls == [] and h.snapshot() == before and "upgrade first" in h.text


def test_a_bad_sha256_is_refused_before_anything_stops(h):
    with open(h.setdir / "manager.tar.gz", "ab") as f:
        f.write(b"tampered")
    before = h.snapshot()
    assert h.go() == 1
    assert h.calls == [] and h.snapshot() == before and "sha256" in h.text


def test_an_encrypted_set_is_refused(h):
    retarget(h, encrypted=True)
    assert h.go() == 1 and h.calls == [] and "encrypted" in h.text


def test_a_set_without_a_database_is_refused(h):
    run_idx = index(h.setdir)
    assert run_idx["files"]
    # an archive with no cs.db member, index fixed to match
    import io
    import tarfile

    path = h.setdir / "manager.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo("certs/x.pem")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    blob = path.read_bytes()
    for f in run_idx["files"]:
        if f["file"] == "manager.tar.gz":
            f.update(sha256=hashlib.sha256(blob).hexdigest(), size=len(blob))
    run._write_index(h.setdir, run_idx)
    assert h.go() == 1 and h.calls == [] and "no manager database" in h.text


def test_not_root_is_refused(h):
    h.host.is_root = lambda: False
    before = h.snapshot()
    assert h.go() == 1
    assert h.calls == [] and h.snapshot() == before and "root" in h.text


def test_an_unknown_set_is_refused(h):
    assert h.go(ref="20260101T000000Z-ffff") == 1 and h.calls == [] and "unknown backup set" in h.text


def test_a_wrong_typed_answer_changes_nothing(h):
    before = h.snapshot()
    assert h.go(confirm=lambda info: False) == 1
    assert h.calls == [] and h.snapshot() == before and "nothing was changed" in h.text


def test_a_unit_that_will_not_stop_changes_nothing(h):
    h.host.systemctl = lambda action: h.calls.append(action) or 1
    before = h.snapshot()
    assert h.go() == 1
    assert h.calls == ["stop"] and h.snapshot() == before


# -- apply ------------------------------------------------------------------------------------


def test_apply_replaces_the_parts_and_never_touches_local_token(h):
    asked = []
    assert h.go(confirm=lambda info: asked.append(info["set_id"]) or True) == 0
    assert asked == [h.setdir.name] and h.calls == ["stop", "start"]
    assert (h.state / "local-token").read_bytes() == TOKEN
    assert "live.marker" not in h.activities() and "backup.restore_manager" in h.activities()
    assert (h.state / "secrets" / "alpha_password").is_file() and not (h.state / "secrets" / "live-only").exists()
    assert (h.state / "secrets" / "backups.key").read_bytes() == b"live-key"  # never in a set, kept
    assert (h.state / "stacks" / "alpha" / "compose.yml").is_file() and not (h.state / "stacks" / "live").exists()
    assert (h.state / "certs" / "default" / "fullchain.pem").is_file() and (h.state / "traefik" / "dynamic.yml").is_file()
    assert (h.state / "docker-config" / "config.json").is_file()
    (pre,) = [p for p in h.state.iterdir() if p.name.startswith(".pre-restore-")]
    assert (pre / "secrets" / "live-only").read_bytes() == b"live secret" and (pre / "cs.db").is_file()
    assert not [p for p in h.state.iterdir() if p.name.startswith(".restore-")]
    assert "restored the manager" in h.text and "drift report" in h.text


@pytest.mark.linux
def test_modes_of_the_pre_restore_dir_and_the_database(h):
    assert h.go() == 0
    (pre,) = [p for p in h.state.iterdir() if p.name.startswith(".pre-restore-")]
    assert (pre.stat().st_mode & 0o777, (h.state / "cs.db").stat().st_mode & 0o777) == (0o700, 0o600)


def test_a_failed_health_wait_puts_the_previous_state_back(h):
    h.ok = False
    before = h.snapshot()
    assert h.go() == 1
    assert h.calls == ["stop", "start", "stop", "start"]
    assert (h.state / "local-token").read_bytes() == TOKEN and "/api/health failed" in h.text
    assert "live.marker" in h.activities() and "backup.restore_manager" not in h.activities()
    # docker-config/ was rewritten from the restored DB: it goes back too
    assert h.snapshot() == before and (h.state / "docker-config" / "config.json").read_bytes() == b"live-config"
    assert not [p for p in h.state.iterdir() if p.name.startswith((".pre-restore-", ".restore-"))]


@pytest.mark.parametrize("healthy", [True, False])
def test_a_part_the_set_lacks_is_kept_and_survives_a_rollback(h, monkeypatch, healthy):
    real = restore.extract

    def without_traefik(path, dest, lchown=None, **kw):
        n = real(path, dest, lchown, **kw)
        restore.shutil.rmtree(dest / "traefik")
        return n

    monkeypatch.setattr(restore, "extract", without_traefik)
    h.ok = healthy
    assert h.go() == (0 if healthy else 1)
    assert (h.state / "traefik" / "live.yml").read_bytes() == b"live"
    assert (h.state / "local-token").read_bytes() == TOKEN


def test_a_failure_part_way_puts_the_previous_state_back(h, monkeypatch):
    def boom(paths, set_id):
        raise OSError("synthetic")

    monkeypatch.setattr(restore, "_regenerate", boom)
    assert h.go() == 1
    assert h.calls == ["stop", "start"] and "put back" in h.text
    assert (h.state / "secrets" / "live-only").read_bytes() == b"live secret"
    assert "live.marker" in h.activities() and (h.state / "stacks" / "live" / "compose.yml").is_file()
    assert not (h.state / "stacks" / "alpha").exists() and (h.state / "local-token").read_bytes() == TOKEN


# -- the drift report -------------------------------------------------------------------------


class Containers:
    def __init__(self, found):
        self.found = found

    def list_containers(self, labels, all=True):
        return self.found if labels[PROJECT_LABEL] == "cs-alpha" else []


@pytest.mark.parametrize("want", ["no drift", "missing", "digest", "labels"])
def test_drift_report_lists_missing_and_differing_containers(h, world, want):  # noqa: F811
    dep = records.active_deployment(world.rt.db, "alpha")
    digest, name = dep.image_refs["main"]["digest"], container_name("alpha", "main")
    image = f"example.test/alpha@{digest}"
    labels = {"io.stackhull.rev": str(dep.rev), "io.stackhull.render-hash": dep.render_hash}
    if want == "digest":
        image = "example.test/alpha@sha256:other"
    if want == "labels":
        labels["io.stackhull.render-hash"] = "sha256:other"
    found = [] if want == "missing" else [ContainerSummary(name, "i", image, "running", "Up", labels)]
    h.host.docker = Containers(found)
    assert h.go() == 0
    report = h.text.split("drift report", 1)[1]  # doctor's apps.drift kinds
    assert "beta (missing, stack_file)" in report, report  # beta has no container and no stack file
    if want == "no drift":  # the set's alpha stack file has no render hash, so stack_file stays
        assert "alpha (stack_file)" in report, report
    else:
        assert f"alpha ({want}, stack_file)" in report, report


def test_drift_without_docker_says_so(h):
    assert h.go() == 0 and "drift check was skipped" in h.text


# -- the CLI ----------------------------------------------------------------------------------


@pytest.fixture
def wired(cli, monkeypatch, tmp_path):
    from stackhull.cli import commands

    seen = {}

    def fake(ref, **kw):
        seen.update(ref=ref, **kw)
        return 0

    monkeypatch.setattr(restore, "restore_manager", fake)
    monkeypatch.setattr(commands._common, "load_bootstrap_config", lambda: SimpleNamespace(state_dir=tmp_path, port=8800))
    monkeypatch.setattr(commands._common, "make_docker", lambda: None)
    return seen


def test_cli_passes_the_flags_and_asks_for_the_typed_set_id(cli, wired, monkeypatch):
    from stackhull.cli import commands

    assert cli.run("backup", "restore", "SET", "--manager", "--dry-run") == 0
    assert wired["ref"] == "SET" and wired["dry_run"] is True and wired["host"].state
    assert cli.run("backup", "restore", "SET", "--manager", "--yes") == 0 and wired["confirm"] is None
    assert cli.run("backup", "restore", "SET", "--manager") == 0
    confirm, info = wired["confirm"], {"set_id": "SET"}
    assert confirm(info) is False  # no terminal and no --yes
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "wrong")
    assert confirm(info) is False
    monkeypatch.setattr("builtins.input", lambda prompt="": "SET")
    assert confirm(info) is True


def test_cli_key_file_reaches_the_host(cli, wired, tmp_path):
    from stackhull.backups import keys

    kf = tmp_path / "recovery.txt"
    kf.write_text(keys.recovery_text(b"k" * 32), encoding="utf-8")
    assert cli.run("backup", "restore", "SET", "--manager", "--key-file", str(kf)) == 0
    assert wired["host"].recovery() == b"k" * 32
    assert cli.run("backup", "restore", "SET", "--manager") == 0 and wired["host"].recovery() is None  # no TTY


# -- encrypted sets (restore) ------------------------------------------------------------------


@pytest.fixture
def enc(world, tmp_path):  # noqa: F811
    from test_backups import KEY

    world.conf("backups", encrypt=True)
    h = Host(tmp_path, world)
    assert index(h.setdir)["encrypted"] is True
    h.key = KEY
    return h


def test_an_encrypted_set_restores_with_the_live_key(enc):
    (enc.state / "secrets" / "backups.key").write_bytes(enc.key)
    assert enc.go() == 0, enc.text
    assert (enc.state / "secrets" / "backups.key").read_bytes() == enc.key
    assert enc.calls == ["stop", "start"]


def test_an_encrypted_set_without_the_key_is_refused_cleanly(enc):
    before = enc.snapshot()
    assert enc.go() == 1  # the live key (damaged here) does not open it and nothing supplies a recovery key
    assert enc.calls == [] and enc.snapshot() == before and "--key-file" in enc.text


def test_a_wrong_recovery_key_is_refused(enc):
    enc.host.recovery = lambda: b"w" * 32
    before = enc.snapshot()
    assert enc.go() == 1 and enc.calls == [] and enc.snapshot() == before and "does not match" in enc.text


def test_an_unreadable_recovery_key_is_refused(enc):
    def bad():
        raise ValueError("not a valid recovery key")

    enc.host.recovery = bad
    assert enc.go() == 1 and enc.calls == [] and "not a valid recovery key" in enc.text


def test_the_recovery_key_is_imported_on_a_host_without_a_key(enc):
    from stackhull.backups import keys
    from stackhull.core import redaction

    (enc.state / "secrets" / "backups.key").unlink()
    redaction.reset()
    enc.host.recovery = lambda: keys.parse_recovery(keys.recovery_text(enc.key))
    assert enc.go() == 0, enc.text
    assert (enc.state / "secrets" / "backups.key").read_bytes() == enc.key
    assert "imported the recovery key" in enc.text and keys.recovery_text(enc.key) not in enc.text
    assert keys.recovery_text(enc.key) not in redaction.redact(f"leak {keys.recovery_text(enc.key)}")


def test_a_live_key_is_kept_when_a_recovery_key_opens_the_set(enc):
    (enc.state / "secrets" / "backups.key").write_bytes(b"L" * 32)  # a different, valid live key
    enc.host.recovery = lambda: enc.key
    assert enc.go() == 0, enc.text
    assert (enc.state / "secrets" / "backups.key").read_bytes() == b"L" * 32


def test_a_tampered_encrypted_archive_is_refused(enc):
    (enc.state / "secrets" / "backups.key").write_bytes(enc.key)
    p = enc.setdir / "manager.tar.gz"
    raw = bytearray(p.read_bytes())
    raw[len(raw) // 2] ^= 1
    p.write_bytes(bytes(raw))
    before = enc.snapshot()
    assert enc.go() == 1 and enc.calls == [] and enc.snapshot() == before


def test_a_restore_names_the_installed_apps_this_host_cannot_define(world, tmp_path):  # noqa: F811
    h = Host(tmp_path, world)
    h.host.defined = lambda state: {"alpha"}  # beta came from a pack this host does not have
    assert h.go() == 0, h.text
    i = h.out.index(next(line for line in h.out if "no definition for" in line))
    assert "cs pack add" in h.out[i] and h.out[i + 1:] == ["  beta"]


def test_a_restore_where_every_app_is_defined_adds_no_report(world, tmp_path):  # noqa: F811
    h = Host(tmp_path, world)
    h.host.defined = lambda state: {"alpha", "beta"}
    assert h.go() == 0, h.text
    assert not any("no definition for" in line or "definition check" in line for line in h.out)
