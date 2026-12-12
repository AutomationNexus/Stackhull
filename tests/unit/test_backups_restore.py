"""App restore (hostile archives, rollback, stop/start, carry-over) and the prune fix."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from datetime import timedelta
from types import SimpleNamespace

import pytest
from test_backups import activity_text, fake_set, go, index, log_text, world  # noqa: F401

from stackhull.backups import restore, run
from stackhull.core.settings import Retention
from stackhull.docker.controller import ContainerSummary
from stackhull.lifecycle import redeploy
from stackhull.lifecycle.health import HealthGateFailed

OK = SimpleNamespace(ok=True, output_tail=[])


class Docker:
    """Records compose calls; ``running`` is what ``list_containers`` reports."""

    def __init__(self, calls, *, running=True, on_stop=None):
        self.calls, self.running, self.on_stop = calls, running, on_stop

    def inspect_container(self, name, **kw):
        return {"State": {"Running": self.running}}

    def list_containers(self, labels, all=True):
        return [ContainerSummary("cs-alpha", "", "", "running" if self.running else "exited", "")]

    def compose_stop(self, project, stack_dir, **kw):
        self.calls.append("stop")
        if self.on_stop:
            self.on_stop()
        return OK

    def compose_start(self, project, stack_dir, **kw):
        self.calls.append("start")
        return OK

    def logs(self, container, tail=200):
        return ["synthetic log line"]


@pytest.fixture
def calls(world, monkeypatch):  # noqa: F811
    got = []
    world.rt.docker = Docker(got)
    monkeypatch.setattr(redeploy, "health_gate", lambda ctx, m, **k: got.append("gate"))
    monkeypatch.setattr(restore, "restart_app", lambda ctx, app: got.append(f"restart:{app}"))
    monkeypatch.setattr(restore, "reapply_hooks", lambda ctx, app: got.append(f"hooks:{app}"))
    monkeypatch.setattr(restore, "sync_links", lambda ctx, app: got.append(f"links:{app}"))
    return got


def make_set(world):  # noqa: F811
    assert go(world.rt, ["alpha"]).status == "succeeded"
    (d,) = world.set_dirs()
    return d


def live(world):  # noqa: F811
    return world.cfg / "Alpha"


def restore_job(world, set_id, app="alpha"):  # noqa: F811
    p = {"set": set_id, "app": app, "actor": "operator"}
    return world.rt.runner.run_inline(restore.KIND, p, actor="operator")


def rewrite(d, members):
    """Replace apps/alpha.tar.gz with the given (TarInfo, bytes|None) members and fix the index to match."""
    path = d / "apps" / "alpha.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        for info, data in members:
            tf.addfile(info, io.BytesIO(data) if data is not None else None)
    blob = path.read_bytes()
    idx = index(d)
    for f in idx["files"]:
        if f["file"] == "apps/alpha.tar.gz":
            f["sha256"], f["size"] = hashlib.sha256(blob).hexdigest(), len(blob)
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")


def member(name, kind=tarfile.REGTYPE, data=b"x", link=""):
    info = tarfile.TarInfo(name)
    info.type, info.linkname, info.mode = kind, link, 0o644
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    return info, (data if kind == tarfile.REGTYPE else None)


def leftovers(world):  # noqa: F811
    return sorted(p.name for p in world.cfg.iterdir())


# -- the happy path ---------------------------------------------------------------------------


def test_restore_puts_the_archived_config_back_around_a_stop_and_start(world, calls):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    rec = restore_job(world, d.name)
    assert rec.status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert calls == ["stop", "start", "gate", "hooks:alpha", "links:alpha"]
    assert leftovers(world) == ["Alpha", "Beta"]
    assert "backup.restore" in activity_text(world.rt)
    assert "synthetic-alpha-secret-value" not in activity_text(world.rt) + log_text(world.rt, rec)


def test_excluded_paths_of_the_live_dir_are_carried_over(world, calls):  # noqa: F811
    d = make_set(world)
    idx = index(d)
    for f in idx["files"]:
        f["excludes"] = ["cache/**"] if f["file"] == "apps/alpha.tar.gz" else f["excludes"]
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    (live(world) / "cache").mkdir()
    (live(world) / "cache" / "big.bin").write_text("live cache", encoding="utf-8")
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "cache" / "big.bin").read_text(encoding="utf-8") == "live cache"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"


def test_carry_over_gives_every_carried_entry_its_live_owner(tmp_path):
    live, stage = tmp_path / "live", tmp_path / "stage"
    (live / "cache" / "sub").mkdir(parents=True)
    (live / "cache" / "sub" / "big.bin").write_text("x", encoding="utf-8")
    (live / "deep" / "er").mkdir(parents=True)
    (live / "deep" / "er" / "x.db").write_text("x", encoding="utf-8")
    stage.mkdir()
    owned: dict[str, tuple[int, int]] = {}
    restore.carry_over(live, stage, ["cache", "deep/er/x.db"], lambda p, u, g: owned.setdefault(p, (u, g)))
    rels = ["cache", "cache/sub", "cache/sub/big.bin", "deep", "deep/er", "deep/er/x.db"]
    assert set(owned) == {str(stage / r) for r in rels}
    for r in rels:
        st = (live / r).lstat()
        assert owned[str(stage / r)] == (st.st_uid, st.st_gid)
    assert (stage / "cache" / "sub" / "big.bin").read_text(encoding="utf-8") == "x"


def test_running_dependents_are_restarted_and_stopped_ones_are_not(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    monkeypatch.setattr(restore, "_dependents", lambda rt, app: ["beta"])
    assert restore_job(world, d.name).status == "succeeded"
    assert "restart:beta" in calls
    calls.clear()
    monkeypatch.setattr(run, "_running", lambda rt, app: app == "alpha")
    assert restore_job(world, d.name).status == "succeeded"
    assert not any(c.startswith("restart:") for c in calls)


def test_an_app_stopped_before_the_restore_stays_stopped(world, calls):  # noqa: F811
    d = make_set(world)
    world.rt.docker.running = False
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert calls == ["links:alpha"]  # no stop, no start, no gate, no hooks
    assert leftovers(world) == ["Alpha", "Beta"]


# -- failure and cancel -----------------------------------------------------------------------


def test_a_failed_start_puts_the_previous_config_back_and_starts_it(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    gates = []

    def gate(ctx, m, **k):
        gates.append(1)
        calls.append("gate")
        if len(gates) == 1:
            raise HealthGateFailed("synthetic: unhealthy")

    monkeypatch.setattr(redeploy, "health_gate", gate)
    rec = restore_job(world, d.name)
    assert rec.status == "failed"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert calls == ["stop", "start", "gate", "stop", "start", "gate"]
    assert leftovers(world) == ["Alpha", "Beta"]
    assert "synthetic log line" in log_text(world.rt, rec)
    assert "hooks:alpha" not in calls and "links:alpha" not in calls


def test_a_cancel_after_the_stop_step_still_ends_with_the_app_up(world, calls):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")

    def cancel_all():
        for job_id in list(world.rt.runner._running):
            world.rt.runner.cancel(job_id)

    world.rt.docker.on_stop = cancel_all
    rec = restore_job(world, d.name)
    assert rec.status == "succeeded"  # the swap and start completed
    assert calls[:3] == ["stop", "start", "gate"]
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"


def test_a_cancel_before_the_stop_changes_nothing(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    real = restore.carry_over

    def cancelling(*a, **k):
        real(*a, **k)
        for job_id in list(world.rt.runner._running):
            world.rt.runner.cancel(job_id)

    monkeypatch.setattr(restore, "carry_over", cancelling)
    assert restore_job(world, d.name).status == "cancelled"
    assert calls == []
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert leftovers(world) == ["Alpha", "Beta"]


# -- refusals ---------------------------------------------------------------------------------


def refused(world, calls, d):  # noqa: F811
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    rec = restore_job(world, d.name)
    assert rec.status == "failed" and calls == []
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert leftovers(world) == ["Alpha", "Beta"]
    return rec


def test_a_sha256_mismatch_is_refused_before_anything_changes(world, calls):  # noqa: F811
    d = make_set(world)
    with open(d / "apps" / "alpha.tar.gz", "ab") as f:
        f.write(b"tamper")
    refused(world, calls, d)


def test_a_set_without_a_valid_index_is_refused(world, calls):  # noqa: F811
    d = make_set(world)
    (d / "index.json").write_text("{not json", encoding="utf-8")
    refused(world, calls, d)


def test_an_app_that_is_not_in_the_set_is_refused(world, calls):  # noqa: F811
    d = make_set(world)
    with pytest.raises(restore.RestoreError):
        restore.preview_app(world.rt, d.name, "beta")


@pytest.mark.parametrize("bad", [
    member("/abs/evil.txt"),
    member("../evil.txt"),
    member("ok/../../evil.txt"),
    member("link", tarfile.SYMTYPE, link="/etc/passwd"),
    member("link", tarfile.SYMTYPE, link="../../outside"),
    member("hard", tarfile.LNKTYPE, link="../../outside"),
    member("dev", tarfile.CHRTYPE),
    member("fifo", tarfile.FIFOTYPE),
], ids=["absolute", "dotdot", "nested-dotdot", "abs-symlink", "escaping-symlink", "escaping-hardlink",
        "device", "fifo"])  # fmt: skip
def test_hostile_archive_members_are_refused(world, calls, bad):  # noqa: F811
    d = make_set(world)
    rewrite(d, [member("config.txt", data=b"new\n"), bad])
    refused(world, calls, d)
    assert not (world.cfg.parent / "evil.txt").exists() and not (world.cfg / "evil.txt").exists()


def test_the_uid_and_mode_in_the_archive_are_reapplied(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    seen = []
    monkeypatch.setattr(restore, "lchown_fn", lambda: lambda p, u, g: seen.append((p, u, g)))
    assert restore_job(world, d.name).status == "succeeded"
    assert any(p.endswith("config.txt") for p, _, _ in seen)


# -- preview ----------------------------------------------------------------------------------


def test_preview_changes_nothing_and_calls_no_docker(world, calls):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    p = restore.preview_app(world.rt, d.name, "alpha")
    assert p["sha256_ok"] and p["installed"] and p["size"] > 0 and p["archive"] == "apps/alpha.tar.gz"
    assert calls == [] and (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert leftovers(world) == ["Alpha", "Beta"]
    assert "synthetic-alpha-secret-value" not in json.dumps(p)


def test_preview_lists_secrets_rotated_after_the_set(world):  # noqa: F811
    d = make_set(world)
    world.rt.secrets.set("alpha_password", "another-synthetic-value", kind="password")
    world.rt.db.connection().execute("UPDATE secrets_index SET rotated_at = '2999-01-01T00:00:00Z'")
    world.rt.db.connection().commit()
    p = restore.preview_app(world.rt, d.name, "alpha")
    assert p["rotated_secrets"] == ["alpha_password"]
    assert "another-synthetic-value" not in json.dumps(p)


def test_an_unknown_set_or_app_is_refused(world):  # noqa: F811
    with pytest.raises(restore.RestoreError):
        restore.preview_app(world.rt, "20260101T000000Z-aaaa", "alpha")
    with pytest.raises(restore.RestoreError):
        restore.preview_app(world.rt, "../x", "alpha")
    d = make_set(world)
    with pytest.raises(restore.RestoreError):
        restore.preview_app(world.rt, d.name, "nope")


# -- prune deletes via the row's path ---------------------------------------------------------


def test_prune_deletes_a_set_in_the_old_target_after_the_target_moved(world, tmp_path):  # noqa: F811
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    new = fake_set(world, "20260610T030000Z")
    old = fake_set(world, "20260609T030000Z")
    old_dir = world.target / old
    moved = tmp_path / "moved"
    moved.mkdir(mode=0o700)
    world.conf("paths", backup_target=str(moved))
    assert run.prune(world.rt) == [old]
    assert not old_dir.exists() and (world.target / new).is_dir()


def test_prune_falls_back_to_the_current_target_when_the_row_path_is_unusable(world):  # noqa: F811
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    fake_set(world, "20260610T030000Z")
    old = fake_set(world, "20260609T030000Z")
    run._upsert(world.rt, old, path="")
    assert run.prune(world.rt) == [old]
    assert not (world.target / old).exists()
    other = fake_set(world, "20260608T030000Z", suffix="cd34")
    run._upsert(world.rt, other, path=str(world.target / "somewhere-else"))  # name does not match
    assert run.prune(world.rt) == [other]
    assert not (world.target / other).exists()


# -- a restored database's stale row is settled from the set's index ---------------------------


def _status(world, set_id):  # noqa: F811
    return world.rt.db.connection().execute("SELECT status FROM backups WHERE id = ?", (set_id,)).fetchone()["status"]


def hours_later(monkeypatch, hours=25):
    real = run.datetime

    class Later(real):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) + timedelta(hours=hours)

    monkeypatch.setattr(run, "datetime", Later)


def test_a_set_its_index_finishes_is_not_pruned_as_incomplete(world, monkeypatch):  # noqa: F811
    """A manager restore brings the set's row back as it was mid-run ('incomplete'), while the
    index written last says the set finished; the next prune must keep the set and settle the row."""
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    set_id = fake_set(world, "20250101T030000Z")
    run._upsert(world.rt, set_id, status="incomplete")  # what the restored cs.db carries
    hours_later(monkeypatch)
    assert run.prune(world.rt) == [] and (world.target / set_id).is_dir()
    assert _status(world, set_id) == "ok"


def test_a_successful_backup_after_a_restore_keeps_the_restored_set(world, monkeypatch):  # noqa: F811
    world.conf("backups", retention=Retention(daily=2, weekly=0, monthly=0))
    d = make_set(world)
    run._upsert(world.rt, d.name, status="incomplete")  # the row a manager restore leaves behind
    hours_later(monkeypatch)
    assert go(world.rt).status == "succeeded"
    assert d.is_dir() and _status(world, d.name) == "ok"


# -- the mount-point variant and a not-installed app ------------------------------------------


def test_a_mount_point_config_dir_is_swapped_entry_by_entry(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    (live(world) / "extra.txt").write_text("only live\n", encoding="utf-8")
    real = restore.os.path.ismount
    monkeypatch.setattr(restore.os.path, "ismount", lambda p: str(p) == str(live(world)) or real(p))
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert not (live(world) / "extra.txt").exists()
    assert sorted(p.name for p in live(world).iterdir()) == ["config.txt"]  # no staging or pre dir left inside


def test_a_failed_start_on_a_mount_point_restores_the_entries(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    real = restore.os.path.ismount
    monkeypatch.setattr(restore.os.path, "ismount", lambda p: str(p) == str(live(world)) or real(p))
    n = []

    def gate(ctx, m, **k):
        n.append(1)
        if len(n) == 1:
            raise HealthGateFailed("synthetic: unhealthy")

    monkeypatch.setattr(redeploy, "health_gate", gate)
    assert restore_job(world, d.name).status == "failed"
    assert sorted(p.name for p in live(world).iterdir()) == ["config.txt"]
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"


def test_a_set_moved_under_the_configured_target_is_found_and_its_path_updated(world, tmp_path):  # noqa: F811
    d = make_set(world)
    new_target = tmp_path / "new-target"
    new_target.mkdir()
    moved = new_target / d.name
    d.rename(moved)
    world.conf("paths", backup_target=str(new_target))
    assert restore._set_dir(world.rt, d.name) == moved
    row = world.rt.db.connection().execute("SELECT path FROM backups WHERE id = ?", (d.name,)).fetchone()
    assert row["path"] == str(moved)
    (moved / "index.json").unlink()  # a dir that is not a set is still refused
    with world.rt.db.transaction() as conn:
        conn.execute("UPDATE backups SET path = ? WHERE id = ?", (str(d), d.name))
    with pytest.raises(restore.RestoreError, match="unknown backup set"):
        restore._set_dir(world.rt, d.name)


class Died(BaseException):
    """Stands for the process ending."""


def test_a_crash_between_the_restore_stop_and_start_keeps_the_app_reported_as_down(world, calls, monkeypatch):  # noqa: F811
    from datetime import UTC, datetime

    from stackhull.lifecycle import attention, records

    d = make_set(world)
    records.set_desired_state(world.rt.db, "alpha", "running")

    def die(*a, **k):
        raise Died

    monkeypatch.setattr(restore, "swap", die)  # the process ends right after `compose stop`
    with pytest.raises(Died):
        restore_job(world, d.name)
    assert calls == ["stop"] and records.wants_running(world.rt.db, "alpha") is True
    stopped = SimpleNamespace(name="cs-alpha-main-1", state="exited", health=None, started_at=None, labels={})
    ctx = attention.Ctx(world.rt, datetime.now(UTC), memo={"containers": {"alpha": [stopped]}})
    assert "app.exited:alpha" in [i.id for i in attention._app_exited(ctx)]


def test_a_preview_of_a_moved_set_finds_it_but_changes_no_row(world, tmp_path):  # noqa: F811
    d = make_set(world)
    new_target = tmp_path / "new-target"
    new_target.mkdir()
    moved = new_target / d.name
    d.rename(moved)
    world.conf("paths", backup_target=str(new_target))
    assert restore.preview_app(world.rt, d.name, "alpha")["app"] == "alpha"
    row = world.rt.db.connection().execute("SELECT path FROM backups WHERE id = ?", (d.name,)).fetchone()
    assert row["path"] == str(d)  # the preview found it and wrote nothing
    assert restore_job(world, d.name).status == "succeeded"  # a real restore records the path
    row = world.rt.db.connection().execute("SELECT path FROM backups WHERE id = ?", (d.name,)).fetchone()
    assert row["path"] == str(moved)


@pytest.mark.parametrize("bad", ["../../etc", "../x", "a/b", "20260101T000000Z-abcd/../x", ".."])
def test_a_traversal_shaped_set_id_is_refused(world, tmp_path, bad):  # noqa: F811
    make_set(world)
    world.conf("paths", backup_target=str(tmp_path / "elsewhere"))  # a target that does exist, one level up
    (tmp_path / "elsewhere").mkdir()
    with pytest.raises(restore.RestoreError, match="unknown backup set"):
        restore._set_dir(world.rt, bad)


def test_only_a_dir_listed_under_the_target_is_selected_never_a_joined_path(world, tmp_path):  # noqa: F811
    d = make_set(world)
    # a same-named dir outside the target (as `..` would reach) must never be the one that is picked
    outside = tmp_path / "outside" / d.name
    outside.mkdir(parents=True)
    (outside / "index.json").write_text("{}", encoding="utf-8")
    with world.rt.db.transaction() as conn:
        conn.execute("UPDATE backups SET path = '' WHERE id = ?", (d.name,))
    assert restore._set_dir(world.rt, d.name) == d


def failing_renames(monkeypatch, *bad):
    """Make the numbered calls of ``os.rename`` in the restore module fail with an I/O error."""
    real, seen = restore.os.rename, []

    def rename(a, b):
        seen.append(1)
        if len(seen) in bad:
            raise OSError(5, "synthetic I/O error")
        return real(a, b)

    monkeypatch.setattr(restore.os, "rename", rename)


def test_a_swap_that_fails_half_way_puts_the_live_config_back_before_the_start(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    failing_renames(monkeypatch, 2)  # live -> pre works, stage -> live fails
    rec = restore_job(world, d.name)
    assert rec.status == "failed" and "the previous config was put back" in rec.error
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert leftovers(world) == ["Alpha", "Beta"]
    assert calls == ["stop", "stop", "start", "gate"]  # started again only on its own, intact config


def test_a_swap_that_cannot_undo_itself_says_so_and_starts_nothing(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    failing_renames(monkeypatch, 2, 3)  # stage -> live fails, and so does pre -> live
    rec = restore_job(world, d.name)
    assert rec.status == "failed" and "could not be put back" in rec.error
    assert "was put back" not in rec.error and "start" not in calls
    (pre,) = [n for n in leftovers(world) if n.startswith(".cs-pre-restore-Alpha-")]
    assert pre in rec.error and (world.cfg / pre / "config.txt").read_text(encoding="utf-8") == "changed\n"


def test_a_mount_point_swap_that_fails_half_way_moves_every_entry_back(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    (live(world) / "extra.txt").write_text("only live\n", encoding="utf-8")
    real = restore.os.path.ismount
    monkeypatch.setattr(restore.os.path, "ismount", lambda p: str(p) == str(live(world)) or real(p))
    failing_renames(monkeypatch, 3)  # both live entries moved out; the first stage entry fails
    rec = restore_job(world, d.name)
    assert rec.status == "failed" and "the previous config was put back" in rec.error
    assert sorted(p.name for p in live(world).iterdir()) == ["config.txt", "extra.txt"]
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"


def test_a_mount_point_undo_that_fails_partly_names_the_mixed_live_dir(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    (live(world) / "extra.txt").write_text("only live\n", encoding="utf-8")
    real = restore.os.path.ismount
    monkeypatch.setattr(restore.os.path, "ismount", lambda p: str(p) == str(live(world)) or real(p))
    failing_renames(monkeypatch, 3, 4)  # the swap fails, and the first undo rename fails too
    rec = restore_job(world, d.name)
    assert rec.status == "failed"
    assert "mix old and new" in rec.error and "start" not in calls
    (pre,) = [p for p in live(world).iterdir() if p.name.startswith(".cs-pre-restore-Alpha-")]
    assert pre.name in rec.error
    # the second undo rename still ran: config.txt is old again; extra.txt stayed in the kept pre dir
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "changed\n"
    assert not (live(world) / "extra.txt").exists()
    assert (pre / "extra.txt").read_text(encoding="utf-8") == "only live\n"


def test_a_mount_point_restore_never_carries_its_own_stage_dir(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    idx = index(d)
    for f in idx["files"]:
        f["excludes"] = [".*"] if f["file"] == "apps/alpha.tar.gz" else f["excludes"]
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    (live(world) / ".hidden").write_text("live only\n", encoding="utf-8")
    real = restore.os.path.ismount
    monkeypatch.setattr(restore.os.path, "ismount", lambda p: str(p) == str(live(world)) or real(p))
    assert restore.preview_app(world.rt, d.name, "alpha")["excluded"] == [".hidden"]
    assert restore_job(world, d.name).status == "succeeded"
    assert sorted(p.name for p in live(world).iterdir()) == [".hidden", "config.txt"]


def test_an_encrypted_set_is_refused_as_a_conflict_before_any_job(world, calls):  # noqa: F811
    d = make_set(world)
    idx = index(d)
    idx["encrypted"] = True
    (d / "index.json").write_text(json.dumps(idx), encoding="utf-8")
    with pytest.raises(restore.EncryptedSet):
        restore.restore_app(world.rt, d.name, "alpha")
    assert world.rt.runner.list(status="queued") == [] and calls == []


def test_apply_checks_only_the_index_and_the_job_verifies_the_archive(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    monkeypatch.setattr(restore, "_verify", lambda *a: pytest.fail("verified in the request"))
    seen = []
    monkeypatch.setattr(world.rt.runner, "submit", lambda kind, p, **kw: seen.append(kw) or 7)
    assert restore.restore_app(world.rt, d.name, "alpha") == 7
    assert seen[0]["app_id"] == "alpha"  # the job names its app, so app listeners see it


def test_the_link_sync_covers_both_directions_and_never_fails_the_restore(world, monkeypatch):  # noqa: F811
    seen = []

    def boom(ctx, scope=None, **kw):
        seen.append(scope)
        raise RuntimeError("synthetic: provider down")

    monkeypatch.setattr(restore.reconcile, "sync", boom)
    ctx = SimpleNamespace(lines=[], log=lambda m: ctx.lines.append(m))
    restore.sync_links(ctx, "alpha")
    assert seen == [{"app": "alpha"}] and "restore is not affected" in ctx.lines[-1]


def test_a_not_installed_app_only_gets_its_config_dir_back(world, calls):  # noqa: F811
    d = make_set(world)
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    world.rt.db.connection().execute("UPDATE apps SET installed = 0 WHERE id = 'alpha'")
    world.rt.db.connection().commit()
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert calls == []  # no stop, start, gate, hooks or link sync


# -- encrypted sets (restore) ------------------------------------------------------------------


def test_an_encrypted_app_set_restores_with_the_live_key(world, calls):  # noqa: F811
    world.conf("backups", encrypt=True)
    d = make_set(world)
    assert index(d)["encrypted"] is True
    pre = restore.preview_app(world.rt, d.name, "alpha")
    assert pre["sha256_ok"] and pre["size"] > 0 and pre["warnings"] == []
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"


def test_an_encrypted_app_set_without_its_key_is_refused_before_any_job(world, calls):  # noqa: F811
    world.conf("backups", encrypt=True)
    d = make_set(world)
    (world.rt.paths.root / "secrets" / "backups.key").write_bytes(b"x" * 32)  # another key
    with pytest.raises(restore.EncryptedSet, match="--key-file"):
        restore.restore_app(world.rt, d.name, "alpha")
    with pytest.raises(restore.EncryptedSet):
        restore.preview_app(world.rt, d.name, "alpha")
    assert calls == [] and (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"


# -- a recovery key from the panel ---------------------------------------------------

from _api_helpers import Api  # noqa: E402
from test_backups import KEY  # noqa: E402

from stackhull.backups import keys  # noqa: E402
from stackhull.core import jobs  # noqa: E402

OTHER = b"another-backups-key-bytes-000002"


@pytest.fixture
def enc(world, calls):  # noqa: F811
    """An encrypted alpha set; the live key is then another one, so the set needs the recovery key."""
    world.conf("backups", encrypt=True)
    d = make_set(world)
    key_file = world.rt.paths.root / "secrets" / "backups.key"
    key_file.write_bytes(OTHER)
    world.api, world.set_id, world.key_file = Api(world.rt), d.name, key_file
    world.url = f"/api/backups/{d.name}/restore/"
    return world


def run_queued(rt, job_id):
    assert rt.runner._set_status(job_id, "running")
    rt.runner._run(job_id, jobs._take_file_lock(rt.paths.jobs / f"{job_id}.lock"), *rt.runner._pending.pop(job_id))
    return rt.runner.get(job_id)


def test_preview_and_apply_take_a_recovery_key_and_never_install_it(enc):
    c, rec = enc.api.client(), keys.recovery_text(KEY)
    r = c.post(enc.url + "preview", json={"app": "alpha", "recovery_key": rec})
    # the live key is another one, so the preview flags it (the set's own key is what was used)
    assert r.status_code == 200 and r.json()["sha256_ok"]
    assert [w for w in r.json()["warnings"] if "different backup key" not in w] == []
    (live(enc) / "config.txt").write_text("changed\n", encoding="utf-8")
    r = c.post(enc.url + "apply", json={"app": "alpha", "recovery_key": rec.lower().replace("-", " ")})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    stored = enc.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()[0]
    assert rec not in stored and "recovery" not in stored and restore._KEYS[job_id] == KEY
    assert run_queued(enc.rt, job_id).status == "succeeded"
    assert (live(enc) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert job_id not in restore._KEYS and enc.key_file.read_bytes() == OTHER  # the live key is untouched


def test_a_missing_wrong_or_malformed_recovery_key_is_told_apart(enc):
    c = enc.api.client()
    for tail in ("preview", "apply"):
        r = c.post(enc.url + tail, json={"app": "alpha"})
        assert (r.status_code, r.json()["code"], r.json()["detail"]) == (409, "conflict", {"encrypted": "key_required"})
        r = c.post(enc.url + tail, json={"app": "alpha", "recovery_key": keys.recovery_text(OTHER)})
        assert (r.status_code, r.json()["detail"]) == (409, {"encrypted": "wrong_key"})
        r = c.post(enc.url + tail, json={"app": "alpha", "recovery_key": "not a key"})
        assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["recovery_key"]
        assert "not a key" not in r.text
    assert enc.rt.runner.list(status="queued") == []


def test_a_restore_job_without_its_in_memory_key_fails_as_encrypted(enc):
    job = restore_job(enc, enc.set_id)
    assert job.status == "failed" and "encrypted" in job.error
    assert (live(enc) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"


def test_a_running_pending_joiner_is_refused_before_the_stop(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    monkeypatch.setattr(redeploy, "pending_join", lambda rt, a: a == "alpha")
    rec = refused(world, calls, d)
    assert "join the shared VPN first" in log_text(world.rt, rec)


def test_a_stopped_pending_joiner_is_restored_and_left_stopped(world, calls, monkeypatch):  # noqa: F811
    d = make_set(world)
    world.rt.docker.running = False
    monkeypatch.setattr(redeploy, "pending_join", lambda rt, a: a == "alpha")
    (live(world) / "config.txt").write_text("changed\n", encoding="utf-8")
    assert restore_job(world, d.name).status == "succeeded"
    assert (live(world) / "config.txt").read_text(encoding="utf-8") == "alpha config\n"
    assert calls == ["links:alpha"]  # no stop, no start: it is restored as it was
