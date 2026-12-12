"""The update transaction, its failures before step 4 and the rollback after it."""

from __future__ import annotations

import hashlib
import tarfile

import pytest
from _lifecycle_helpers import write_app
from _update_helpers import NEW, OLD, SIDE_NEW, SIDE_OLD, tree_hash

from stackhull.apps.registry import Registry
from stackhull.core.mountinfo import MountIdentity, MountRequirement
from stackhull.docker.controller import ComposeResult
from stackhull.docker.images import HELPER_IMAGES
from stackhull.docker.registry_client import RegistryError
from stackhull.lifecycle import records, stackfiles
from stackhull.updates import apply

NEW_REF = f"example.com/web@{NEW}"


def names(events):
    return [e for e, _ in events]


def test_happy_path(upd):
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    ms = upd.methods()
    assert ms.index("pull_image") < ms.index("compose_up")
    assert [c.args["ref"] for c in upd.rt.docker.calls if c.method == "pull_image"] == [NEW_REF]
    d = upd.deployments()
    assert [x["status"] for x in d] == ["superseded", "active"]
    assert d[1]["snapshot_path"] == str(upd.rt.paths.root / "snapshots" / "web" / str(rec.id))
    (snap,) = upd.snaps()
    assert snap.name == str(rec.id) and upd.read_snap(snap)["outcome"] == "applied"
    assert (snap / "config.tar.gz").is_file() and (snap / "stack" / "compose.yml").is_file()
    row = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert (row["current_digest"], row["available_digest"], row["last_result"]) == (NEW, None, "up_to_date")
    assert names(upd.events) == ["update_applied"] and upd.events[0][1]["new"] == NEW
    assert [j["app_id"] for j in upd.jobs("links.sync")] == ["web"]
    info = upd.rt.docker.inspect_container("cs-web")
    assert info["Config"]["Image"].endswith(NEW)


def test_nothing_newer_changes_nothing(upd):
    upd.reg.answers["example.com/web:1"] = OLD
    assert upd.run().status == "succeeded"
    assert "pull_image" not in upd.methods() and upd.snaps() == [] and upd.events == []
    assert upd.jobs("links.sync") == []


def test_retention_keeps_three_and_the_rollback_source(upd):
    upd.script_gate(True, "boom", True, "boom", True, "boom", True, "boom", True, "boom", True)
    upd.rt.docker.calls.clear()
    # attempt 1 applies (rollback source), attempts 2-6 each fail and roll back
    ids = []
    for n in range(6):
        upd.reg.answers["example.com/web:1"] = f"sha256:{n + 5:064x}"
        ids.append(upd.run())
    assert [r.status for r in ids][0] == "succeeded"
    kept = {p.name for p in upd.snaps()}
    assert str(ids[0].id) in kept  # the applied one is the rollback source
    assert {str(r.id) for r in ids[-3:]} <= kept and len(kept) == 4
    pruned = {str(r.id) for r in ids[1:3]}
    assert not pruned & kept
    paths = [d["snapshot_path"] for d in upd.deployments()]
    assert all(p is None or p.rsplit("\\", 1)[-1].rsplit("/", 1)[-1] in kept for p in paths)


def test_health_failure_rolls_back_byte_for_byte(upd):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    old_id = upd.rt.docker.inspect_container("cs-web")["Id"]
    upd.script_gate("probe failed", True)
    orig_up = upd.rt.docker.compose_up

    def up(*a, **k):  # the new version rewrites a config file and adds a marker (first up only)
        if not k.get("pull_never"):
            (upd.cfg / "settings.json").write_text('{"v": 2}', encoding="utf-8")
            (upd.cfg / "marker").write_text("x", encoding="utf-8")
        return orig_up(*a, **k)

    upd.rt.docker.compose_up = up
    rec = upd.run()
    assert rec.status == "failed" and "rolled back" in rec.error
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert not (upd.cfg / "marker").exists()
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(OLD)
    assert upd.rt.docker.inspect_container("cs-web")["Id"] != old_id  # recreated onto the old image
    assert [x["status"] for x in upd.deployments()] == ["active", "rolled_back"]
    assert names(upd.events) == ["update_rolled_back"] and "job_failed" not in names(upd.events)
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "rolled_back"
    ups = [c for c in upd.rt.docker.calls if c.method == "compose_up"]
    assert [c.args["pull_never"] for c in ups] == [False, True]
    r = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert (r["available_digest"], r["last_result"]) == (NEW, "error:health")
    assert [j["app_id"] for j in upd.jobs("links.sync")] == ["web"]


def test_up_that_does_not_recreate_is_never_success(upd):
    upd.script_gate(True)
    upd.rt.docker.compose_up = lambda *a, **k: ComposeResult(True, 0, (), 0.0)
    rec = upd.run()
    assert rec.status == "failed"
    assert "update_applied" not in names(upd.events)
    assert [x["status"] for x in upd.deployments()][-1] != "active"


@pytest.mark.parametrize("upd", [{"snapshot": '{ exclude: ["transcode/**"], sqlite: [] }'}], indirect=True)
def test_an_update_snapshot_leaves_a_sibling_transcode_dir_out(upd):
    """`transcode/**` is app-root-relative, so the update snapshot never archives scratch data."""
    (upd.cfg / "transcode").mkdir()
    (upd.cfg / "transcode" / "session.ts").write_bytes(b"x" * 64)
    assert upd.run().status == "succeeded"
    (snap,) = upd.snaps()
    with tarfile.open(snap / "config.tar.gz") as tf:
        names = {m.name for m in tf.getmembers()}
    assert "settings.json" in names
    assert not [n for n in names if n.startswith("transcode/")]


@pytest.mark.parametrize("upd", [{"snapshot": "{stop: true}"}], indirect=True)
def test_a_stop_that_does_not_stop_the_app_fails_the_snapshot_and_the_update(upd):
    """A `compose stop` that times out leaves the app up; no snapshot may be taken from it."""
    upd.rt.docker.fail_next("compose_stop", ComposeResult(False, None, ("compose stop timed out",), 300.0, True))
    rec = upd.run()
    assert rec.status == "failed" and "snapshot" in (rec.error or "")
    assert upd.snaps() == [] and names(upd.events) == ["update_failed"]
    assert [d["status"] for d in upd.deployments()] == ["active"]  # nothing new was deployed
    assert upd.rt.docker.inspect_container("cs-web")["State"]["Running"] is True  # started again in a finally


@pytest.mark.parametrize("upd", [True], indirect=True)
def test_a_sidecar_that_exits_gives_a_rollback(upd):
    orig_up = upd.rt.docker.compose_up

    def up(*a, **k):
        res = orig_up(*a, **k)
        if not k.get("pull_never"):
            upd.rt.docker.stop_container("cs-web-db")  # exits after the update; the main probe passes
        return res

    upd.rt.docker.compose_up = up
    upd.reg.answers["example.com/db:1"] = SIDE_OLD
    rec = upd.run()
    assert rec.status == "failed" and names(upd.events) == ["update_rolled_back"]
    assert upd.rt.docker.inspect_container("cs-web-db")["State"]["Status"] == "running"


@pytest.mark.parametrize("upd", [True], indirect=True)
def test_a_sidecar_with_auto_update_off_is_skipped_when_scheduled(upd):
    upd.reg.answers["example.com/db:1"] = SIDE_NEW
    spec = upd.rt.registry.get("web").sidecars["db"]
    object.__setattr__(spec, "auto_update", False)
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    pulls = [c.args["ref"] for c in upd.rt.docker.calls if c.method == "pull_image"]
    assert pulls == [NEW_REF]  # the sidecar kept its digest
    upd.rt.docker.calls.clear()
    upd.reg.answers["example.com/web:1"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    assert [c.args["ref"] for c in upd.rt.docker.calls if c.method == "pull_image"] == [f"example.com/db@{SIDE_NEW}"]


def test_timeout_is_the_larger_of_manifest_and_setting(upd):
    upd.script_gate(True)
    object.__setattr__(upd.rt.settings.updates, "health_timeout", 90)
    assert upd.run().status == "succeeded"
    assert upd.timeouts == [90]
    object.__setattr__(upd.rt.settings.updates, "health_timeout", 1)
    upd.reg.answers["example.com/web:1"] = "sha256:" + "55" * 32
    assert upd.run().status == "succeeded"
    assert upd.timeouts[-1] == 3  # the fixture manifest says 3


def test_pull_failure_changes_nothing(upd):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    upd.rt.docker.fail_next("pull_image", ComposeResult(False, 1, ("denied: token",), 0.0))
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "failed"
    assert upd.methods() == ["pull_image"]
    assert "compose_up" not in upd.methods() and "compose_stop" not in upd.methods()
    assert upd.snaps() == [] and [x["status"] for x in upd.deployments()] == ["active"]
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert names(upd.events) == ["update_failed"] and upd.events[0][1]["error"] == "pull"
    r = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert r["fail_count"] == 1 and r["quarantined_until"]



def test_a_manual_update_whose_registry_check_fails_fails_and_is_not_quarantined(upd):
    """An unreachable registry is never "up to date" for a manual update; the app is left as it is."""
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    upd.reg.answers["example.com/web:1"] = RegistryError("network", "registry unreachable")
    rec = upd.run(manual=True)
    assert rec.status == "failed"
    assert rec.error.startswith("UpdateFailed: update of web failed (registry): ")
    assert "main: registry check failed (error:network)" in rec.error and "up to date" not in rec.error
    assert "pull_image" not in upd.methods() and "compose_up" not in upd.methods()
    assert upd.snaps() == [] and [x["status"] for x in upd.deployments()] == ["active"]
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert names(upd.events) == ["update_failed"] and upd.events[0][1]["error"] == "registry"
    r = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert (r["fail_count"], r["quarantined_until"]) == (0, None)
    assert (r["available_digest"], r["last_result"]) == (NEW, "error:network")  # the badge stays
    assert upd.jobs("links.sync") == []


@pytest.mark.parametrize("upd", [True], indirect=True)
def test_a_manual_update_applies_nothing_when_any_container_check_fails(upd):
    upd.reg.answers["example.com/db:1"] = RegistryError("network", "registry unreachable")
    rec = upd.run(manual=True)  # main has a newer digest, but the sidecar could not be checked
    assert rec.status == "failed" and "db: registry check failed (error:network)" in rec.error
    assert "pull_image" not in upd.methods() and names(upd.events) == ["update_failed"]


def test_a_scheduled_update_whose_registry_check_fails_has_nothing_to_apply(upd):
    """The scheduled path keeps a failed check as "nothing to apply", in the log and the check's result."""
    upd.reg.answers["example.com/web:1"] = RegistryError("network", "registry unreachable")
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded"
    log = upd.rt.runner.log_path(rec.id).read_text(encoding="utf-8")
    assert "main: registry check failed (error:network)" in log
    assert "web: nothing to apply; the registry check failed" in log and "is up to date" not in log
    assert "pull_image" not in upd.methods() and upd.events == []
    r = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert (r["fail_count"], r["quarantined_until"]) == (0, None)
    assert (r["available_digest"], r["last_result"]) == (NEW, "error:network")

def test_an_absent_required_mount_fails_before_the_pull_and_leaves_no_journal_entry(upd, tmp_path):
    """The mount gate runs before the pull, the snapshot and the pending deployment row."""
    port = upd.rt.registry.get("web").health.http.port
    write_app(tmp_path / "apps", "web", port=port, mounts=[{"kind": "data", "target": "/data"}])
    upd.rt.registry = Registry.load(tmp_path / "apps")
    object.__setattr__(
        upd.rt.settings.paths, "mounts",
        {"data_root": MountRequirement(policy="required_external",
                                       identity=MountIdentity(fstype="nfs4"))},
    )  # fmt: skip
    # the fixture host answers no mount table at all, so the gate fails closed
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "failed"
    assert "data_root" in rec.error and "required_external" in rec.error
    assert "the mount table is unavailable" in rec.error
    assert "pull_image" not in upd.methods() and "compose_up" not in upd.methods()
    assert "compose_stop" not in upd.methods()
    assert upd.snaps() == [] and [x["status"] for x in upd.deployments()] == ["active"]
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert names(upd.events) == ["update_failed"] and upd.events[0][1]["error"] == "mount"
    r = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert r["fail_count"] == 1 and r["quarantined_until"]
    # holding what was running against the vanished mount is the point: it is stopped, not left on it
    assert upd.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"
    apply.recover_interrupted(upd.rt)  # nothing to recover: the failure left no pending row
    assert [x["status"] for x in upd.deployments()] == ["active"]


def test_render_failure_restores_the_stack_and_removes_the_snapshot(upd, monkeypatch):
    before = tree_hash(upd.stack)

    def boom(ctx, *a, **k):
        (upd.stack / "compose.yml").write_text("garbage", encoding="utf-8")
        raise RuntimeError("render exploded")

    monkeypatch.setattr(apply.redeploy, "_prepare", boom)
    rec = upd.run()
    assert rec.status == "failed"
    assert tree_hash(upd.stack) == before and upd.snaps() == []
    assert [x["status"] for x in upd.deployments()] == ["active"]
    assert names(upd.events) == ["update_failed"] and upd.events[0][1]["error"] == "render"
    assert "compose_up" not in upd.methods()


def test_rollback_up_is_pull_never_and_pulls_a_missing_old_digest(upd):
    upd.script_gate("nope", True)
    old_ref = f"example.com/web@{OLD}"
    orig_up = upd.rt.docker.compose_up

    def up(*a, **k):
        res = orig_up(*a, **k)
        if not k.get("pull_never"):
            upd.rt.docker.images.pop(old_ref, None)  # cleaned away meanwhile
        return res

    upd.rt.docker.compose_up = up
    rec = upd.run()
    assert rec.status == "failed" and "rolled back" in rec.error
    pulls = [c.args["ref"] for c in upd.rt.docker.calls if c.method == "pull_image"]
    assert pulls == [NEW_REF, old_ref]
    ms = upd.methods()
    second_pull = ms.index("pull_image", ms.index("pull_image") + 1)
    assert ms.index("compose_up", second_pull) > second_pull  # the old digest is back before the up
    assert "rollback_image_missing" in (upd.rt.paths.root / rec.log_path).read_text(encoding="utf-8")


def test_rollback_checks_the_snapshots_repo_after_a_catalog_image_change(upd, tmp_path):
    app_yml = tmp_path / "apps" / "web" / "app.yml"
    app_yml.write_text(app_yml.read_text(encoding="utf-8").replace("example.com/web", "example.com/web2"),
                       encoding="utf-8")  # fmt: skip
    upd.rt.registry = Registry.load(tmp_path / "apps")
    upd.script_gate("probe failed", True)
    rec = upd.run()
    assert rec.status == "failed" and "rolled back" in rec.error
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"] == f"example.com/web@{OLD}"
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "rolled_back"


def test_rollback_failure_keeps_the_snapshot_and_emits_update_failed(upd):
    upd.script_gate("nope", True)
    old_ref = f"example.com/web@{OLD}"
    orig_up = upd.rt.docker.compose_up
    seen = {"n": 0}

    def up(*a, **k):
        seen["n"] += 1
        res = orig_up(*a, **k)
        upd.rt.docker.images.pop(old_ref, None)
        upd.rt.docker.fail_next("pull_image", ComposeResult(False, 1, ("gone",), 0.0))
        return res

    upd.rt.docker.compose_up = up
    rec = upd.run()
    assert rec.status == "failed" and "rollback" in rec.error
    assert seen["n"] == 1  # no up in the rollback
    assert [x["status"] for x in upd.deployments()] == ["active", "failed"]
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "rollback_failed"
    assert names(upd.events) == ["update_failed"] and upd.events[0][1]["error"] == "rollback"


def test_helper_images_never_selected(upd):
    ref = HELPER_IMAGES["traefik"].ref
    name, digest = ref.split("@")
    repo, tag = name.rsplit(":", 1)
    refs = f'{{"main": {{"repo": "{repo}", "tag": "{tag}", "digest": "{digest}"}}}}'
    with upd.rt.db.transaction() as conn:
        conn.execute("UPDATE deployments SET image_refs_json = ? WHERE status = 'active'", (refs,))
    upd.reg.answers = {name: NEW}
    assert upd.run().status == "succeeded"
    assert "pull_image" not in upd.methods()


def test_a_successful_update_baselines_the_new_active_and_keeps_the_old_rows(upd):
    """The harvest runs after the update commits, so the new active deployment gets its own baseline."""
    old = records.active_deployment(upd.rt.db, "web")
    old_rows = records.deployment_files(upd.rt.db, old.id)
    assert old_rows  # the install already recorded one
    assert upd.run().status == "succeeded"
    new = records.active_deployment(upd.rt.db, "web")
    assert new.id != old.id
    rows = {r.path: r for r in records.deployment_files(upd.rt.db, new.id)}
    env_on_disk = (upd.stack / ".env").read_bytes()
    assert rows[".env"].sha256 == hashlib.sha256(env_on_disk).hexdigest()
    assert records.deployment_files(upd.rt.db, old.id) == old_rows  # a superseded deployment keeps its rows
    assert stackfiles.file_drift(upd.rt, "web", new) == []


def test_a_post_update_hook_file_is_not_in_the_baseline(upd, monkeypatch):
    from stackhull.lifecycle import hookctx
    from stackhull.lifecycle.hooks import HookLoader

    (upd.apps / "web" / "hooks.py").write_text(
        "def post_update(ctx, previous):\n"
        "    ctx.files.write('stack', 'late.conf', 'written after the update')\n",
        encoding="utf-8",
    )
    monkeypatch.setitem(hookctx._LOADERS, upd.rt.registry, HookLoader(upd.rt.registry, root=upd.apps))
    assert upd.run().status == "succeeded"
    assert (upd.stack / "files" / "late.conf").read_bytes() == b"written after the update"
    dep = records.active_deployment(upd.rt.db, "web")
    paths = {r.path for r in records.deployment_files(upd.rt.db, dep.id)}
    assert "files/late.conf" not in paths  # hook-owned: a watcher's rewrite is never drift
