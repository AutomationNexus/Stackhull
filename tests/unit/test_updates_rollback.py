"""WP-25 part a: crash recovery of an interrupted update and the image refs cleanup must keep."""

from __future__ import annotations

import tarfile

from _update_helpers import NEW, OLD

from stackhull.docker.images import HELPER_IMAGES
from stackhull.lifecycle import records
from stackhull.updates import apply

OTHER = "sha256:" + "66" * 32
PENDING = "sha256:" + "77" * 32
FAILED = "sha256:" + "88" * 32


def ref(digest):
    return {"main": {"repo": "example.com/web", "tag": "1", "digest": digest}}


def test_recover_interrupted_fails_the_pending_row(upd):
    dep = records.insert_deployment(upd.rt.db, "web", image_refs=ref(PENDING), render_hash="h")
    snap = upd.rt.paths.root / "snapshots" / "web" / "9"
    snap.mkdir(parents=True)
    (snap / "snapshot.json").write_text('{"outcome": "pending"}', encoding="utf-8")
    records.set_snapshot(upd.rt.db, dep, str(snap))
    apply.recover_interrupted(upd.rt)
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]
    ev = [d for e, d in upd.events if e == "update_failed"]
    assert len(ev) == 1 and ev[0]["error"] == "interrupted" and ev[0]["app"] == "web"
    row = upd.rt.db.connection().execute("SELECT * FROM activity WHERE action = 'update.interrupted'").fetchone()
    assert row["target"] == "web" and row["actor"] == "system"
    assert '"interrupted"' in (snap / "snapshot.json").read_text(encoding="utf-8")
    apply.recover_interrupted(upd.rt)  # nothing left to recover
    assert len([e for e, _ in upd.events if e == "update_failed"]) == 1


def test_protected_image_refs(upd):
    assert upd.run().status == "succeeded"  # OLD is superseded, NEW active
    records.insert_deployment(upd.rt.db, "web", image_refs=ref(PENDING), render_hash="p")
    failed = records.insert_deployment(upd.rt.db, "web", image_refs=ref(FAILED), render_hash="f")
    records.fail(upd.rt.db, failed)
    got = apply.protected_image_refs(upd.rt)
    for digest in (OLD, NEW, PENDING):
        assert f"example.com/web@{digest}" in got
    assert f"example.com/web@{FAILED}" not in got
    assert {h.ref for h in HELPER_IMAGES.values()} <= got


def test_only_the_newest_superseded_is_protected(upd):
    upd.run()
    upd.reg.answers["example.com/web:1"] = OTHER
    assert upd.run().status == "succeeded"  # OLD is now two generations back
    got = apply.protected_image_refs(upd.rt)
    assert f"example.com/web@{OLD}" not in got
    assert {f"example.com/web@{NEW}", f"example.com/web@{OTHER}"} <= got


# -- WP-25 part b: rollback to previous ----------------------------------------------------------

import pytest  # noqa: E402
from _update_helpers import tree_hash  # noqa: E402

from stackhull.docker.controller import ComposeResult  # noqa: E402


def roll(upd, dry_run=False):
    return apply.rollback_to_previous(upd.rt, "web", dry_run=dry_run)


def run_rollback(upd):
    return upd.rt.runner.run_inline(apply.ROLLBACK, {"app": "web", "actor": "operator"}, app_id="web", actor="operator")


def applied_update(upd):
    """An update whose new version rewrites a config file and adds a marker."""
    orig = upd.rt.docker.compose_up

    def up(*a, **k):
        if not k.get("pull_never"):
            (upd.cfg / "settings.json").write_text('{"v": 2}', encoding="utf-8")
            (upd.cfg / "marker").write_text("x", encoding="utf-8")
        return orig(*a, **k)

    upd.rt.docker.compose_up = up
    assert upd.run().status == "succeeded"
    upd.rt.docker.compose_up = orig


@pytest.mark.parametrize("upd", [{"snapshot": '{ exclude: ["transcode/**"], sqlite: [] }'}], indirect=True)
def test_a_rollback_never_restores_the_excluded_transcode_dir(upd):
    """WP-63: scratch data outside the snapshot is neither captured nor put back."""
    scratch = upd.cfg / "transcode" / "session.ts"
    scratch.parent.mkdir()
    scratch.write_bytes(b"old" * 16)
    assert upd.run().status == "succeeded"
    (snap,) = upd.snaps()
    with tarfile.open(snap / "config.tar.gz") as tf:
        assert not [m.name for m in tf.getmembers() if m.name.startswith("transcode/")]
    scratch.write_bytes(b"new" * 16)  # the new version kept writing to the same scratch dir
    assert run_rollback(upd).status == "succeeded"
    assert scratch.read_bytes() == b"new" * 16


def test_rollback_restores_the_previous_stack_config_and_digests(upd):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    applied_update(upd)
    assert tree_hash(upd.cfg) != before[1]
    rec = run_rollback(upd)
    assert rec.status == "succeeded", rec.error
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(OLD)
    assert [d["status"] for d in upd.deployments()] == ["active", "rolled_back"]
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "restored"
    row = upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()
    assert (row["current_digest"], row["available_digest"]) == (OLD, NEW)
    assert [c.args["pull_never"] for c in upd.rt.docker.calls if c.method == "compose_up"][-1] is True
    assert "pull_image" not in upd.methods()[upd.methods().index("compose_up") + 1:]
    assert [j["app_id"] for j in upd.jobs("links.sync")] == ["web", "web"]
    with pytest.raises(apply.NothingToRollBack):  # the snapshot is spent: a second --rollback is a 409
        roll(upd)


def test_the_dry_run_has_no_side_effects(upd):
    applied_update(upd)
    state = (tree_hash(upd.stack), tree_hash(upd.cfg), upd.deployments(), upd.read_snap(upd.snaps()[0]))
    calls = len(upd.rt.docker.calls)
    p = roll(upd, dry_run=True)
    assert p["source_rev"] == 1 and p["restored"] == {"main": OLD} and p["current"] == {"main": NEW}
    assert p["snapshot_job"] == upd.read_snap(upd.snaps()[0])["job_id"] and p["warnings"]
    assert len(upd.rt.docker.calls) == calls and upd.jobs(apply.ROLLBACK) == []
    assert (tree_hash(upd.stack), tree_hash(upd.cfg), upd.deployments(), upd.read_snap(upd.snaps()[0])) == state


def test_no_snapshot_means_nothing_to_roll_back_to(upd):
    with pytest.raises(apply.NothingToRollBack):
        roll(upd)
    with pytest.raises(apply.NothingToRollBack):
        roll(upd, dry_run=True)
    assert upd.jobs(apply.ROLLBACK) == []


def test_a_rolled_back_attempt_is_never_the_source(upd):
    applied_update(upd)
    upd.reg.answers["example.com/web:1"] = OTHER
    upd.script_gate("boom", True)
    assert upd.run().status == "failed"  # rolled back: a `rolled_back` snapshot now sits above the applied one
    outcomes = [upd.read_snap(s)["outcome"] for s in upd.snaps()]
    assert sorted(outcomes) == ["applied", "rolled_back"]
    p = roll(upd, dry_run=True)
    assert p["restored"] == {"main": OLD} and p["snapshot_job"] == upd.read_snap(upd.snaps()[0])["job_id"]
    assert run_rollback(upd).status == "succeeded"
    with pytest.raises(apply.NothingToRollBack):
        roll(upd)


def test_a_failed_rollback_keeps_the_snapshot_a_source(upd):
    applied_update(upd)
    upd.rt.docker.fail_next("compose_up", ComposeResult(False, 1, ("boom",), 0.0))
    rec = run_rollback(upd)
    assert rec.status == "failed" and "cs update web --rollback" in rec.error
    assert upd.read_snap(upd.snaps()[0])["outcome"] == "applied"
    assert [e for e, _ in upd.events if e == "update_failed"]
    assert run_rollback(upd).status == "succeeded"  # fixed: run it again


def test_a_rollback_holds_only_the_app_lock(upd):
    import stackhull.core.jobs as jobs

    assert jobs._KINDS[apply.ROLLBACK].locks({}, None) == []  # taken inside the job, as app:<id> only
    assert jobs._KINDS[apply.KIND].locks({}, None) == []


def held(upd):
    return upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone()


def test_a_rolled_back_digest_is_held_from_scheduled_updates(upd):
    applied_update(upd)
    assert run_rollback(upd).status == "succeeded"
    assert held(upd)["held_digest"] == NEW
    assert apply._candidates(upd.rt) == []  # the window does not queue it
    upd.rt.docker.calls.clear()
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert "pull_image" not in upd.methods() and [d["status"] for d in upd.deployments()] == ["active", "rolled_back"]
    upd.reg.answers["example.com/web:1"] = OTHER  # a newer digest is not held
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert (held(upd)["current_digest"], held(upd)["held_digest"]) == (OTHER, None)


def test_a_manual_update_applies_the_held_digest_and_clears_the_hold(upd):
    applied_update(upd)
    assert run_rollback(upd).status == "succeeded"
    assert upd.run(manual=True).status == "succeeded"
    assert (held(upd)["current_digest"], held(upd)["held_digest"]) == (NEW, None)


# -- an update the manager died in the middle of ------------------------------------------------------------------

from stackhull.lifecycle import attention  # noqa: E402


class Died(BaseException):
    """The manager process going away mid-update: nothing in the job or the runner catches it."""


def interrupted_update(upd, *, forget_path=False):
    """Die right after ``compose up`` moved the app onto NEW (config already rewritten), then restart.

    ``forget_path`` clears the pending row's ``snapshot_path``, as a death before it was recorded leaves it.
    The restart marks the job ``interrupted`` (the sweep's verdict once the dead process let go of its lock) and
    runs the startup hook.
    """
    orig = upd.rt.docker.compose_up

    def up(*a, **k):
        res = orig(*a, **k)
        if not k.get("pull_never"):
            (upd.cfg / "settings.json").write_text('{"v": 2}', encoding="utf-8")
            raise Died
        return res

    upd.rt.docker.compose_up = up
    with pytest.raises(Died):
        upd.run()
    upd.rt.docker.compose_up = orig
    if forget_path:
        with upd.rt.db.transaction() as conn:
            conn.execute("UPDATE deployments SET snapshot_path = NULL WHERE status = 'pending'")
    restart(upd)


def restart(upd, kind=apply.KIND):
    """The manager starts again after dying in a job of ``kind``: the job is ``interrupted``, the hook runs."""
    (job,) = [j for j in upd.jobs(kind) if j["status"] == "running"]
    upd.rt.runner._running.pop(job["id"], None)  # the dead process's in-memory state is gone with it
    assert upd.rt.runner._set_status(job["id"], "interrupted")
    apply.recover_interrupted(upd.rt)


def interrupted_items(upd):
    saved = dict(attention._SOURCES)
    try:
        attention._SOURCES.clear()
        attention._SOURCES["update.interrupted"] = saved["update.interrupted"]
        return attention.collect(upd.rt)["items"]
    finally:
        attention._SOURCES.clear()
        attention._SOURCES.update(saved)


def test_interrupted_update_can_be_rolled_back(upd):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    interrupted_update(upd)
    assert tree_hash(upd.stack) != before[0]  # the new render is on disk ...
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(NEW)  # ... and running
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]  # ... but the old row is active
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "interrupted"
    p = roll(upd, dry_run=True)
    assert p["source_rev"] == 1 and p["restored"] == {"main": OLD}
    assert any("interrupted" in w for w in p["warnings"])
    rec = run_rollback(upd)
    assert rec.status == "succeeded", rec.error
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(OLD)
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]  # nothing to swap: rev 1 stayed active
    assert upd.read_snap(snap)["outcome"] == "restored"
    row = upd.rt.db.connection().execute("SELECT * FROM activity WHERE action = 'update.restored'").fetchone()
    assert row["target"] == "web" and f'"source": {upd.read_snap(snap)["job_id"]}' in row["detail_json"]
    assert (held(upd)["current_digest"], held(upd)["held_digest"]) == (OLD, None)  # never applied, so not held
    with pytest.raises(apply.NothingToRollBack):
        roll(upd)


def test_interrupted_snapshot_found_without_a_stored_path(upd):
    interrupted_update(upd, forget_path=True)
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "interrupted"
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]
    assert roll(upd, dry_run=True)["snapshot_job"] == int(snap.name)


def test_a_pending_snapshot_of_another_job_is_left_alone(upd):
    dep = records.insert_deployment(upd.rt.db, "web", image_refs=ref(PENDING), render_hash="h")
    snap = upd.rt.paths.root / "snapshots" / "web" / "9"
    snap.mkdir(parents=True)
    (snap / "snapshot.json").write_text('{"job_id": 9, "outcome": "pending"}', encoding="utf-8")
    assert dep is not None  # no snapshot_path and no interrupted job to name a dir
    apply.recover_interrupted(upd.rt)
    assert upd.read_snap(snap)["outcome"] == "pending"


def fake_snap(upd, job, outcome, source_rev=1):
    d = upd.rt.paths.root / "snapshots" / "web" / str(job)
    d.mkdir(parents=True, exist_ok=True)
    (d / "snapshot.json").write_text(f'{{"job_id": {job}, "outcome": "{outcome}", "source_rev": {source_rev}}}',
                                     encoding="utf-8")
    return d


@pytest.mark.parametrize(("outcome", "source"), [("applied", True), ("rollback_failed", True), ("interrupted", True),
                                                 ("rolling_back", True), ("pending", False), ("rolled_back", False),
                                                 ("restored", False)])
def test_which_outcomes_a_rollback_may_use(upd, outcome, source):
    d = fake_snap(upd, 5, outcome)
    assert apply.source_snapshot(upd.rt, "web") == (d if source else None)


def test_prune_keeps_an_interrupted_snapshot_that_is_the_newest_restore_point(upd):
    fake_snap(upd, 1, "applied")
    kept = fake_snap(upd, 2, "interrupted")
    for job in (3, 4, 5):
        fake_snap(upd, job, "rolled_back")
    apply.prune_snapshots(upd.rt, "web", 6)
    assert [d.name for d in upd.snaps()] == ["2", "3", "4", "5"]
    assert apply.source_snapshot(upd.rt, "web") == kept


def test_the_interrupted_update_shows_in_attention_until_rolled_back(upd):
    assert interrupted_items(upd) == []
    interrupted_update(upd)
    (item,) = interrupted_items(upd)
    assert (item["id"], item["severity"], item["app_id"]) == ("update.interrupted:web", "warning", "web")
    assert "cs update web --rollback" in item["detail"] and item["action"]["to"] == "/apps/web"
    assert run_rollback(upd).status == "succeeded"
    assert interrupted_items(upd) == []


def test_a_later_applied_update_clears_the_interrupted_item(upd):
    interrupted_update(upd)
    assert interrupted_items(upd)
    assert upd.run().status == "succeeded"
    assert interrupted_items(upd) == []


def test_a_redeploy_after_the_interruption_clears_the_item(upd):
    interrupted_update(upd)
    assert interrupted_items(upd)
    dep = records.insert_deployment(upd.rt.db, "web", image_refs=ref(OTHER), render_hash="r")
    records.activate(upd.rt.db, dep)  # a plain redeploy: the app now runs the new render, not the interrupted one
    assert interrupted_items(upd) == []
    assert apply.interrupted_restore_point(upd.rt, "web") is None


def test_the_item_is_hidden_once_the_stack_on_disk_is_the_recorded_render_again(upd):
    interrupted_update(upd)
    assert interrupted_items(upd)
    snap = upd.rt.paths.root / "snapshots" / "web"
    (dir_,) = list(snap.iterdir())
    old = (dir_ / "stack" / "compose.yml").read_text(encoding="utf-8")
    (upd.rt.paths.stacks / "web" / "compose.yml").write_text(old, encoding="utf-8")  # a plain redeploy
    assert interrupted_items(upd) == []


def test_a_new_update_in_flight_hides_the_item_until_it_finishes(upd):
    from stackhull.core.db import now_iso

    interrupted_update(upd)
    assert interrupted_items(upd)
    with upd.rt.db.transaction() as conn:
        conn.execute("INSERT INTO jobs(kind, app_id, params_json, status, created_at, actor, log_path)"
                     " VALUES (?, 'web', '{}', 'queued', ?, 'operator', '')", (apply.KIND, now_iso()))
    assert interrupted_items(upd) == []
    with upd.rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = 'interrupted' WHERE status = 'queued'")  # the new update died too
    assert interrupted_items(upd)


@pytest.mark.parametrize(("newer", "shown"), [("pending", True), ("rolled_back", True), ("applied", False),
                                              ("restored", False), ("rollback_failed", False)])
def test_what_a_newer_snapshot_does_to_the_interrupted_item(upd, newer, shown):
    fake_snap(upd, 5, "interrupted")
    fake_snap(upd, 6, newer)
    if newer == "restored":  # a snapshot is only ever restored by a rollback job that succeeded
        settled(upd, apply.ROLLBACK, 7)
    assert bool(interrupted_items(upd)) is shown


def settled(upd, kind, job, status="succeeded"):
    """The ``job.<kind>.end`` row a finished job of ``web`` leaves in Activity."""
    from stackhull.core import activity

    activity.record(upd.rt.db, actor="operator", action=f"job.{kind}.end", target="web",
                    detail={"job_id": job, "status": status})


def redeploy(upd):
    return upd.rt.runner.run_inline("app.redeploy", {"app": "web"}, app_id="web", actor="operator")


def by_job(upd, job_id):
    (d,) = [s for s in upd.snaps() if upd.read_snap(s)["job_id"] == job_id]
    return d


def updates_then_interrupted(upd):
    """Update A applies (rev 1 to 2), then update B dies after ``compose up``; return A's and B's snapshot dirs."""
    applied_update(upd)
    (a,) = upd.snaps()
    upd.reg.answers["example.com/web:1"] = OTHER
    interrupted_update(upd)
    (b,) = [s for s in upd.snaps() if s != a]
    assert (upd.read_snap(a)["outcome"], upd.read_snap(b)["outcome"]) == ("applied", "interrupted")
    assert upd.read_snap(b)["source_rev"] == 2 and apply.source_snapshot(upd.rt, "web") == b
    return a, b


def test_an_interrupted_snapshot_superseded_by_a_newer_deployment_is_never_the_source(upd):
    a, b = updates_then_interrupted(upd)
    dep = records.insert_deployment(upd.rt.db, "web", image_refs=ref(PENDING), render_hash="r")
    records.activate(upd.rt.db, dep)  # a redeploy onto a newer render: rev 4 is active
    assert apply.source_snapshot(upd.rt, "web") == a  # update A's snapshot, as if B had never run
    p = roll(upd, dry_run=True)
    assert (p["source_rev"], p["restored"]) == (1, {"main": OLD}) and len(p["warnings"]) == 1
    assert interrupted_items(upd) == [] and apply.interrupted_restore_point(upd.rt, "web") is None
    for job in (100, 101, 102):
        fake_snap(upd, job, "rolled_back")
    apply.prune_snapshots(upd.rt, "web", 103)
    assert a in upd.snaps() and b not in upd.snaps()


def test_a_redeploy_that_reuses_the_active_deployment_settles_the_interruption(upd):
    a, b = updates_then_interrupted(upd)
    assert interrupted_items(upd)
    rec = redeploy(upd)
    assert rec.status == "succeeded", rec.error
    assert [d["status"] for d in upd.deployments()][:2] == ["superseded", "active"]  # no new row: rev 2 reused
    assert apply.source_snapshot(upd.rt, "web") == a and interrupted_items(upd) == []
    assert roll(upd, dry_run=True)["snapshot_job"] == upd.read_snap(a)["job_id"]


def test_a_failed_redeploy_does_not_settle_it(upd):
    _a, b = updates_then_interrupted(upd)
    settled(upd, "app.redeploy", 10_000, status="failed")
    assert apply.source_snapshot(upd.rt, "web") == b and interrupted_items(upd)


def test_a_backup_restore_does_not_settle_it(upd):
    from stackhull.backups import restore

    _a, b = updates_then_interrupted(upd)
    settled(upd, restore.KIND, 10_000)  # it puts back the config only: the new stack and images stay
    assert apply.source_snapshot(upd.rt, "web") == b and interrupted_items(upd)


def die_putting_the_config_back(monkeypatch):
    """The manager dies the next time a snapshot's config is being put back (once)."""
    real = apply._Update._put_config

    def put(self):
        monkeypatch.setattr(apply._Update, "_put_config", real)
        raise Died

    monkeypatch.setattr(apply._Update, "_put_config", put)


def half_restored(upd, monkeypatch):
    """The health gate fails, the update's own rollback puts the old stack back and dies restoring the config."""
    orig = upd.rt.docker.compose_up

    def up(*a, **k):
        if not k.get("pull_never"):
            (upd.cfg / "settings.json").write_text('{"v": 2}', encoding="utf-8")
        return orig(*a, **k)

    upd.rt.docker.compose_up = up
    upd.script_gate("boom", True)
    die_putting_the_config_back(monkeypatch)
    with pytest.raises(Died):
        upd.run()
    upd.rt.docker.compose_up = orig
    restart(upd)
    (snap,) = upd.snaps()
    return snap


def test_a_death_during_the_updates_own_rollback_keeps_the_item(upd, monkeypatch):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    snap = half_restored(upd, monkeypatch)
    data = upd.read_snap(snap)
    assert data["outcome"] == "rolling_back" and data["rolling_back_job"] == data["job_id"]
    assert tree_hash(upd.stack) == before[0]  # the stack is back on its recorded render ...
    assert (upd.cfg / "settings.json").read_text(encoding="utf-8") == '{"v": 2}'  # ... the config is not
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]
    (item,) = interrupted_items(upd)
    assert "was being rolled back when the manager stopped" in item["detail"]
    assert apply.source_snapshot(upd.rt, "web") == snap
    assert any("interrupted" in w for w in roll(upd, dry_run=True)["warnings"])
    rec = run_rollback(upd)
    assert rec.status == "succeeded", rec.error
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before
    assert upd.read_snap(snap)["outcome"] == "restored" and interrupted_items(upd) == []
    with pytest.raises(apply.NothingToRollBack):
        roll(upd)


def test_a_redeploy_after_a_half_restore_settles_it(upd, monkeypatch):
    half_restored(upd, monkeypatch)
    assert interrupted_items(upd)
    upd.script_gate(True)
    rec = redeploy(upd)
    assert rec.status == "succeeded", rec.error
    assert interrupted_items(upd) == []
    with pytest.raises(apply.NothingToRollBack):  # no older source: nothing silently reverts the config
        roll(upd)


def test_a_death_during_a_manual_rollback_keeps_the_item(upd, monkeypatch):
    before = (tree_hash(upd.stack), tree_hash(upd.cfg))
    interrupted_update(upd)
    (snap,) = upd.snaps()
    die_putting_the_config_back(monkeypatch)
    with pytest.raises(Died):
        run_rollback(upd)
    restart(upd, apply.ROLLBACK)
    data = upd.read_snap(snap)
    (job,) = upd.jobs(apply.ROLLBACK)
    assert (data["outcome"], data["rolling_back_job"]) == ("rolling_back", job["id"])
    assert tree_hash(upd.stack) == before[0]  # back on its render, which alone would have hidden an `interrupted`
    assert interrupted_items(upd) and apply.source_snapshot(upd.rt, "web") == snap
    assert run_rollback(upd).status == "succeeded"
    assert (tree_hash(upd.stack), tree_hash(upd.cfg)) == before and interrupted_items(upd) == []


def test_a_snapshot_that_could_not_be_marked_is_still_shown_and_restorable(upd, monkeypatch):
    real = apply._set_outcome

    def refuse(snap, outcome, **extra):
        raise OSError("read-only file system")

    monkeypatch.setattr(apply, "_set_outcome", refuse)
    interrupted_update(upd)
    monkeypatch.setattr(apply, "_set_outcome", real)
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["outcome"] == "pending"
    row = upd.rt.db.connection().execute("SELECT * FROM activity WHERE action = 'update.interrupted'").fetchone()
    assert '"snapshot_not_marked": "OSError"' in row["detail_json"]
    assert [d["status"] for d in upd.deployments()] == ["active", "failed"]
    assert interrupted_items(upd) and apply.source_snapshot(upd.rt, "web") == snap
    assert run_rollback(upd).status == "succeeded"
    assert upd.read_snap(snap)["outcome"] == "restored" and interrupted_items(upd) == []


def jobs_interrupted_ids(upd):
    """The generic interrupted-jobs item alone, beside the update's own item."""
    saved = dict(attention._SOURCES)
    try:
        attention._SOURCES.clear()
        attention._SOURCES["jobs.interrupted"] = saved["jobs.interrupted"]
        return [i["id"] for i in attention.collect(upd.rt)["items"]]
    finally:
        attention._SOURCES.clear()
        attention._SOURCES.update(saved)


def test_an_interrupted_update_with_an_open_restore_point_is_one_warning(upd):
    interrupted_update(upd)
    assert [i["id"] for i in interrupted_items(upd)] == ["update.interrupted:web"]
    assert jobs_interrupted_ids(upd) == []  # the rollback advice covers it; no second "retry it" line


def test_a_death_rolling_back_an_applied_update_is_still_reported(upd, monkeypatch):
    """An applied source is never an open restore point, so the update item stays quiet: the job item reports it."""
    applied_update(upd)
    die_putting_the_config_back(monkeypatch)
    with pytest.raises(Died):
        run_rollback(upd)
    restart(upd, apply.ROLLBACK)
    assert interrupted_items(upd) == []
    assert jobs_interrupted_ids(upd) == ["jobs.interrupted:update.rollback:web"]
