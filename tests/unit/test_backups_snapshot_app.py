"""``snapshot_app`` takes one pinned set under a lock the caller already holds."""

from __future__ import annotations

import json

import pytest
from _lifecycle_helpers import StubCtx
from test_backups import events, go, index, world  # noqa: F401 - fixtures of the backup tests

from stackhull.backups import run
from stackhull.core.locks import acquire
from stackhull.core.settings import Retention


def row(w, set_id):
    return w.rt.db.connection().execute("SELECT * FROM backups WHERE id = ?", (set_id,)).fetchone()


def test_snapshot_app_under_a_held_app_lock_is_pinned_and_labelled(world):  # noqa: F811
    ctx = StubCtx(world.rt)
    with acquire("app:alpha", timeout=1, owner="switch", paths=world.rt.paths):
        set_id = run.snapshot_app(ctx, "alpha", label="switch:alpha->beta", pinned=True)
    r = row(world, set_id)
    assert (r["status"], r["pinned"], r["scope"]) == ("ok", 1, "alpha")
    idx = index(world.target / set_id)
    assert (idx["label"], idx["pinned"], idx["apps"]) == ("switch:alpha->beta", True, ["alpha"])
    assert (world.target / set_id / "apps" / "alpha.tar.gz").is_file()
    assert not (world.target / set_id / "manager.tar.gz").exists()


def test_snapshot_app_does_not_take_the_app_lock(world):  # noqa: F811
    """backup.run's own app part would raise here (it re-takes app:alpha); snapshot_app must not."""
    ctx = StubCtx(world.rt)
    with acquire("app:alpha", timeout=1, owner="switch", paths=world.rt.paths):
        assert run.snapshot_app(ctx, "alpha", label=None, pinned=False)


def test_a_switch_pinned_set_survives_prune(world):  # noqa: F811
    world.conf("backups", retention=Retention(daily=1, weekly=0, monthly=0))
    ctx = StubCtx(world.rt)
    pinned = run.snapshot_app(ctx, "alpha", label="switch:alpha->beta", pinned=True)
    go(world.rt)
    go(world.rt)
    assert pinned not in run.prune(world.rt)
    assert (world.target / pinned).is_dir()
    assert row(world, pinned)["retention_class"] == "pinned"
    assert json.loads((world.target / pinned / "index.json").read_text(encoding="utf-8"))["label"].startswith("switch:")


def test_an_unpinned_snapshot_is_prunable(world):  # noqa: F811
    world.conf("backups", retention=Retention(daily=0, weekly=0, monthly=0))
    ctx = StubCtx(world.rt)
    loose = run.snapshot_app(ctx, "alpha", label=None, pinned=False)
    assert loose in run.prune(world.rt)


def test_a_failed_snapshot_raises(world):  # noqa: F811
    ctx = StubCtx(world.rt)
    ctx.job_id, ctx.emitted = 1, set()  # the failure notice reads both
    (world.cfg / "Alpha" / "config.txt").unlink()
    (world.cfg / "Alpha").rmdir()  # nothing to archive: no file, the set fails
    with pytest.raises(RuntimeError, match="snapshot failed"):
        run.snapshot_app(ctx, "alpha", label="x", pinned=True)


def test_backup_run_does_not_collide_with_a_snapshot(world):  # noqa: F811
    """a snapshot is not a job, so a backup.run of the same app completes beside it."""
    ctx = StubCtx(world.rt)
    snap = run.snapshot_app(ctx, "alpha", label="x", pinned=True)
    rec = go(world.rt, ["alpha"])
    assert rec.status == "succeeded"
    sets = {r["id"] for r in world.rt.db.connection().execute("SELECT id FROM backups")}
    assert snap in sets and len(sets) == 2
