"""The migration's pinned backups through the real JobRunner and the real backup job.

``test_migrate_apply`` replaces ``run_backup`` with a fake, so the real submit never ran there: host B
run 2 hit ``ValueError: invalid actor 'migration'`` at s0. These run ``backup_pinned`` (s0's
``pre-migration``) and ``run_finalize``'s ``pre-finalize`` path with no backup seam, a started runner
on a migrated ``cs.db``, the real ``run_backup`` and the real ``backup.run`` kind.
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_backups import world  # noqa: F401 - the real-runtime backup fixture

from stackhull.core.jobs import ACTORS
from stackhull.migrate import finalize
from stackhull.migrate.apply import Env, Seams
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.steps import s00_preconditions as S0


class Ctx:
    """A job-context stand-in with the hooks ``backup_pinned`` and ``run_finalize`` call."""

    def __init__(self, stop_at_lock=False):
        self.logs, self.steps, self.stop_at_lock = [], [], stop_at_lock

    def log(self, msg):
        self.logs.append(msg)

    def step(self, name):
        self.steps.append(name)

    def progress(self, *a, **k):
        pass

    def check_cancel(self):
        pass

    @contextmanager
    def locked(self, *names):
        if self.stop_at_lock:  # finalize's host work starts here; the backup is already done
            raise StopAtLock
        yield


class StopAtLock(Exception):
    """Raised by ``Ctx.locked`` to end ``run_finalize`` right after its pinned backup."""


@pytest.fixture
def live(world, monkeypatch):  # noqa: F811
    """The backup world with its job workers started; s0's poll sleeps 50 ms instead of 1 s."""
    monkeypatch.setattr(S0, "time", SimpleNamespace(monotonic=time.monotonic, sleep=lambda s: time.sleep(0.05)))
    world.rt.runner.start()
    yield world
    world.rt.runner.stop(timeout=10)


def pinned_set(rt, set_id):
    """Return the set's row, its index and the backup job's actor."""
    row = rt.db.connection().execute("SELECT * FROM backups WHERE id = ?", (set_id,)).fetchone()
    idx = json.loads((Path(row["path"]) / "index.json").read_text(encoding="utf-8"))
    job = rt.db.connection().execute("SELECT actor, status FROM jobs WHERE kind = 'backup.run' ORDER BY id DESC").fetchone()
    return row, idx, job


def test_s0_takes_a_real_pinned_pre_migration_backup(live):
    rt = live.rt
    env = SimpleNamespace(rt=rt, ctx=Ctx())
    set_id = S0.backup_pinned(env)
    row, idx, job = pinned_set(rt, set_id)
    assert row["pinned"] == 1 and row["status"] == "ok"
    assert idx["label"] == "pre-migration" and idx["pinned"] is True
    assert job["status"] == "succeeded" and job["actor"] == "system" and job["actor"] in ACTORS
    acts = [r["actor"] for r in rt.db.connection().execute("SELECT actor FROM activity WHERE action = 'backup.run'")]
    assert acts == ["system"]


def test_finalize_takes_a_real_pinned_pre_finalize_backup_before_its_host_work(live):
    rt = live.rt
    led = Ledger.create(rt.paths.root, "report-1")
    led.set_state("applied")
    ctx = Ctx(stop_at_lock=True)
    with pytest.raises(StopAtLock):
        finalize.run_finalize(rt, ctx, seams=Seams(), report={"plan": {}})
    assert ctx.steps == ["pinned backup"]
    sets = [s for s in S0.list_sets(rt) if s["pinned"]]
    assert len(sets) == 1
    row, idx, job = pinned_set(rt, sets[0]["id"])
    assert row["status"] == "ok" and idx["label"] == "pre-finalize"
    assert job["status"] == "succeeded" and job["actor"] == "system"
    assert Ledger.newest(rt.paths.root).state == "applied"  # nothing after the backup ran


def test_the_real_env_type_reaches_the_real_backup(live):
    """``do`` passes an ``Env``; the backup only needs ``rt`` and ``ctx`` from it."""
    rt = live.rt
    led = Ledger.create(rt.paths.root, "report-2")
    env = Env(rt, Ctx(), {"plan": {}}, led, seams=Seams())
    assert (env.seams.backup or S0.backup_pinned)(env) in {s["id"] for s in S0.list_sets(rt) if s["pinned"]}
