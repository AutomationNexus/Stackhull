"""WP-233a: the ``app.generation_upgrade`` job against a fake provider: operator only, the params, the framework
checks before the provider runs, rollback (never after a finalize) and the framework-owned finalize."""

from __future__ import annotations

import contextlib
import json
from types import SimpleNamespace

import pytest

from stackhull.apps import generation_upgrade as gu
from stackhull.apps import generations
from stackhull.apps.generation_upgrade import Provider, Refusal, Report, UpgradeRefused, state
from stackhull.apps.generation_upgrade import job as gjob
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.core import jobs
from stackhull.core.db import Database, now_iso
from stackhull.lifecycle import records

APP = "fakeapp"


class Ctx:
    """The slice of ``JobContext`` the job uses (locks recorded)."""

    def __init__(self, rt, job_id):
        self.runtime, self.job_id, self.lines, self.steps, self.held, self.shields = rt, job_id, [], [], [], 0

    def log(self, line):
        self.lines.append(line)

    def step(self, name):
        self.steps.append(name)

    @contextlib.contextmanager
    def locked(self, *names):
        self.held.append(names)
        yield

    @contextlib.contextmanager
    def shielded(self):
        self.shields += 1
        yield


@pytest.fixture
def env(state_dir, monkeypatch):
    db = Database(state_dir.db)
    db.migrate()
    calls: list[str] = []

    def upgrade(ctx):
        calls.append("upgrade")
        row = state.create(db, APP, 0, 1, ctx.job_id)
        state.update(db, row, phase="snapshot", snapshot_id="set-1")
        generations.set_generation(db, APP, 1)
        state.update(db, row, phase="verify", state="done")

    def rollback_state(rt):
        calls.append("rollback_state")
        row = state.latest(db, APP)
        if row is None:
            raise UpgradeRefused("nothing_to_roll_back", "no run")
        return row

    prov = Provider(app=APP, from_generation=0, to_generation=1, from_label="Fake 1", to_label="Fake 2",
                    preflight=lambda rt: Report([Refusal("own", "own check", "fix it")]), upgrade=upgrade,
                    rollback=lambda ctx: calls.append("rollback"), rollback_state=rollback_state,
                    last=lambda rt: state.latest(db, APP), locks=(f"app:{APP}",), update_blocks="2.0.0")  # fmt: skip
    gu.providers()  # the built-ins first, so the copy below holds them
    monkeypatch.setattr(gu, "_PROVIDERS", {**gu._PROVIDERS, (APP, 0): prov})
    monkeypatch.setattr(gpf.ledger, "is_unfinalized", lambda root: False)
    records.upsert_app(db, APP, options={}, exposure="lan", auth_mode="app")
    records.mark_installed(db, APP, 1)
    rt = SimpleNamespace(db=db, paths=state_dir)
    yield SimpleNamespace(db=db, rt=rt, calls=calls, prov=prov)
    db.close()


def _job_row(db, actor="operator", params=None):
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO jobs(kind, app_id, params_json, status, created_at, started_at, actor, log_path) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (gu.KIND, APP, json.dumps(params or {}), "running", now_iso(), now_iso(), actor, "/logs/x.log"),
        )
        return int(cur.lastrowid)


def go(env, actor="operator", **params):
    params = {"app": APP, "to_generation": 1, "action": "upgrade", **params}
    ctx = Ctx(env.rt, _job_row(env.db, actor, params))
    try:
        gjob._job(ctx, params)
    except BaseException as exc:  # returned to the test
        return ctx, exc
    return ctx, None


def _pin(db, set_id="set-1"):
    with db.transaction() as conn:
        conn.execute("INSERT INTO backups(id, ts, scope, path, status, pinned) VALUES (?,?,?,?,?,?)",
                     (set_id, now_iso(), APP, "/backups/" + set_id, "ok", 1))  # fmt: skip


def _pinned(db, set_id="set-1"):
    return db.connection().execute("SELECT pinned FROM backups WHERE id = ?", (set_id,)).fetchone()[0]


def test_the_kind_is_registered_single_flight_and_takes_its_locks_inside():
    k = jobs._KINDS[gu.KIND]
    assert k.single_flight is True and k.locks({"app": APP, "to_generation": 1}, None) == []


@pytest.mark.parametrize("actor", ["scheduler", "system"])
def test_only_an_operator_job_runs_invariant_1(env, actor):
    for action in gu.ACTIONS:
        _ctx, exc = go(env, actor=actor, action=action)
        assert isinstance(exc, UpgradeRefused) and exc.code == "not_operator"
    assert env.calls == [] and state.latest(env.db, APP) is None


def test_a_job_without_a_recorded_actor_is_refused(env):
    ctx = Ctx(env.rt, None)
    with pytest.raises(UpgradeRefused) as e:
        gjob._job(ctx, {"app": APP, "to_generation": 1})
    assert e.value.code == "not_operator" and env.calls == []


@pytest.mark.parametrize("params,code", [
    ({"action": "sideways"}, "action"),
    ({"app": None}, "params"),
    ({"to_generation": "1"}, "params"),
    ({"to_generation": True}, "params"),
    ({"to_generation": 0}, "params"),
    ({"to_generation": 3}, "no_provider"),
    ({"app": "nope"}, "no_provider"),
])  # fmt: skip
def test_bad_params_are_refused(env, params, code):
    _ctx, exc = go(env, **params)
    assert isinstance(exc, UpgradeRefused) and exc.code == code and env.calls == []


def test_an_upgrade_runs_the_framework_checks_then_the_provider(env):
    ctx, exc = go(env)
    assert exc is None and env.calls == ["upgrade"] and ctx.steps == ["checks"]
    assert generations.installed_generation(env.db, APP) == 1 and state.latest(env.db, APP)["state"] == "done"


@pytest.mark.parametrize("setup,code", [
    ("unfinalized", "migration_unfinalized"),
    ("not_installed", "not_installed"),
    ("generation", "generation"),
])  # fmt: skip
def test_a_framework_refusal_stops_before_the_provider(env, monkeypatch, setup, code):
    if setup == "unfinalized":
        monkeypatch.setattr(gpf.ledger, "is_unfinalized", lambda root: True)
    elif setup == "not_installed":
        records.mark_removed(env.db, APP)
    else:
        generations.set_generation(env.db, APP, 1)
    _ctx, exc = go(env)
    assert isinstance(exc, UpgradeRefused) and exc.code == code and "fix:" in str(exc)
    assert env.calls == [] and state.latest(env.db, APP) is None


def test_an_upgrade_over_a_run_left_restore_needed_is_refused(env):
    row = state.create(env.db, APP, 0, 1, None)
    state.update(env.db, row, phase="cutover", state="restore_needed", snapshot_id="set-1")
    _ctx, exc = go(env)
    assert isinstance(exc, UpgradeRefused) and exc.code == "restore_needed" and "--rollback" in str(exc)
    assert env.calls == []
    assert [r.code for r in gpf.run(env.rt, env.prov).refusals] == ["restore_needed", "own"]
    state.update(env.db, row, state="rolled_back")
    _ctx, exc = go(env)
    assert exc is None and env.calls == ["upgrade"]


def test_the_full_preflight_puts_the_framework_first_and_never_mutates(env):
    generations.set_generation(env.db, APP, 1)
    rep = gpf.run(env.rt, env.prov)
    assert [r.code for r in rep.refusals] == ["generation", "own"] and not rep.ok
    assert "already runs generation 1" in rep.refusals[0].message and rep.refusals[0].fix == "nothing to upgrade"
    assert env.calls == [] and state.latest(env.db, APP) is None


def test_a_rollback_asks_the_provider_and_is_refused_after_a_finalize(env):
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, UpgradeRefused) and exc.code == "nothing_to_roll_back" and env.calls == ["rollback_state"]
    go(env)
    env.calls.clear()
    _ctx, exc = go(env, action="rollback")
    assert exc is None and env.calls == ["rollback_state", "rollback"]
    state.mark_finalized(env.db, state.latest(env.db, APP)["id"])
    env.calls.clear()
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, UpgradeRefused) and exc.code == "finalized" and env.calls == []


def test_finalize_unpins_the_snapshot_stamps_the_row_and_records_it(env):
    _pin(env.db)
    go(env)
    env.calls.clear()
    ctx, exc = go(env, action="finalize")
    assert exc is None, ctx.lines
    row = state.latest(env.db, APP)
    assert row["finalized_at"] and row["state"] == "done" and _pinned(env.db) == 0
    assert ctx.held == [(f"app:{APP}",)] and ctx.steps == ["check", "finalize: snapshot"] and ctx.shields == 1
    assert env.calls == [] and generations.installed_generation(env.db, APP) == 1  # nothing else moves
    assert env.db.connection().execute("SELECT count(*) FROM backups").fetchone()[0] == 1  # nothing deleted
    act = env.db.connection().execute(
        "SELECT actor, target, detail_json FROM activity WHERE action = 'generation_upgrade.finalized'").fetchall()
    assert len(act) == 1 and act[0][0] == "operator" and act[0][1] == APP
    assert json.loads(act[0][2]) == {"row_id": row["id"], "to_generation": 1, "snapshot_id": "set-1", "unpinned": True}
    assert "released (unpinned)" in "\n".join(ctx.lines)
    assert state.window(row)["finalizable"] is False and state.window(row)["window_end"] is None
    _ctx, exc = go(env, action="finalize")
    assert isinstance(exc, UpgradeRefused) and exc.code == "finalized"


def test_finalize_of_a_rolled_back_row_releases_its_snapshot_too(env):
    _pin(env.db)
    go(env)
    state.update(env.db, state.latest(env.db, APP)["id"], phase="rollback", state="rolled_back")
    _ctx, exc = go(env, action="finalize")
    assert exc is None and _pinned(env.db) == 0


@pytest.mark.parametrize("st", [None, "running", "failed", "restore_needed"])
def test_finalize_is_refused_without_a_done_or_rolled_back_row(env, st):
    if st is not None:
        row = state.create(env.db, APP, 0, 1, None)
        state.update(env.db, row, state=st, snapshot_id="set-1")
        _pin(env.db)
    _ctx, exc = go(env, action="finalize")
    assert isinstance(exc, UpgradeRefused) and exc.code == "nothing_to_finalize"
    if st is not None:
        assert _pinned(env.db) == 1  # a restore_needed/failed snapshot stays pinned


def test_finalize_is_atomic_a_failing_unpin_changes_nothing_and_a_retry_finishes(env):
    _pin(env.db)
    go(env)
    with env.db.transaction() as conn:  # the unpin fails inside the finalize's transaction, after the stamp
        conn.execute("CREATE TRIGGER no_unpin BEFORE UPDATE OF pinned ON backups "
                     "BEGIN SELECT RAISE(ABORT, 'unpin failed'); END")  # fmt: skip
    _ctx, exc = go(env, action="finalize")
    assert exc is not None and "unpin failed" in str(exc)
    row = state.latest(env.db, APP)
    assert row["finalized_at"] is None and _pinned(env.db) == 1  # the stamp rolled back with the unpin
    assert gjob.rollback_check(env.rt, env.prov)["id"] == row["id"]  # the rollback is still offered, snapshot kept
    assert env.db.connection().execute("SELECT count(*) FROM activity WHERE action = 'generation_upgrade.finalized'"
                                       ).fetchone()[0] == 0  # fmt: skip
    with env.db.transaction() as conn:
        conn.execute("DROP TRIGGER no_unpin")
    _ctx, exc = go(env, action="finalize")  # the retry runs the whole step again
    assert exc is None and state.latest(env.db, APP)["finalized_at"] and _pinned(env.db) == 0
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, UpgradeRefused) and exc.code == "finalized"
    _ctx, exc = go(env, action="finalize")  # and a second finalize is a refusal, not a second record
    assert isinstance(exc, UpgradeRefused) and exc.code == "finalized"
    assert env.db.connection().execute("SELECT count(*) FROM activity WHERE action = 'generation_upgrade.finalized'"
                                       ).fetchone()[0] == 1  # fmt: skip


def test_each_hop_sees_only_its_own_rows(env, monkeypatch):
    prov2 = Provider(app=APP, from_generation=1, to_generation=2, from_label="Fake 2", to_label="Fake 3",
                     preflight=lambda rt: Report([]), upgrade=lambda ctx: None, rollback=lambda ctx: None,
                     rollback_state=lambda rt: {}, last=lambda rt: state.latest(env.db, APP, 2),
                     locks=(f"app:{APP}",), update_blocks="3.0.0")  # fmt: skip
    monkeypatch.setitem(gu._PROVIDERS, (APP, 1), prov2)
    _pin(env.db)
    go(env)  # a done 0 -> 1 row
    assert state.latest(env.db, APP, 1)["state"] == "done" and state.latest(env.db, APP, 2) is None
    assert gjob.last(env.rt, prov2) is None and gjob.last(env.rt, env.prov)["to_generation"] == 1
    _ctx, exc = go(env, action="finalize", to_generation=2)
    assert isinstance(exc, UpgradeRefused) and exc.code == "nothing_to_finalize" and _pinned(env.db) == 1
    state.mark_finalized(env.db, state.latest(env.db, APP, 1)["id"])
    assert gjob.rollback_check(env.rt, prov2) == {}  # the 0 -> 1 finalize is not the 1 -> 2 hop's
    with pytest.raises(UpgradeRefused):
        gjob.rollback_check(env.rt, env.prov)


def test_finalize_rechecks_under_the_lock(env, monkeypatch):
    go(env)
    seen = []
    orig = gjob.finalize_target

    def target(rt, provider):
        seen.append(1)
        if len(seen) == 2:  # a rollback landed while the finalize waited for app:<id>
            state.mark_finalized(env.db, state.latest(env.db, APP)["id"])
        return orig(rt, provider)

    monkeypatch.setattr(gjob, "finalize_target", target)
    _ctx, exc = go(env, action="finalize")
    assert isinstance(exc, UpgradeRefused) and exc.code == "finalized" and len(seen) == 2
