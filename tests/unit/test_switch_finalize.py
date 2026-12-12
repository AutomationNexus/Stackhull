"""``app.switch.finalize``, ``purge_retained``, the ``switch.expiry`` sweep and the doctor checks."""
# ruff: noqa: F811  (the test_switch_job fixtures are imported, then requested by name)

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_switch_job import SNAP, env, go, installed, row, server  # noqa: F401  (fixtures)

from stackhull.backups import run as backup_run
from stackhull.core import activity
from stackhull.lifecycle import remove, switch, switch_checks, switch_state
from stackhull.lifecycle.redeploy import LifecycleError


def fin(env, sid=None, **kw):
    rec = env.runner.run_inline(switch.FINALIZE_KIND, {"switch_id": sid or row(env.rt).id, **kw}, actor="operator")
    log = Path(env.runner.log_path(rec.id)).read_text(encoding="utf-8")
    return SimpleNamespace(**rec.__dict__, log=log)


def pinned(rt, set_id):
    r = rt.db.connection().execute("SELECT pinned FROM backups WHERE id = ?", (set_id,)).fetchone()
    return bool(r["pinned"])


@pytest.fixture
def parked(env):
    rt = env.rt
    assert go(env).status == "succeeded"
    backup_run._upsert(rt, SNAP, ts="2026-11-21T00:00:00Z", scope="olddesk", path="", size=0, status="ok", pinned=1)
    rt.secrets.set("olddesk.admin_password", "synthetic-value", kind="password", owner_app="olddesk")
    (env.cfg / "Other").mkdir()
    (env.cfg / "Other" / "keep.txt").write_text("keep", encoding="utf-8")
    return env


def test_finalize_deletes_only_the_retained_dir_and_keeps_aliases(parked):
    env, rt = parked, parked.rt
    assert switch.finalize_phrase(row(rt)) == "FINALIZE olddesk"
    rec = fin(env, app="olddesk")
    assert rec.status == "succeeded", rec.error
    assert not (env.cfg / "Olddesk").exists()
    assert (env.cfg / "Other" / "keep.txt").exists() and (env.cfg / "Newdesk").exists()
    assert not pinned(rt, SNAP)
    assert not rt.secrets.exists("olddesk.admin_password")
    r = row(rt)
    assert r.state == "finalized" and r.report["finalized"]["secrets_retired"] == ["olddesk.admin_password"]
    assert [a.host_label for a in switch_state.aliases(rt.db, "remote-desktop")] == ["olddesk"]
    assert "synthetic-value" not in rec.log
    assert installed(rt, "newdesk") and switch._running(rt, "newdesk")


def test_finalize_refuses_a_phrase_for_another_app_and_an_installed_side(parked):
    rt = parked.rt
    rec = fin(parked, app="newdesk")
    assert rec.status == "failed" and "parks olddesk" in rec.error
    assert (parked.cfg / "Olddesk").exists()
    from stackhull.lifecycle import records

    records.mark_installed(rt.db, "olddesk", 1)
    rec = fin(parked)
    assert rec.status == "failed" and "installed again" in rec.error
    assert (parked.cfg / "Olddesk").exists() and row(rt).state == "parked"


def test_finalize_refuses_a_running_or_failed_switch(env):
    rt = env.rt
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="olddesk", to_app="newdesk")
    switch_state.set_state(rt.db, sid, "failed")
    rec = fin(env, sid)
    assert rec.status == "failed" and "only a parked or rolled back" in rec.error


def test_finalize_after_a_rollback_deletes_the_to_side(parked):
    env, rt = parked, parked.rt
    rec = env.runner.run_inline(switch.ROLLBACK_KIND, {"switch_id": row(rt).id}, actor="operator")
    assert rec.status == "succeeded", rec.error
    assert switch.finalize_phrase(row(rt)) == "FINALIZE newdesk"
    assert fin(env, app="newdesk").status == "succeeded"
    assert not (env.cfg / "Newdesk").exists() and (env.cfg / "Olddesk" / "id_ed25519").exists()
    assert installed(rt, "olddesk") and rt.secrets.exists("olddesk.admin_password")


@pytest.mark.parametrize(("state", "from_app", "to_app"), [
    ("parked", "newdesk", "olddesk"),  # a later switch parked newdesk's dir as its retained side
    ("running", "olddesk", "newdesk"),  # a later switch is writing into newdesk's config dir
    ("rolled_back", "olddesk", "newdesk"),  # another rolled-back row parks the same dir
])  # fmt: skip
def test_a_rolled_back_finalize_refuses_data_another_switch_relies_on(parked, state, from_app, to_app):
    env, rt = parked, parked.rt
    sid = row(rt).id
    assert env.runner.run_inline(switch.ROLLBACK_KIND, {"switch_id": sid}, actor="operator").status == "succeeded"
    other = switch_state.create(rt.db, group="remote-desktop", from_app=from_app, to_app=to_app)
    if from_app == "newdesk":
        switch_state.advance(rt.db, other, "parked", retained_path=str(env.cfg / "Newdesk"))
    elif state == "rolled_back":
        switch_state.set_report(rt.db, other, {"to_retained_path": str(env.cfg / "Newdesk")})
    switch_state.set_state(rt.db, other, state)
    rec = fin(env, sid, app="newdesk")
    assert rec.status == "failed" and f"switch {other} still relies on newdesk" in rec.error
    assert (env.cfg / "Newdesk" / "data").exists() and switch_state.get(rt.db, sid).state == "rolled_back"
    switch_state.set_state(rt.db, other, "finalized")  # once that switch is done, the finalize goes ahead
    assert fin(env, sid, app="newdesk").status == "succeeded" and not (env.cfg / "Newdesk").exists()


# -- purge_retained ------------------------------------------------------------------------------------------


def test_purge_retained_refuses_paths_outside_the_config_dir(parked):
    rt, cfg = parked.rt, parked.cfg
    for bad in (cfg / "Olddesk" / ".." / "Other", cfg / "Other", cfg, cfg.parent):
        with pytest.raises(LifecycleError):
            remove.purge_retained(rt, "olddesk", bad)
    assert (cfg / "Other" / "keep.txt").exists() and (cfg / "Olddesk").exists()


def test_purge_retained_refuses_a_symlink(parked):
    cfg = parked.cfg
    link = cfg / "Olddesk" / "escape"
    try:
        os.symlink(cfg / "Other", link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    with pytest.raises(LifecycleError, match="symlink"):
        remove.purge_retained(parked.rt, "olddesk", link)
    assert (cfg / "Other" / "keep.txt").exists()


def test_purge_retained_refuses_an_installed_app(parked):
    with pytest.raises(LifecycleError, match="installed"):
        remove.purge_retained(parked.rt, "newdesk", parked.cfg / "Newdesk")


def test_purge_retained_of_a_missing_dir_is_false(parked):
    assert remove.purge_retained(parked.rt, "olddesk", parked.cfg / "Olddesk" / "gone") is False


# -- expiry ---------------------------------------------------------------------------------------------------


def test_expiry_marks_once_and_deletes_nothing(parked):
    env, rt = parked, parked.rt
    switch_state.set_state(rt.db, row(rt).id, "parked", window_end="2026-01-01T00:00:00Z")
    switch.expiry_sweep(rt)
    switch.expiry_sweep(rt)
    r = row(rt)
    assert r.state == "parked" and r.report["window_expired_at"]
    assert (env.cfg / "Olddesk" / "id_ed25519").exists() and pinned(rt, SNAP)
    assert len(activity.list_recent(rt.db, 50, action="switch.window_expired")) == 1


def test_expiry_is_registered_daily():
    from stackhull.api.lifespan import SCHEDULES

    seen = []
    SCHEDULES[SCHEDULES.index(switch.register_schedule)](SimpleNamespace(register=lambda *a: seen.append(a)))
    assert seen and seen[0][0] == "switch.expiry" and seen[0][2] is switch.expiry_sweep


# -- doctor --------------------------------------------------------------------------------------------------


def ctx(rt):
    return SimpleNamespace(db=rt.db, registry=rt.registry)


def test_parked_config_warns_only_past_the_window(parked):
    rt = parked.rt
    assert switch_checks.check_parked_config(ctx(rt)).status == "ok"
    switch_state.set_state(rt.db, row(rt).id, "parked", window_end="2026-01-01T00:00:00Z")
    res = switch_checks.check_parked_config(ctx(rt))
    assert res.status == "warn" and "finalize or roll back" in res.hint


def test_an_interrupted_row_from_the_sweep_fails_with_roll_back(env):
    rt = env.rt
    assert switch_checks.check_interrupted(ctx(rt)).status == "ok"
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="olddesk", to_app="newdesk", job_id=None)
    switch_state.sweep_interrupted(rt)  # a dead job's switch
    res = switch_checks.check_interrupted(ctx(rt))
    assert res.status == "fail" and "roll back" in res.hint
    assert res.data["switches"][0] == {"id": sid, "from_app": "olddesk", "to_app": "newdesk", "phase": "preflight",
                                       "action": "rollback"}  # fmt: skip


def test_the_alias_check_lists_the_remove_command(parked):
    res = switch_checks.check_aliases(ctx(parked.rt))
    assert res.status == "ok" and "olddesk" in res.summary and "alias rm" in res.hint


def test_purge_retained_refuses_a_mount_point_below_the_dir(parked, monkeypatch):
    cfg = parked.cfg
    share = cfg / "Olddesk" / "data" / "share"
    share.mkdir(parents=True)
    (share / "nas.txt").write_text("on the share", encoding="utf-8")
    real_ismount = os.path.ismount
    monkeypatch.setattr(os.path, "ismount", lambda p: os.fspath(p) == os.fspath(share) or real_ismount(p))
    with pytest.raises(LifecycleError, match="mount point"):
        remove.purge_retained(parked.rt, "olddesk", cfg / "Olddesk")
    assert (share / "nas.txt").exists() and (cfg / "Olddesk" / "id_ed25519").exists()


def test_purge_retained_refuses_another_filesystem_below_the_dir(parked, monkeypatch):
    cfg = parked.cfg
    other = cfg / "Olddesk" / "volume"
    other.mkdir()
    (other / "v.txt").write_text("elsewhere", encoding="utf-8")
    real_lstat = os.lstat

    def lstat(p, *a, **k):
        st = real_lstat(p, *a, **k)
        fake = SimpleNamespace(st_dev=st.st_dev + 1, st_mode=st.st_mode, st_ino=st.st_ino)  # posix ismount reads st_mode
        return fake if os.fspath(p) == os.fspath(other) else st

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(LifecycleError, match="another filesystem"):
        remove.purge_retained(parked.rt, "olddesk", cfg / "Olddesk")
    assert (other / "v.txt").exists()


def test_purge_retained_of_a_mounted_dir_empties_it_and_keeps_the_dir(parked, monkeypatch):
    cfg = parked.cfg
    top = cfg / "Olddesk"
    real_ismount = os.path.ismount
    monkeypatch.setattr(os.path, "ismount", lambda p: os.fspath(p) == os.fspath(top) or real_ismount(p))
    assert remove.purge_retained(parked.rt, "olddesk", top) is True
    assert top.is_dir() and list(top.iterdir()) == []
    assert (cfg / "Other" / "keep.txt").exists()
