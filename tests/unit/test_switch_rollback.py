"""``app.switch.rollback``: exact undo, refusals, a fault at every step, the alias."""
# ruff: noqa: F811  (the test_switch_job fixtures are imported, then requested by name)

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from _switch_helpers import install_desk, running, switch_catalog
from test_switch_job import KEY, SNAP, actions, env, go, installed, row, server  # noqa: F401  (fixtures)

from stackhull.apps import switch as groups
from stackhull.backups import restore
from stackhull.backups import run as backup_run
from stackhull.lifecycle import records, switch, switch_names, switch_preview, switch_state
from stackhull.links import reconcile


def tree(root: Path) -> dict[str, str]:
    """sha256 of every file under ``root`` by relative path (the byte-identical proof)."""
    out = {}
    for dirpath, _, names in os.walk(root):
        for n in names:
            p = Path(dirpath) / n
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def back(env, sid=None):
    rec = env.runner.run_inline(switch.ROLLBACK_KIND, {"switch_id": sid or row(env.rt).id}, actor="operator")
    log = Path(env.runner.log_path(rec.id)).read_text(encoding="utf-8")
    return SimpleNamespace(**rec.__dict__, log=log)


@pytest.fixture
def parked(env):
    before = tree(env.cfg / "Olddesk")
    assert go(env).status == "succeeded"
    (env.cfg / "Newdesk" / "data" / "made-on-newdesk.txt").write_text("new app data", encoding="utf-8")
    env.before = before
    return env


def test_rollback_restores_from_exactly_and_parks_to(parked):
    env, rt = parked, parked.rt
    rec = back(env)
    assert rec.status == "succeeded", rec.error
    assert installed(rt, "olddesk") and not installed(rt, "newdesk")
    assert switch._running(rt, "olddesk") and not switch._running(rt, "newdesk")
    assert tree(env.cfg / "Olddesk") == env.before  # the retained dir is byte-identical
    assert not (env.cfg / "Olddesk" / "data" / "made-on-newdesk.txt").exists()  # new-app data is not restored
    assert (env.cfg / "Newdesk" / "data" / "made-on-newdesk.txt").exists()  # it stays parked with newdesk
    r = row(rt)
    assert (r.state, r.phase, r.to_snapshot_id) == ("rolled_back", "rolled-back", SNAP)
    assert r.report["to_retained_path"] == str(env.cfg / "Newdesk")
    assert ("newdesk", "switch-rollback:newdesk", True, []) in env.snaps  # stopped before its snapshot
    assert r.report["aliases_dropped"] == ["olddesk"]
    assert switch_state.aliases(rt.db, "remote-desktop") == []
    assert "switch.rolled_back" in actions(rt) and "switch.rollback_failed" not in actions(rt)
    assert "PRIVATE-KEY" not in rec.log
    assert switch_state.active_for_group(rt.db, "remote-desktop") is None  # the group is free again


def test_rollback_refreshes_the_watchers_tiles_after_the_apps_swap_back(parked, monkeypatch):
    """The rollback re-installs ``from`` and parks ``to``: Homepage's tiles follow, once, after the locks."""
    from stackhull.lifecycle import watchers

    seen = []
    monkeypatch.setattr(watchers, "on_apps_changed", lambda ctx: seen.append(sorted(records.installed_apps(parked.rt.db))) or [])
    assert back(parked).status == "succeeded"
    assert seen == [sorted(records.installed_apps(parked.rt.db))] and "olddesk" in seen[0] and "newdesk" not in seen[0]


def test_an_alias_an_earlier_switch_kept_survives_a_later_rollback(parked):
    rt = parked.rt
    sid = row(rt).id
    old = switch_state.create(rt.db, group="remote-desktop", from_app="olddesk", to_app="newdesk")
    switch_state.set_state(rt.db, old, "finalized")
    switch_state.add_alias(rt.db, "remote-desktop", "olddesk-earlier", "olddesk", old)
    assert back(parked, sid).status == "succeeded"
    assert switch_state.get(rt.db, sid).report["aliases_dropped"] == ["olddesk"]
    assert [(a.host_label, a.switch_id) for a in switch_state.aliases(rt.db, "remote-desktop")] == [
        ("olddesk-earlier", old)]  # the operator removes it


def test_rollback_queues_dns_and_the_forward_check(parked, monkeypatch):
    queued = []
    monkeypatch.setattr(switch, "_queue", lambda rt, kind: queued.append(kind))
    assert back(parked).status == "succeeded"
    assert switch.DNS_KIND in queued and switch.FORWARD_KIND in queued


def test_rollback_of_a_rolled_back_switch_is_refused(parked):
    assert back(parked).status == "succeeded"
    rec = back(parked)
    assert rec.status == "failed" and "only a parked or interrupted" in rec.error


def test_from_installed_again_is_refused(parked):
    records.mark_installed(parked.rt.db, "olddesk", 1)
    rec = back(parked)
    assert rec.status == "failed" and "installed again" in rec.error
    assert row(parked.rt).state == "parked" and installed(parked.rt, "newdesk")


def test_a_changed_retained_key_without_a_usable_snapshot_is_refused(parked, monkeypatch):
    env, rt = parked, parked.rt
    (env.cfg / "Olddesk" / "id_ed25519").write_bytes(b"OTHER")

    def bad(rt, set_id, app_id, supplied=None):
        raise restore.RestoreError("no such set")

    monkeypatch.setattr(restore, "check", bad)
    rec = back(env)
    assert rec.status == "failed" and "cannot be restored" in rec.error and "newdesk keeps running" in rec.error
    assert row(rt).state == "parked" and installed(rt, "newdesk") and switch._running(rt, "newdesk")


def test_a_changed_retained_key_restores_the_pinned_snapshot_and_keeps_the_changed_dir(parked, monkeypatch):
    env, rt = parked, parked.rt
    (env.cfg / "Olddesk" / "id_ed25519").write_bytes(b"OTHER")
    (env.cfg / "Olddesk" / "operator-notes.txt").write_text("made by hand", encoding="utf-8")
    changed = tree(env.cfg / "Olddesk")
    calls = []
    monkeypatch.setattr(restore, "check", lambda rt, set_id, app_id, supplied=None: None)

    def fake(ctx, set_id, app_id, lchown, supplied=None):
        with ctx.locked("app:olddesk"):  # the held context takes no lock (the job holds it)
            (env.cfg / "Olddesk").mkdir(exist_ok=True)
            (env.cfg / "Olddesk" / "id_ed25519").write_bytes(KEY)
        calls.append((set_id, app_id))
        return []

    monkeypatch.setattr(restore, "_restore_app", fake)
    rec = back(env)
    assert rec.status == "succeeded", rec.error
    assert calls == [(SNAP, "olddesk")]
    assert (env.cfg / "Olddesk" / "id_ed25519").read_bytes() == KEY
    sid = row(rt).id
    kept = env.cfg / f"Olddesk.cs-rollback-kept-{sid}"
    assert tree(kept) == changed  # never overwritten, never deleted
    r = row(rt)
    assert r.report["from_kept_path"] == str(kept)
    assert any(str(kept) in w for w in r.report["rollback_warnings"])
    from stackhull.lifecycle import switch_checks

    res = switch_checks.check_parked_config(SimpleNamespace(db=rt.db, registry=rt.registry))
    assert res.status == "warn" and res.data["kept"] == [{"id": sid, "from_app": "olddesk", "path": str(kept)}]
    assert env.runner.run_inline(switch.FINALIZE_KIND, {"switch_id": sid}, actor="operator").status == "succeeded"
    assert tree(kept) == changed  # a finalize of the other side leaves it too


# -- a fault at every step ----------------------------------------------------------------------------------


def _fail_for(monkeypatch, name, app, real):
    def boom(ctx, app_id, *a, **k):
        if app_id == app:
            raise RuntimeError(f"{name} broke")
        return real(ctx, app_id, *a, **k)

    monkeypatch.setattr(switch, name, boom)


def test_a_stop_failure_leaves_to_running_and_the_row_parked(parked, monkeypatch):
    phase = row(parked.rt).phase
    _fail_for(monkeypatch, "stop_app", "newdesk", switch.stop_app)
    rec = back(parked)
    assert rec.status == "failed" and "stop_app broke" in rec.error
    r = row(parked.rt)
    assert r.state == "parked" and r.report["rollback_error"] == "stop_app broke"
    assert r.phase == phase  # not left at rollback-stop
    assert installed(parked.rt, "newdesk") and switch._running(parked.rt, "newdesk")


def test_a_snapshot_failure_starts_to_again(parked, monkeypatch):
    real = backup_run.snapshot_app

    def boom(ctx, app_id, **kw):
        if app_id == "newdesk":
            raise RuntimeError("snapshot failed")
        return real(ctx, app_id, **kw)

    monkeypatch.setattr(backup_run, "snapshot_app", boom)
    rec = back(parked)
    assert rec.status == "failed"
    assert row(parked.rt).state == "parked"
    assert installed(parked.rt, "newdesk") and switch._running(parked.rt, "newdesk")
    assert not installed(parked.rt, "olddesk")


@pytest.mark.parametrize("step", ["remove_app", "redeploy_app"])
def test_a_failure_once_to_goes_interrupts_and_a_second_rollback_finishes(parked, monkeypatch, step):
    env, rt = parked, parked.rt
    real = getattr(switch, step)
    _fail_for(monkeypatch, step, "newdesk" if step == "remove_app" else "olddesk", real)
    rec = back(env)
    assert rec.status == "failed" and f"{step} broke" in rec.error
    assert row(rt).state == "interrupted"  # the group stays held
    assert switch_state.active_for_group(rt.db, "remote-desktop").id == row(rt).id
    assert not installed(rt, "olddesk")
    monkeypatch.setattr(switch, step, real)
    rec = back(env)
    assert rec.status == "succeeded", rec.error
    assert row(rt).state == "rolled_back" and installed(rt, "olddesk") and not installed(rt, "newdesk")
    assert tree(env.cfg / "Olddesk") == env.before
    assert not {"rollback_error", "rollback_errors"} & set(row(rt).report)  # the success clears the failure


def test_an_empty_retained_dir_with_no_recorded_files_is_not_usable(tmp_path):
    sw = SimpleNamespace(retained_path=str(tmp_path / "Empty"))
    (tmp_path / "Empty").mkdir()
    assert switch._retained_ok(sw, {}) is False
    assert switch._retained_ok(sw, {"key_sha256": {}}) is False
    (tmp_path / "Empty" / "app.conf").write_text("x", encoding="utf-8")
    assert switch._retained_ok(sw, {}) is True


def test_a_relink_failure_is_a_warning(parked, monkeypatch):
    def boom(ctx, app_id):
        raise RuntimeError("links table locked")

    monkeypatch.setattr(reconcile, "on_app_installed", boom)
    rec = back(parked)
    assert rec.status == "succeeded"
    r = row(parked.rt)
    assert r.state == "rolled_back" and "relink olddesk: links table locked" in r.report["rollback_warnings"]


def test_an_interrupted_switch_that_never_removed_from_closes(env):
    rt = env.rt
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="olddesk", to_app="newdesk", phase="stop")
    assert switch_state.sweep_interrupted(rt) == [sid]
    rec = back(env, sid)
    assert rec.status == "succeeded", rec.error
    assert switch_state.get(rt.db, sid).state == "rolled_back" and installed(rt, "olddesk")


def test_the_pin_note_reports_a_moved_bundled_tag(parked):
    rt = parked.rt
    m = rt.registry.get("olddesk")
    key = next(iter(m.all_containers))
    notes = switch._pin_note(rt, "olddesk", {key: {"tag": "0.0.0-old", "digest": "sha256:" + "0" * 64}})
    assert notes and "0.0.0-old" in notes[0]


# -- the alias on the real bundled betterdesk -> cortendesk pair --------------------------------------


@pytest.fixture
def desk(bundled, tmp_path, monkeypatch):
    box = switch_catalog(bundled, tmp_path, monkeypatch)
    box.rt = bundled
    install_desk(bundled)
    running(box, "betterdesk")
    return box


def test_the_bundled_betterdesk_name_is_kept_as_an_alias_and_the_preview_agrees(desk):
    rt = desk.rt
    assert rt.registry.get("betterdesk").routes.http is None  # no web route, but DNS publishes its name
    preview = switch_preview.build(rt, "betterdesk", "cortendesk")
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="betterdesk", to_app="cortendesk")
    src, dst = switch._roots(rt, "betterdesk", "cortendesk")
    run = switch._Run("betterdesk", "cortendesk", "remote-desktop",
                      groups.recipe(rt.registry, "betterdesk", "cortendesk"), 7, src, dst, sid=sid,
                      report={"exposure": "domain"})  # fmt: skip
    added = switch._alias(rt, run)
    assert added == ["betterdesk"]
    base = rt.settings.edge.domain
    assert preview.dns["aliases_added"] == [f"{a}.{base}" for a in added]
    assert f"betterdesk.{base}" not in preview.dns["names_dropped"]
    records.mark_removed(rt.db, "betterdesk")  # the switch removed it and installed cortendesk
    records.upsert_app(rt.db, "cortendesk", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "cortendesk", 1)
    assert "betterdesk" in switch_names.group_hosts(rt, "cortendesk")  # DNS keeps the name, on the group
    sw = switch_state.get(rt.db, sid)
    assert switch._drop_aliases(rt, switch._Back(sw, {})) == ["betterdesk"]  # a rollback releases it
    assert switch_state.aliases(rt.db, "remote-desktop") == []
