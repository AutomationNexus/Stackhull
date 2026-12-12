"""The ``app.switch`` job: phases 0..9, the failure branches, the key proof, the follow-through."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import LOGIN, StubCtx, serve

from stackhull.apps.registry import Registry
from stackhull.backups import run as backup_run
from stackhull.core import activity
from stackhull.core.jobs import JobConflict, JobRunner
from stackhull.lifecycle import records, redeploy, switch, switch_state, transfer
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, stop_app
from stackhull.links import reconcile
from stackhull.net import forward

EXCL = {"group": "remote-desktop", "exclusive": True}
CONFIG = [{"kind": "config", "target": "/config"}]
KEY = b"PRIVATE-KEY-BYTES"
SNAP = "20261121T000000Z-switch"
FILES = [{"src": "id_ed25519", "dst": "data/id_ed25519"},
         {"src": "db_v2.sqlite3", "dst": "data/db.sqlite3", "required": False}]  # fmt: skip


@pytest.fixture
def server():
    srv, port = serve()
    yield port
    srv.shutdown()


@pytest.fixture
def env(life, server, tmp_path, monkeypatch):
    """``olddesk`` installed with a key in its config dir; ``newdesk`` carries it in (betterdesk-like)."""
    target = {**EXCL, "from": {"olddesk": {"files": FILES}}}
    rt = life.build(olddesk={"port": server, "switch": EXCL, "mounts": CONFIG},
                    newdesk={"port": server, "switch": target, "mounts": CONFIG})  # fmt: skip
    with (tmp_path / "apps" / "olddesk" / "app.yml").open("a", encoding="utf-8") as f:
        f.write("routes: { http: {} }" + chr(10))  # olddesk has its own web host
    rt.registry = Registry.load(tmp_path / "apps")
    cfg = tmp_path / "config"
    rt.settings = rt.settings.model_copy(
        update={"paths": rt.settings.paths.model_copy(update={"config_root": str(cfg)})})

    def dirs(managed, *a, **k):
        for d in managed:
            Path(d).mkdir(parents=True, exist_ok=True)
        return []

    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", dirs)
    monkeypatch.setattr(transfer, "_chown", lambda *a: None)  # the owner ids are the host's, not the test's
    monkeypatch.setattr(transfer, "_check_owner", lambda *a: None)
    box = SimpleNamespace(rt=rt, cfg=cfg, snaps=[], sweeps=[], emitted=[], runner=JobRunner(rt))

    def snapshot(ctx, app_id, *, label, pinned, actor="operator"):
        box.snaps.append((app_id, label, pinned, switch._running(rt, app_id)))
        box.sweeps.append(switch_state.sweep_interrupted(rt))  # a startup sweep while the switch runs
        return SNAP

    monkeypatch.setattr(backup_run, "snapshot_app", snapshot)
    monkeypatch.setattr(backup_run, "space_need", lambda rt, apps, with_manager, free=None: (tmp_path, 1, 10))
    monkeypatch.setattr(switch, "emit", lambda event, **f: box.emitted.append((event, f)))
    install_app(StubCtx(rt), "olddesk")
    (cfg / "Olddesk" / "id_ed25519").write_bytes(KEY)
    rt.docker.calls.clear()
    return box


def params(rt, **kw):
    return {"from": "olddesk", "to": "newdesk", "keep_days": 7,
            "preview_hash": switch.preview_hash(rt, "olddesk", "newdesk"), **kw}  # fmt: skip


def go(env, **kw):
    rec = env.runner.run_inline(switch.KIND, params(env.rt, **kw), actor="operator")
    log = Path(env.runner.log_path(rec.id)).read_text(encoding="utf-8")
    return SimpleNamespace(**rec.__dict__, log=log)


def row(rt):
    rows = switch_state.list_(rt.db)
    return rows[0] if rows else None


def actions(rt):
    return [r.action for r in reversed(activity.list_recent(rt.db, 500, action="switch.*"))]


def installed(rt, app_id):
    rec = records.get_app(rt.db, app_id)
    return bool(rec and rec.installed)


def assert_from_restored(env, phase):
    rt = env.rt
    r = row(rt)
    assert (r.state, r.report["failed_phase"], r.report["restored"]) == ("failed", phase, True)
    assert installed(rt, "olddesk") and not installed(rt, "newdesk")
    assert switch._running(rt, "olddesk") and not switch._running(rt, "newdesk")
    assert records.wants_running(rt.db, "olddesk")
    assert not (env.cfg / "Newdesk").exists()  # the config dir this job created is gone
    assert (env.cfg / "Olddesk" / "id_ed25519").read_bytes() == KEY  # the retained dir is never touched
    assert "switch.failed" in actions(rt)


def assert_aborted(env, phase, *, started=True):
    rt = env.rt
    r = row(rt)
    assert (r.state, r.report["failed_phase"]) == ("failed", phase)
    assert installed(rt, "olddesk") and not installed(rt, "newdesk")
    assert bool(switch._running(rt, "olddesk")) is started
    assert not (env.cfg / "Newdesk").exists()


# -- the happy path -----------------------------------------------------------------------------------------


def test_happy_path_switches_carries_the_key_and_parks(env):
    rt = env.rt
    rec = go(env)
    assert rec.status == "succeeded", rec.error
    assert not installed(rt, "olddesk") and installed(rt, "newdesk")
    assert (env.cfg / "Newdesk" / "data" / "id_ed25519").read_bytes() == KEY
    r = row(rt)
    assert (r.state, r.phase, r.job_id, r.snapshot_id) == ("parked", "parked", rec.id, SNAP)
    assert r.window_end and r.retained_path == str(env.cfg / "Olddesk")
    assert r.report["key_sha256"] == {"id_ed25519": hashlib.sha256(KEY).hexdigest()}
    assert r.report["carried"] == ["data/id_ed25519"] and r.report["not_carried"] == ["db_v2.sqlite3"]
    assert (r.report["options"], r.report["exposure"]) == ({}, "lan")
    assert env.snaps == [("olddesk", "switch:olddesk->newdesk", True, [])]  # stop before the snapshot
    seen = actions(rt)
    assert seen[0] == "switch.started" and "switch.parked" in seen and "switch.failed" not in seen
    phases = [r.detail["phase"] for r in reversed(activity.list_recent(rt.db, 500, action="switch.phase"))]
    assert phases == list(switch.PHASES[1:-1])
    assert [e for e, _ in env.emitted] == ["switch_parked"]
    assert env.emitted[0][1]["to_app"] == "newdesk" and env.emitted[0][1]["window_end"] == r.window_end
    assert "PRIVATE-KEY" not in rec.log and "PRIVATE-KEY" not in str(activity.list_recent(rt.db, 500))


def test_the_row_carries_the_job_id_so_the_sweep_leaves_a_live_switch(env):
    rec = go(env)
    assert rec.status == "succeeded"
    assert env.sweeps == [[]]  # swept mid-job: nothing marked interrupted
    assert row(env.rt).job_id == rec.id


def test_a_parked_member_holds_the_group(env):
    go(env)
    assert switch_state.parked_members(env.rt.db, "remote-desktop") == ("olddesk",)


def test_no_from_container_runs_at_the_transfer(env, monkeypatch):
    seen = []
    real = switch.apply_recipe

    def spy(ctx, recipe, **kw):
        seen.append(switch._running(env.rt, "olddesk"))
        return real(ctx, recipe, **kw)

    monkeypatch.setattr(switch, "apply_recipe", spy)
    assert go(env).status == "succeeded"
    assert seen == [[]]


def test_a_running_from_at_the_transfer_refuses(env, monkeypatch):
    """A from container seen at the seam (a stop that did not hold) refuses the copy."""
    real = switch._running
    calls = {"n": 0}

    def transfer_spy(ctx, run):
        calls["n"] += 1
        monkeypatch.setattr(switch, "_running", lambda rt, a: ["cs-olddesk-main"] if a == "olddesk" else [])
        try:
            return real_transfer(ctx, run)
        finally:
            monkeypatch.setattr(switch, "_running", real)

    real_transfer = switch._transfer
    monkeypatch.setattr(switch, "_transfer", transfer_spy)
    rec = go(env)
    assert rec.status == "failed" and "refusing to copy" in rec.error
    assert calls["n"] == 1
    assert_from_restored(env, "install")


def test_a_stopped_from_skips_the_stop_and_stays_stopped_on_restore(env, monkeypatch):
    rt = env.rt
    stop_app(StubCtx(rt), "olddesk")
    rt.docker.calls.clear()
    rec = go(env)
    assert rec.status == "succeeded", rec.error
    assert "olddesk is already stopped" in rec.log
    assert "compose_stop" not in [c.method for c in rt.docker.calls]
    assert row(rt).report["was_running"] is False and row(rt).report["desired_running"] is False


def test_the_alias_keeps_the_old_host(env):
    go(env)
    assert [a.host_label for a in switch_state.aliases(env.rt.db, "remote-desktop")] == ["olddesk"]
    assert row(env.rt).report["aliases"] == ["olddesk"]


def test_forwards_of_the_new_app_start_unverified(env, monkeypatch):
    rt = env.rt
    t = forward.Target("newdesk", 21116, "udp", "required", "none", ("ipv4",), "desk.example.com")
    monkeypatch.setattr(forward, "targets", lambda rt: [t])
    forward.tick(rt, t, True, actor="operator")  # a stale hand tick the new app must never inherit
    assert forward.state(rt, t)[0] == "done"
    assert go(env).status == "succeeded"
    assert forward.state(rt, t)[0] == "open"


def test_follow_through_queues_the_edge_the_forward_check_and_dns(env, monkeypatch):
    rt = env.rt
    submitted = []

    def submit(kind, p, actor):
        if kind in submitted:
            raise JobConflict(kind)
        submitted.append(kind)
        return len(submitted)

    rt.runner = SimpleNamespace(accepting=True, submit=submit)
    rt.settings = rt.settings.model_copy(update={"dns": rt.settings.dns.model_copy(update={"mode": "review"})})
    assert go(env).status == "succeeded"
    assert {"edge.apply", "net.forward_check", "dns.reconcile"} <= set(submitted)


def test_dns_is_not_queued_when_dns_is_off(env):
    submitted = []
    env.rt.runner = SimpleNamespace(accepting=True, submit=lambda kind, p, actor: submitted.append(kind))
    assert go(env).status == "succeeded"
    assert "dns.reconcile" not in submitted and "net.forward_check" in submitted


def test_locks_cover_both_apps_and_the_network(env):
    names = switch._locks(params(env.rt), env.rt)
    assert names[0] == "network" and {"app:olddesk", "app:newdesk"} <= set(names)


def test_locks_add_the_link_peers_in_canonical_order(env, monkeypatch):
    monkeypatch.setattr(switch.reconcile, "peers_of", lambda rt, ids: ["zpeer", "apeer"])  # relink peers
    names = switch._locks(params(env.rt), env.rt)
    assert {"app:apeer", "app:zpeer"} <= set(names) and names[0] == "network"
    assert names[1:] == sorted(names[1:])  # app locks stay sorted behind network (the lock layer's order)


# -- phase 0: refused before any write --------------------------------------------------------------------


@pytest.mark.parametrize("change, why", [
    ({"preview_hash": "0" * 64}, "preview is stale"),
    ({"preview_hash": None}, "preview is stale"),
    ({"keep_days": 0}, "keep_days"),
    ({"to": "olddesk"}, "two different apps"),
])  # fmt: skip
def test_phase_0_refuses_and_changes_nothing(env, change, why):
    rt = env.rt
    rec = go(env, **change)
    assert rec.status == "failed" and why in rec.error
    assert row(rt) is None and env.snaps == []
    assert installed(rt, "olddesk") and switch._running(rt, "olddesk")
    assert "compose_stop" not in [c.method for c in rt.docker.calls]


def test_phase_0_refuses_a_from_that_is_not_installed(env):
    rt = env.rt
    rec = env.runner.run_inline(switch.KIND, {"from": "newdesk", "to": "olddesk", "preview_hash": "x"},
                                actor="operator")  # fmt: skip
    assert rec.status == "failed" and "not installed" in rec.error
    assert row(rt) is None


def test_phase_0_refuses_without_a_recipe(env, monkeypatch):
    monkeypatch.setattr(switch.groups, "recipe", lambda registry, a, b: None)
    rec = go(env)
    assert rec.status == "failed" and "no recipe" in rec.error
    assert row(env.rt) is None and switch._running(env.rt, "olddesk")


def test_phase_0_refuses_a_missing_kernel_module(env, monkeypatch):
    from stackhull.lifecycle import install

    monkeypatch.setattr(install, "missing_kernel_modules", lambda rt, ids: [("newdesk", "wireguard")])
    rec = go(env)
    assert rec.status == "failed" and "wireguard" in rec.error and row(env.rt) is None


def test_phase_0_refuses_a_failed_pull_while_from_still_runs(env):
    rt = env.rt
    rt.docker.fail_next("pull_image", RuntimeError("registry down"))
    rec = go(env)
    assert rec.status == "failed" and row(rt) is None
    assert switch._running(rt, "olddesk")


def test_phase_0_refuses_low_space(env, monkeypatch):
    monkeypatch.setattr(backup_run, "space_need", lambda rt, apps, with_manager, free=None: (Path("."), 10, 1))
    rec = go(env)
    assert rec.status == "failed" and "backup target needs" in rec.error and row(env.rt) is None


def test_phase_0_pulls_the_target_images(env):
    go(env)
    pulls = [c for c in env.rt.docker.calls if c.method == "pull_image"]
    assert pulls and all("example.com/newdesk@sha256:" in str(c) for c in pulls)


# -- phases 1..3: start `from` again and abort --------------------------------------------------------------


def test_phase_1_failure_starts_from_again(env, monkeypatch):
    def boom(ctx, app_id):
        raise LifecycleError("stop failed")

    monkeypatch.setattr(switch, "stop_app", boom)
    rec = go(env)
    assert rec.status == "failed" and "stop failed" in rec.error
    assert_aborted(env, "stop")


def test_phase_2_failure_starts_from_again(env, monkeypatch):
    def boom(ctx, app_id, **kw):
        raise RuntimeError("snapshot failed")

    monkeypatch.setattr(backup_run, "snapshot_app", boom)
    rec = go(env)
    assert rec.status == "failed" and "snapshot failed" in rec.error
    assert_aborted(env, "snapshot")
    assert row(env.rt).snapshot_id is None


def test_phase_3_missing_key_starts_from_again(env):
    (env.cfg / "Olddesk" / "id_ed25519").unlink()
    rec = go(env)
    assert rec.status == "failed" and "required file(s) missing" in rec.error
    assert_aborted(env, "record")


# -- phases 4..6: reinstall `from` from the row -------------------------------------------------------------


def test_phase_4_failure_reinstalls_from(env, monkeypatch):
    real = switch.remove_app
    state = {"failed": False}

    def remove(ctx, app_id):
        if app_id == "olddesk" and not state["failed"]:
            state["failed"] = True
            raise LifecycleError("down failed")
        return real(ctx, app_id)

    monkeypatch.setattr(switch, "remove_app", remove)
    rec = go(env)
    assert rec.status == "failed" and "down failed" in rec.error
    assert_from_restored(env, "remove")


def test_phase_5_transfer_failure_reinstalls_from(env, monkeypatch):
    def boom(ctx, recipe, **kw):
        raise transfer.TransferError("required source file(s) missing: id_ed25519")

    monkeypatch.setattr(switch, "apply_recipe", boom)
    rec = go(env)
    assert rec.status == "failed" and "required source" in rec.error
    assert_from_restored(env, "install")
    assert records.active_deployment(env.rt.db, "newdesk") is None


def test_phase_5_keeps_a_config_dir_that_existed(env, monkeypatch):
    (env.cfg / "Newdesk").mkdir()
    (env.cfg / "Newdesk" / "keep.txt").write_text("mine", encoding="utf-8")

    def boom(ctx, recipe, **kw):
        raise transfer.TransferError("nope")

    monkeypatch.setattr(switch, "apply_recipe", boom)
    assert go(env).status == "failed"
    assert (env.cfg / "Newdesk" / "keep.txt").read_text(encoding="utf-8") == "mine"


def test_phase_6_a_regenerated_key_fails_and_reinstalls_from(env, monkeypatch):
    real = redeploy.health_gate

    def gate(ctx, m, **kw):
        if m.id == "newdesk":  # the server writes a fresh key on its first start
            (env.cfg / "Newdesk" / "data" / "id_ed25519").write_bytes(b"A-NEW-KEY")
        return real(ctx, m, **kw)

    monkeypatch.setattr(redeploy, "health_gate", gate)
    rec = go(env)
    assert rec.status == "failed" and "regenerated its key" in rec.error
    assert_from_restored(env, "verify")


def test_phase_6_a_failed_health_gate_reinstalls_from(env, monkeypatch):
    real = redeploy.health_gate

    def gate(ctx, m, **kw):
        if m.id == "newdesk":
            raise LifecycleError("newdesk unhealthy")
        return real(ctx, m, **kw)

    monkeypatch.setattr(redeploy, "health_gate", gate)
    rec = go(env)
    assert rec.status == "failed" and "unhealthy" in rec.error
    assert_from_restored(env, "install")


# -- phases 7..8: warnings, still parked --------------------------------------------------------------------


def test_phase_7_relink_failure_is_a_warning(env, monkeypatch):
    def boom(ctx, app_id, **kw):
        raise RuntimeError("links broke")

    monkeypatch.setattr(reconcile, "on_app_installed", boom)
    rec = go(env)
    assert rec.status == "succeeded"
    r = row(env.rt)
    assert r.state == "parked" and any("relink newdesk" in w for w in r.report["warnings"])
    assert "warning: relink newdesk" in rec.log


def test_phase_8_follow_through_failure_is_a_warning(env, monkeypatch):
    def boom(rt, run):
        raise RuntimeError("alias table locked")

    monkeypatch.setattr(switch, "_alias", boom)
    rec = go(env)
    assert rec.status == "succeeded"
    r = row(env.rt)
    assert r.state == "parked" and r.report["warnings"] == ["alias: alias table locked"]
    assert env.emitted and env.emitted[0][0] == "switch_parked"


def test_a_second_switch_in_the_group_is_refused(env):
    go(env)
    rec = env.runner.run_inline(switch.KIND, {"from": "newdesk", "to": "olddesk", "preview_hash": "x"},
                                actor="operator")  # fmt: skip
    assert rec.status == "failed" and row(env.rt).state == "parked"


# -- review fixes: a cancel never strands `from`, 7..9 always park ----------------------------------


def cancel_here(ctx):
    """Cancel the job, then hit a step boundary inside the phase (a manager shutdown takes the same path)."""
    ctx.cancel_token.cancel()
    ctx.check_cancel()


def test_a_cancel_in_phase_2_starts_from_again(env, monkeypatch):
    def snapshot(ctx, app_id, **kw):
        cancel_here(ctx)

    monkeypatch.setattr(backup_run, "snapshot_app", snapshot)
    rec = go(env)
    assert rec.status == "cancelled"
    assert_aborted(env, "snapshot")
    assert records.wants_running(env.rt.db, "olddesk")


def test_a_cancel_in_phase_5_restores_from(env, monkeypatch):
    def spy(ctx, recipe, **kw):
        cancel_here(ctx)

    monkeypatch.setattr(switch, "apply_recipe", spy)
    rec = go(env)
    assert rec.status == "cancelled"
    assert_from_restored(env, "install")


def test_a_cancel_in_phase_6_restores_from(env, monkeypatch):
    real = switch._verify

    def verify(ctx, run):
        real(ctx, run)
        cancel_here(ctx)

    monkeypatch.setattr(switch, "_verify", verify)
    rec = go(env)
    assert rec.status == "cancelled"
    assert_from_restored(env, "verify")


def test_a_cancel_in_relink_still_parks(env, monkeypatch):
    def relink(ctx, app_id, **kw):
        cancel_here(ctx)

    monkeypatch.setattr(reconcile, "on_app_installed", relink)
    rec = go(env)
    assert rec.status == "cancelled"
    r = row(env.rt)
    assert (r.state, r.phase) == ("parked", "parked") and r.window_end
    assert "relink newdesk: cancelled" in r.report["warnings"] and "dns: cancelled" in r.report["warnings"]
    assert installed(env.rt, "newdesk") and not installed(env.rt, "olddesk")
    assert switch_state.parked_members(env.rt.db, "remote-desktop") == ("olddesk",)


def test_an_error_in_follow_through_or_park_still_parks(env, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("notify down")

    monkeypatch.setattr(switch, "emit", boom)
    monkeypatch.setattr(switch, "_follow", lambda ctx, run, consumers: boom())
    rec = go(env)
    assert rec.status == "failed" and "notify down" in rec.error
    r = row(env.rt)
    assert (r.state, r.phase) == ("parked", "parked") and r.report["warnings"] == ["verify: notify down"]
    assert "warning: the switch_parked notification failed" in rec.log


# -- review fixes: the restore is exact and a failed one holds the group --------------------------


def test_the_restore_re_pins_the_recorded_image_refs(env, monkeypatch):
    rt = env.rt
    before = records.active_deployment(rt.db, "olddesk").image_refs

    def boom(ctx, recipe, **kw):  # the registry moved on while the switch ran
        rt.images = SimpleNamespace(resolve=lambda image, tag: SimpleNamespace(digest="sha256:" + "f" * 64))
        raise transfer.TransferError("nope")

    monkeypatch.setattr(switch, "apply_recipe", boom)
    assert go(env).status == "failed"
    assert_from_restored(env, "install")
    assert row(rt).report["images"] == before
    assert records.active_deployment(rt.db, "olddesk").image_refs == before


def test_a_failed_restore_holds_the_group(env, monkeypatch):
    rt = env.rt

    def boom(ctx, recipe, **kw):
        def no_report(*a, **k):
            raise RuntimeError("db busy")

        monkeypatch.setattr(switch_state, "set_report", no_report)  # _fail's other writes still land
        raise transfer.TransferError("nope")

    def no_reinstall(ctx, app_id, **kw):
        raise LifecycleError("olddesk would not start")

    monkeypatch.setattr(switch, "apply_recipe", boom)
    monkeypatch.setattr(switch, "redeploy_app", no_reinstall)
    rec = go(env)
    assert rec.status == "failed"
    assert not installed(rt, "olddesk") and not installed(rt, "newdesk")
    r = row(rt)
    assert r.state == "interrupted"
    assert switch_state.active_for_group(rt.db, "remote-desktop").id == r.id
    c = switch.groups.group_conflict(rt, "newdesk")
    assert (c.installed, c.interrupted) == ("olddesk", True) and "interrupted" in c.message
    assert "warning: the switch report failed" in rec.log and "warning: reinstall olddesk" in rec.log
    assert "switch.failed" in actions(rt)


# -- review fixes: phase 0 refuses install-time refusals, the hash skips private options ----------


def test_phase_0_refuses_a_missing_one_shot_input(env, monkeypatch):
    from stackhull.lifecycle import install

    monkeypatch.setattr(install, "one_shot_inputs", lambda rt, m: [SimpleNamespace(name="claim")] if m.id == "newdesk" else [])
    rec = go(env)
    assert rec.status == "failed" and "needs a claim token" in rec.error
    assert row(env.rt) is None and installed(env.rt, "olddesk") and switch._running(env.rt, "olddesk")


def risky_target(env, tmp_path):
    """Take ``newdesk``'s login away: its LAN port is now a ``no_login`` risk the switch must acknowledge."""
    path = tmp_path / "apps" / "newdesk" / "app.yml"
    text = path.read_text(encoding="utf-8")
    assert LOGIN in text
    path.write_text(text.replace(LOGIN, ""), encoding="utf-8")
    env.rt.registry = Registry.load(tmp_path / "apps")


def test_phase_0_refuses_a_risky_target_the_confirm_did_not_acknowledge(env, tmp_path):
    """The target is a new install, so its risk needs the acknowledgement, and phase 0 asks
    before ``from`` is touched."""
    rt = env.rt
    risky_target(env, tmp_path)
    rec = go(env)
    assert rec.status == "failed" and "Acknowledge the risk first. " in rec.error
    assert "Newdesk has no login of its own" in rec.error
    assert row(rt) is None and env.snaps == []
    assert installed(rt, "olddesk") and switch._running(rt, "olddesk") and not installed(rt, "newdesk")
    assert "compose_stop" not in [c.method for c in rt.docker.calls]
    for other in (["olddesk"], ["other"], []):  # an acknowledgement for another app is no acknowledgement
        assert go(env, acknowledge=other).status == "failed" and row(rt) is None


def test_a_risky_target_acknowledged_in_the_confirm_switches(env, tmp_path):
    rt = env.rt
    risky_target(env, tmp_path)
    rec = go(env, acknowledge=["newdesk"])
    assert rec.status == "succeeded", rec.error
    assert installed(rt, "newdesk") and not installed(rt, "olddesk")


def test_a_private_option_change_does_not_stale_the_preview(env):
    rt = env.rt
    p = params(rt)
    rec = records.get_app(rt.db, "olddesk")
    records.upsert_app(rt.db, "olddesk", options={**rec.options, "pcd_state": {"run": 2}},
                       exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip  (a schedule rewrote it)
    assert switch.preview_hash(rt, "olddesk", "newdesk") == p["preview_hash"]
    records.upsert_app(rt.db, "olddesk", options={**rec.options, "pcd_state": {"run": 3}, "gpu": "none"},
                       exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip
    assert switch.preview_hash(rt, "olddesk", "newdesk") != p["preview_hash"]  # an operator option does
    records.upsert_app(rt.db, "olddesk", options={**rec.options, "pcd_state": {"run": 4}},
                       exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip
    out = env.runner.run_inline(switch.KIND, p, actor="operator")
    assert out.status == "succeeded", out.error


# -- a watcher's tiles follow the installed set a switch changes ----------------------------


@pytest.fixture
def refreshed(monkeypatch):
    """Record each watcher refresh with the installed set and the locks this thread held at that moment."""
    from stackhull.core import locks
    from stackhull.lifecycle import watchers

    seen: list[tuple[set[str], tuple[str, ...]]] = []
    monkeypatch.setattr(watchers, "on_apps_changed", lambda ctx: seen.append(
        (set(records.installed_apps(ctx.runtime.db)), locks.held())) or [])  # fmt: skip
    return seen


def test_a_switch_refreshes_the_watchers_once_the_new_app_is_in_and_the_locks_are_released(env, refreshed):
    rec = go(env)
    assert rec.status == "succeeded", rec.error
    assert refreshed == [({"newdesk"}, ())]  # the set the tiles are built from, and no lock held (none to deadlock on)


def test_a_failed_switch_that_put_from_back_leaves_the_tiles_alone(env, monkeypatch, refreshed):
    real = switch.remove_app
    state = {"failed": False}

    def remove(ctx, app_id):
        if app_id == "olddesk" and not state["failed"]:
            state["failed"] = True
            raise LifecycleError("down failed")
        return real(ctx, app_id)

    monkeypatch.setattr(switch, "remove_app", remove)
    assert go(env).status == "failed"
    assert installed(env.rt, "olddesk") and not installed(env.rt, "newdesk")
    assert refreshed == []  # the installed set is what it was at the start: nothing to refresh


def test_a_failed_switch_that_could_not_restore_from_refreshes_the_tiles(env, monkeypatch, refreshed):
    def boom(ctx, recipe, **kw):
        raise transfer.TransferError("nope")

    def no_reinstall(ctx, app_id, **kw):
        raise LifecycleError("olddesk would not start")

    monkeypatch.setattr(switch, "apply_recipe", boom)
    monkeypatch.setattr(switch, "redeploy_app", no_reinstall)
    assert go(env).status == "failed"
    assert not installed(env.rt, "olddesk") and not installed(env.rt, "newdesk")
    assert refreshed == [(set(), ())]  # neither app is installed: the tiles drop olddesk, with the locks released


# -- the relink runs inside the lock scope -------------------------------------------------


def test_the_relink_runs_while_the_switch_locks_are_held(env, monkeypatch):
    from stackhull.core import locks

    seen = []

    def relink(ctx, app_id, **kw):
        seen.append((app_id, set(locks.held()), kw.get("lock")))

    monkeypatch.setattr(reconcile, "on_app_installed", relink)
    assert go(env).status == "succeeded"
    assert seen and all({"network", "app:olddesk", "app:newdesk"} <= held and lock is False for _a, held, lock in seen)
    assert row(env.rt).report["degraded"] is False


def test_a_lock_set_gone_stale_aborts_before_any_change(env, monkeypatch):
    real = switch._preflight

    def preflight(ctx, p):
        run = real(ctx, p)
        monkeypatch.setattr(switch.reconcile, "peers_of", lambda rt, ids: ["latecomer"])  # a link appeared meanwhile
        return run

    monkeypatch.setattr(switch, "_preflight", preflight)
    rec = go(env)
    assert rec.status == "failed" and "a link changed since the switch was planned" in rec.error
    assert installed(env.rt, "olddesk") and not installed(env.rt, "newdesk")
    assert row(env.rt) is None and actions(env.rt) == []  # no switch row and no switch activity row was written
    assert not (env.cfg / "Newdesk").exists() and env.snaps == []  # nothing was changed or snapshotted


@pytest.mark.parametrize("how", ["raises", "error_link"])
def test_a_failed_relink_degrades_the_switch_and_it_still_parks(env, monkeypatch, how):
    def relink(ctx, app_id, **kw):
        if how == "raises":
            raise reconcile.RelinkFailed("links broke")
        bad = reconcile.LinkResult(1, "x", "y", "cap", "auto", "error", 0, "boom")  # how == "error_link"
        return SimpleNamespace(results=[bad])

    monkeypatch.setattr(reconcile, "on_app_installed", relink)
    rec = go(env)
    assert rec.status == "succeeded"
    r = row(env.rt)
    assert r.state == "parked"
    assert r.report["degraded"] is True and "newdesk" in r.report["degraded_apps"]


def test_a_peer_outside_the_held_locks_is_not_relinked_and_degrades_the_switch(env, monkeypatch):
    real = reconcile.desired_links
    # a link of `to` that only exists once it is installed: its peer was not in the lock set taken up front
    monkeypatch.setattr(reconcile, "desired_links",
                        lambda rt, *a, **k: [*real(rt, *a, **k), ("newdesk", "cap:x", "zpeer")])
    called = []
    monkeypatch.setattr(reconcile, "on_app_installed", lambda ctx, app_id, **kw: called.append(app_id))
    rec = go(env)
    assert rec.status == "succeeded", rec.error
    assert "newdesk" not in called  # its peer's lock is not held: nothing ran, nothing was taken out of order
    r = row(env.rt)
    assert r.state == "parked" and installed(env.rt, "newdesk") and not installed(env.rt, "olddesk")
    assert r.report["degraded"] is True and r.report["degraded_apps"] == ["newdesk"]
    assert any("relink newdesk" in w and "app:zpeer is not held" in w for w in r.report["warnings"])


def test_peers_of_reads_the_stored_link_rows_both_ways(env):
    rt = env.rt
    assert reconcile.peers_of(rt, ["olddesk"]) == []
    with rt.db.transaction() as conn:
        for cons, prov in (("olddesk", "zprov"), ("zcons", "olddesk"), ("other", "another")):
            conn.execute("INSERT INTO links(consumer, provider, capability) VALUES (?, ?, 'cap:x')", (cons, prov))
    assert reconcile.peers_of(rt, ["olddesk"]) == ["zcons", "zprov"]
    assert reconcile.peers_of(rt, ["olddesk", "zprov"]) == ["zcons"]  # the ids asked for are never their own peers
    assert reconcile.peers_of(rt, []) == []
    names = switch._locks(params(rt), rt)  # the stored rows (not a patch) widen the switch's lock set
    assert {"app:olddesk", "app:newdesk", "app:zcons", "app:zprov"} <= set(names) and "app:other" not in names
