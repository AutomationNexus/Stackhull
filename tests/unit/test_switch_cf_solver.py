"""The cf-solver switch (FlareSolverr <-> Byparr): bundled recipes, preview, job relink, rollback relink."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve
from _switch_helpers import install_solver, running, switch_catalog
from test_switch_job import SNAP

from stackhull.apps import switch as groups
from stackhull.apps.registry import Registry
from stackhull.backups import run as backup_run
from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records, redeploy, switch, switch_preview, switch_state, transfer
from stackhull.lifecycle.install import install_app
from stackhull.links import reconcile

GROUP = {"group": "cf-solver", "exclusive": False}
CONFIG = [{"kind": "config", "target": "/config"}]


def installed(rt, app_id):
    rec = records.get_app(rt.db, app_id)
    return bool(rec and rec.installed)


# -- the bundled recipes ------------------------------------------------------------------------------------


def test_the_bundled_recipes_are_symmetric_and_carry_nothing(bundled):
    by, fl = bundled.registry.get("byparr").switch, bundled.registry.get("flaresolverr").switch
    assert (by.group, by.exclusive, fl.group, fl.exclusive) == ("cf-solver", False, "cf-solver", False)
    assert list(by.from_) == ["flaresolverr"] and list(fl.from_) == ["byparr"]
    for recipe in (*by.from_.values(), *fl.from_.values()):
        assert not recipe.files and not recipe.carries and not recipe.drops
    assert groups.GROUPS["cf-solver"].name is None  # no group DNS name


def test_the_preview_carries_no_files_and_shows_the_prowlarr_relink(bundled, tmp_path, monkeypatch):
    box = switch_catalog(bundled, tmp_path, monkeypatch)
    root = tmp_path / "catalog" / "byparr" / "app.yml"
    root.write_text(root.read_text(encoding="utf-8").replace(
        " from: { flaresolverr: { carries: [solver settings], drops: [browser sessions] } }",
        " from: { flaresolverr: {} }"), encoding="utf-8")
    bundled.registry = Registry.load(tmp_path / "catalog")
    install_solver(bundled)
    running(box, "flaresolverr")
    p = switch_preview.build(bundled, "flaresolverr", "byparr").as_dict()
    assert p["files"] == [] and p["carries"] == [] and p["drops"] == []
    assert p["relinks"] == [{"consumer": "prowlarr", "capability": "cf-solver", "to_provides": True}]
    assert p["warnings"] == []


# -- the job on fixture apps wired like the real pair ------------------------------------------------------


@pytest.fixture
def server():
    srv, port = serve()
    yield port
    srv.shutdown()


@pytest.fixture
def env(life, server, tmp_path, monkeypatch):
    """``flaresolverr`` installed; ``byparr`` takes over from it with no files carried."""
    rt = life.build(flaresolverr={"port": server, "switch": {**GROUP, "from": {"byparr": {}}}, "mounts": CONFIG},
                    byparr={"port": server, "switch": {**GROUP, "from": {"flaresolverr": {}}}, "mounts": CONFIG})
    rt.registry = Registry.load(tmp_path / "apps")
    cfg = tmp_path / "config"
    rt.settings = rt.settings.model_copy(
        update={"paths": rt.settings.paths.model_copy(update={"config_root": str(cfg)})})

    def dirs(managed, *a, **k):
        for d in managed:
            Path(d).mkdir(parents=True, exist_ok=True)
        return []

    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", dirs)
    monkeypatch.setattr(transfer, "_chown", lambda *a: None)
    monkeypatch.setattr(transfer, "_check_owner", lambda *a: None)
    box = SimpleNamespace(rt=rt, cfg=cfg, snaps=[], relinked=[], runner=JobRunner(rt))
    monkeypatch.setattr(backup_run, "snapshot_app", lambda ctx, app_id, *, label, pinned, actor="operator":
                        box.snaps.append(app_id) or SNAP)
    monkeypatch.setattr(backup_run, "space_need", lambda rt, apps, with_manager, free=None: (tmp_path, 1, 10))
    monkeypatch.setattr(switch, "emit", lambda event, **f: None)
    install_app(StubCtx(rt), "flaresolverr")
    (cfg / "Flaresolverr" / "settings.json").write_text("{}", encoding="utf-8")  # the retained dir is not empty
    monkeypatch.setattr(reconcile, "on_app_installed", lambda ctx, app_id, **kw: box.relinked.append(app_id))
    return box


def go(env, frm, to, **kw):
    p = {"from": frm, "to": to, "keep_days": 7,
         "preview_hash": switch.preview_hash(env.rt, frm, to), **kw}  # fmt: skip
    return env.runner.run_inline(switch.KIND, p, actor="operator")


def test_the_job_parks_flaresolverr_and_relinks_to_byparr(env):
    rec = go(env, "flaresolverr", "byparr")
    assert rec.status == "succeeded", rec.error
    assert installed(env.rt, "byparr") and not installed(env.rt, "flaresolverr")
    assert "byparr" in env.relinked
    r = switch_state.list_(env.rt.db)[0]
    assert (r.state, r.group_id) == ("parked", "cf-solver")
    assert not r.report.get("carried")


def test_rollback_relinks_back_to_flaresolverr(env):
    assert go(env, "flaresolverr", "byparr").status == "succeeded"
    env.relinked.clear()
    sid = switch_state.list_(env.rt.db)[0].id
    rec = env.runner.run_inline(switch.ROLLBACK_KIND, {"switch_id": sid}, actor="operator")
    assert rec.status == "succeeded", rec.error
    assert installed(env.rt, "flaresolverr") and not installed(env.rt, "byparr")
    assert "flaresolverr" in env.relinked
    assert switch_state.list_(env.rt.db)[0].state == "rolled_back"


def test_a_manual_dual_install_stays_allowed(env):
    install_app(StubCtx(env.rt), "byparr")
    assert installed(env.rt, "flaresolverr") and installed(env.rt, "byparr")
    assert switch_state.active_for_group(env.rt.db, "cf-solver") is None  # not exclusive: nothing is held
