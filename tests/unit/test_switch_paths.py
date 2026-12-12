"""Switch recipe paths resolve through the config mounts, on the real bundled manifests.

A recipe path is relative to the app root ``<config_root>/<Name>`` (the validator's rule); the container reads it
through the config mount whose subpath is its longest prefix. Nothing here patches the resolver.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx

from stackhull.apps import switch as groups
from stackhull.apps.registry import Registry
from stackhull.backups import run as backup_run
from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records, redeploy, switch, switch_paths, switch_state, transfer
from stackhull.lifecycle.install import install_app

BUNDLED = Path(groups.__file__).resolve().parent
REG = Registry.load()
ROOT = "/srv/example/config"
KEY, PUB = b"SYNTHETIC-PRIVATE-KEY", b"SYNTHETIC-PUBLIC-KEY"
SNAP = "20261122T000000Z-switch"
DESKS = ("betterdesk", "cortendesk", "rustdesk")
# where each desk server reads its key pair, in its container (the -key-file / the image's working dir)
READS = {"betterdesk": "/opt/rustdesk/id_ed25519", "cortendesk": "/data/rustdesk/id_ed25519",
         "rustdesk": "/root/id_ed25519"}  # fmt: skip
# where each desk keeps it, relative to its app root (the src of every recipe out of it)
KEEPS = {"betterdesk": "server/id_ed25519", "cortendesk": "rustdesk/id_ed25519", "rustdesk": "server/id_ed25519"}
# a file of each desk the switch never carries (a console / peer database)
OTHER = {"betterdesk": "console/db.sqlite3", "cortendesk": "cortendesk.db", "rustdesk": "server/db_v2.sqlite3"}


def switchable():
    return [m for m in REG.all() if m.switch is not None]


def tree(root: Path) -> dict[str, str]:
    out = {}
    for dirpath, _, names in os.walk(root):
        for n in names:
            p = Path(dirpath) / n
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# -- the resolver on the real manifests ---------------------------------------------------------------------


@pytest.mark.parametrize(("app_id", "rel", "host", "target"), [
    ("betterdesk", "server/id_ed25519", "BetterDesk/server/id_ed25519", "/opt/rustdesk/id_ed25519"),
    ("betterdesk", "console/db.sqlite3", "BetterDesk/console/db.sqlite3", "/app/data/db.sqlite3"),
    ("rustdesk", "server/id_ed25519", "RustDeskServer/server/id_ed25519", "/root/id_ed25519"),
    ("cortendesk", "rustdesk/id_ed25519", "CortenDesk/rustdesk/id_ed25519", "/data/rustdesk/id_ed25519"),
])  # fmt: skip
def test_a_recipe_path_maps_to_the_mount_the_app_reads(app_id, rel, host, target):
    r = switch_paths.resolve_in(REG.get(app_id), ROOT, {}, rel)
    assert r.path == Path(ROOT) / host and r.target == target
    assert (r.base, r.tail) == (Path(ROOT) / host.split("/")[0], rel)  # one pinned root: the app root
    assert r.container == "main" and r.others == ()


def test_the_subpath_is_not_doubled():
    """The old bug: ``<root>/<Name>/<subpath>`` plus ``server/...`` gave ``BetterDesk/server/server/...``."""
    r = switch_paths.resolve_in(REG.get("betterdesk"), ROOT, {}, "server/id_ed25519")
    assert "server/server" not in r.path.as_posix()


def test_betterdesk_reads_its_key_where_the_recipes_put_it():
    m = REG.get("betterdesk")
    cmd = m.sidecars["server"].command
    assert cmd[cmd.index("-key-file") + 1] == READS["betterdesk"]
    for src, recipe in m.switch.from_.items():
        dsts = [f.dst for f in recipe.files]
        assert dsts == ["server/id_ed25519", "server/id_ed25519.pub"], src
        assert all(f.required for f in recipe.files)
        assert switch_paths.resolve_in(m, ROOT, {}, dsts[0]).target == READS["betterdesk"]


def test_a_mount_sources_override_moves_the_host_path_not_the_container_path():
    over = "/srv/example/bd-server"
    opts = {"mount_sources": {"main:/opt/rustdesk": over, "server:/opt/rustdesk": over}}
    r = switch_paths.resolve_in(REG.get("betterdesk"), ROOT, opts, "server/id_ed25519")
    assert (r.path, r.base, r.tail) == (Path(over) / "id_ed25519", Path(over), "id_ed25519")
    assert r.target == READS["betterdesk"] and r.others == ()
    console = switch_paths.resolve_in(REG.get("betterdesk"), ROOT, opts, "console/db.sqlite3")
    assert console.path == Path(ROOT) / "BetterDesk/console/db.sqlite3"  # the other mount is untouched


def test_an_override_on_one_container_only_is_ambiguous():
    opts = {"mount_sources": {"server:/opt/rustdesk": "/srv/example/bd-server"}}
    r = switch_paths.resolve_in(REG.get("betterdesk"), ROOT, opts, "server/id_ed25519")
    assert r.container == "main" and r.others == (Path("/srv/example/bd-server"),)


def test_a_path_no_mount_covers_stays_under_the_app_root():
    r = switch_paths.resolve_in(REG.get("betterdesk"), ROOT, {}, "elsewhere/file")
    assert (r.path, r.container, r.target) == (Path(ROOT) / "BetterDesk/elsewhere/file", None, None)


@pytest.mark.parametrize("to", [m.id for m in switchable() if m.switch.from_])
def test_every_bundled_recipe_resolves_to_a_mounted_path_on_both_sides(to):
    target = REG.get(to)
    for src_id, recipe in target.switch.from_.items():
        source = REG.get(src_id)
        for f in recipe.files:
            s = switch_paths.resolve_in(source, ROOT, {}, f.src)
            d = switch_paths.resolve_in(target, ROOT, {}, f.dst)
            assert s.container is not None, f"{src_id}:{f.src} is in no config mount of {src_id}"
            assert d.container is not None, f"{to}:{f.dst} is in no config mount of {to}"
            for side, r, m in ((src_id, s, source), (to, d, target)):
                assert r.path == switch_paths.app_root_of(m, ROOT) / r.rel, side
                mount = next(mm for k, c in m.all_containers.items() if k == r.container
                             for mm in c.mounts if mm.kind == "config" and switch_paths._covers(mm.subpath, r.rel))
                rest = r.rel[len(mount.subpath) + 1:] if mount.subpath else r.rel
                assert r.target == f"{mount.target.rstrip('/')}/{rest}", side


def test_every_switch_group_switches_in_every_direction():
    members: dict[str, list[str]] = {}
    for m in switchable():
        members.setdefault(m.switch.group, []).append(m.id)
    assert set(members) == set(groups.GROUPS)
    for group, apps in members.items():
        assert len(apps) >= 2, group
        for a, b in itertools.permutations(apps, 2):
            assert a in REG.get(b).switch.from_, f"{group}: no recipe on {b} from {a}"


def test_every_desk_recipe_carries_the_key_where_the_target_reads_it():
    for a, b in itertools.permutations(DESKS, 2):
        files = REG.get(b).switch.from_[a].files
        assert [f.src for f in files] == [KEEPS[a], KEEPS[a] + ".pub"], (a, b)
        assert switch_paths.resolve_in(REG.get(b), ROOT, {}, files[0].dst).target == READS[b], (a, b)


# -- real switch jobs between the bundled desks (FakeDocker) ------------------------------------------------


@pytest.fixture
def desks(life, tmp_path, monkeypatch):
    for app_id in DESKS:
        shutil.copytree(BUNDLED / app_id, tmp_path / "apps" / app_id)
    rt = life.build()
    rt.registry = Registry.load(tmp_path / "apps")
    cfg = tmp_path / "config"
    rt.settings = rt.settings.model_copy(
        update={"paths": rt.settings.paths.model_copy(update={"config_root": str(cfg)})})

    def dirs(managed, *a, **k):
        for d in managed:
            Path(d).mkdir(parents=True, exist_ok=True)
        return []

    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", dirs)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **k: None)  # no real server answers here
    monkeypatch.setattr(transfer, "_chown", lambda *a: None)
    monkeypatch.setattr(transfer, "_check_owner", lambda *a: None)
    monkeypatch.setattr(backup_run, "snapshot_app", lambda ctx, app_id, *, label, pinned, actor="operator": SNAP)
    monkeypatch.setattr(backup_run, "space_need", lambda rt, apps, with_manager, free=None: (tmp_path, 1, 10))
    monkeypatch.setattr(switch, "emit", lambda event, **f: None)
    return SimpleNamespace(rt=rt, cfg=cfg, runner=JobRunner(rt))


def lay_out(env, app_id):
    """Install ``app_id`` and put its key pair and one uncarried database where it really keeps them."""
    install_app(StubCtx(env.rt), app_id)
    root = switch_paths.app_root(env.rt, app_id)
    for rel, data in ((KEEPS[app_id], KEY), (KEEPS[app_id] + ".pub", PUB), (OTHER[app_id], b"not carried")):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    return root


def run(env, kind, params):
    rec = env.runner.run_inline(kind, params, actor="operator")
    return SimpleNamespace(**rec.__dict__, log=Path(env.runner.log_path(rec.id)).read_text(encoding="utf-8"))


def go(env, a, b):
    return run(env, switch.KIND, {"from": a, "to": b, "keep_days": 7,
                                  "preview_hash": switch.preview_hash(env.rt, a, b)})  # fmt: skip


def installed(rt, app_id):
    rec = records.get_app(rt.db, app_id)
    return bool(rec and rec.installed)


@pytest.mark.parametrize(("a", "b"), list(itertools.permutations(DESKS, 2)))
def test_a_switch_lands_the_key_where_the_target_reads_it_and_a_rollback_restores(desks, a, b):
    rt = desks.rt
    src = lay_out(desks, a)
    before = tree(src)
    rec = go(desks, a, b)
    assert rec.status == "succeeded", rec.error
    assert installed(rt, b) and not installed(rt, a)
    dst = switch_paths.app_root(rt, b)
    k = switch_paths.resolve(rt, b, KEEPS[b])
    assert k.target == READS[b] and k.path == dst / KEEPS[b]
    assert k.path.read_bytes() == KEY and (dst / (KEEPS[b] + ".pub")).read_bytes() == PUB
    assert switch_paths.mounted(k, switch_paths.sources(rt, b))
    assert not (dst / OTHER[a]).exists() or OTHER[a] == OTHER[b]  # only the key pair is carried
    assert tree(src) == before  # the source tree is parked untouched
    sw = switch_state.list_(rt.db)[0]
    assert (sw.state, sw.retained_path) == ("parked", str(src))
    assert sw.report["carried"] == [KEEPS[b], KEEPS[b] + ".pub"]
    assert "SYNTHETIC-PRIVATE" not in rec.log

    (dst / "made-on-target.txt").write_text("new", encoding="utf-8")
    back = run(desks, switch.ROLLBACK_KIND, {"switch_id": sw.id})
    assert back.status == "succeeded", back.error
    assert installed(rt, a) and not installed(rt, b)
    assert tree(src) == before  # restored byte for byte
    assert (dst / "made-on-target.txt").exists()  # the target's own data stays parked with it
    assert switch_state.get(rt.db, sw.id).report["to_retained_path"] == str(dst)


def test_finalize_deletes_the_whole_betterdesk_app_root(desks):
    rt = desks.rt
    src = lay_out(desks, "betterdesk")
    assert (src / "server").is_dir() and (src / "console").is_dir()
    assert go(desks, "betterdesk", "cortendesk").status == "succeeded"
    sid = switch_state.list_(rt.db)[0].id
    rec = run(desks, switch.FINALIZE_KIND, {"switch_id": sid, "app": "betterdesk"})
    assert rec.status == "succeeded", rec.error
    assert not src.exists()  # server/ and console/, not only the first config mount's dir
    assert (switch_paths.app_root(rt, "cortendesk") / KEEPS["cortendesk"]).read_bytes() == KEY
    sw = switch_state.get(rt.db, sid)
    assert sw.state == "finalized" and sw.report["finalized"]["kept_mount_sources"] == []


def test_a_one_sided_override_refuses_the_switch(desks):
    rt = desks.rt
    src = lay_out(desks, "betterdesk")
    rec = records.get_app(rt.db, "betterdesk")
    opts = {**rec.options, "mount_sources": {"server:/opt/rustdesk": str(desks.cfg.parent / "elsewhere")}}
    records.upsert_app(rt.db, "betterdesk", options=opts, exposure=rec.exposure, auth_mode=rec.auth_mode)
    before = tree(src)
    out = go(desks, "betterdesk", "cortendesk")
    assert out.status == "failed" and "different host dirs" in out.error
    assert installed(rt, "betterdesk") and not installed(rt, "cortendesk") and tree(src) == before


def test_a_key_in_an_overridden_mount_dir_is_carried_from_there(desks):
    rt = desks.rt
    install_app(StubCtx(rt), "betterdesk")
    moved = desks.cfg.parent / "moved-server"  # an operator mount_sources dir outside the config root
    moved.mkdir()
    (moved / "id_ed25519").write_bytes(KEY)
    (moved / "id_ed25519.pub").write_bytes(PUB)
    rec = records.get_app(rt.db, "betterdesk")
    over = {"main:/opt/rustdesk": str(moved), "server:/opt/rustdesk": str(moved)}
    records.upsert_app(rt.db, "betterdesk", options={**rec.options, "mount_sources": over},
                       exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip
    assert switch_paths.resolve(rt, "betterdesk", "server/id_ed25519").path == moved / "id_ed25519"
    out = go(desks, "betterdesk", "cortendesk")
    assert out.status == "succeeded", out.error
    assert (switch_paths.app_root(rt, "cortendesk") / KEEPS["cortendesk"]).read_bytes() == KEY
    assert (moved / "id_ed25519").read_bytes() == KEY  # the source is parked untouched
    sid = switch_state.list_(rt.db)[0].id
    fin = run(desks, switch.FINALIZE_KIND, {"switch_id": sid, "app": "betterdesk"})
    assert fin.status == "succeeded", fin.error
    assert (moved / "id_ed25519").exists()  # operator-owned: finalize keeps it and says so
    assert switch_state.get(rt.db, sid).report["finalized"]["kept_mount_sources"] == [str(moved)]
    assert "remove it by hand" in fin.log
