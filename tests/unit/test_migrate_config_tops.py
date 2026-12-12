"""The ownership passes chown each app's config top dir itself, and section 8 counts the same roots."""

from __future__ import annotations

import gzip
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.apps.registry import RegistryError
from stackhull.lifecycle import hookctx
from stackhull.migrate import cutover, dryrun, rollback
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.steps import s07a_ownership as s7a
from stackhull.migrate.steps import s07b_ownership as s7b
from stackhull.storage import ownership

LINUX = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd and lchown")
REAL_APPLY = ownership.apply


def layout(tmp_path):
    """A v1 layout: ``config_root`` holding AdGuard and CrossSeed, ``data_root`` beside it."""
    cfg, data = tmp_path / "home", tmp_path / "data"
    for sub in ("AdGuard/conf", "AdGuard/work", "CrossSeed/config", "CrossSeed/cross-seeds"):
        (cfg / sub).mkdir(parents=True)
    (data / "media").mkdir(parents=True)
    return cfg, data, {"config_root": str(cfg), "data_root": str(data)}


def app_entry(aid, mounts, sources=None):
    return {"app_id": aid, "config_mounts": mounts, "mount_sources": sources or {}, "sidecars": []}


class Registry:
    """``get`` answers a manifest whose main runs as ``runs_as``; an unknown id raises ``RegistryError``."""

    def __init__(self, **runs_as):
        self.runs_as = runs_as

    def get(self, aid):
        if aid not in self.runs_as:
            raise RegistryError(aid)
        return SimpleNamespace(containers=SimpleNamespace(main=SimpleNamespace(runs_as=self.runs_as[aid])))


class Ctx:
    def check_cancel(self):
        return None

    def log(self, _text):
        return None


def fake_env(tmp_path, settings, apps=(), registry=None, states=None):
    led = Ledger.create(tmp_path / "state", "rid")
    for aid, st in (states or {}).items():
        led.data["apps"][aid] = {"state": st}
    plan = {"settings": settings, "apps": list(apps)}
    rt = SimpleNamespace(registry=registry or Registry())
    return SimpleNamespace(plan=plan, ledger=led, ctx=Ctx(), rt=rt)


def record_apply(monkeypatch):
    calls = []

    def apply(roots, uid, gid, *, include_root=False, walk=True, **_kw):
        calls.append((str(roots[0]), include_root, walk))
        return ownership.ApplyReport(roots=[str(roots[0])])

    monkeypatch.setattr(ownership, "apply", apply)
    return calls


# ---------------------------------------------------------------- the shared helper


def test_pass_roots_adds_each_config_top_once(tmp_path):
    cfg, _data, settings = layout(tmp_path)
    entries = [app_entry("crossseed", {"main:/config": str(cfg / "CrossSeed" / "config"),
                                       "main:/cross-seeds": str(cfg / "CrossSeed" / "cross-seeds")})]  # fmt: skip
    trees, tops = dryrun.pass_roots(entries, settings)
    assert trees == sorted([str(cfg / "CrossSeed" / "config"), str(cfg / "CrossSeed" / "cross-seeds")])
    assert tops == [os.path.realpath(cfg / "CrossSeed")]


def test_pass_roots_never_tops_the_operator_dirs_or_a_tree(tmp_path):
    cfg, data, settings = layout(tmp_path)
    nested = cfg / "datadir"
    (nested / "torrents").mkdir(parents=True)
    settings = {**settings, "data_root": str(nested)}
    entries = [app_entry("snappy", {"main:/var/lib": str(cfg / "AdGuard"), "x:/t": str(nested / "torrents"),
                                    "y:/root": str(cfg)}, {"main:/ext": str(data / "media")})]  # fmt: skip
    trees, tops = dryrun.pass_roots(entries, settings)
    assert str(data / "media") in trees  # a mount_sources path is a tree, never a top
    assert tops == []  # AdGuard is a tree itself, datadir is data_root, cfg is config_root


def test_pass_roots_has_no_top_for_an_image_default_app(tmp_path):
    cfg, _data, settings = layout(tmp_path)
    entries = [app_entry("adguard", {"main:/opt/adguardhome/conf": str(cfg / "AdGuard" / "conf")})]
    assert dryrun.pass_roots(entries, settings, owned=False) == ([str(cfg / "AdGuard" / "conf")], [])


def test_pass_roots_of_follows_the_main_runs_as(tmp_path):
    cfg, _data, settings = layout(tmp_path)
    reg = Registry(adguard="image", crossseed="uid")
    env = fake_env(tmp_path, settings, registry=reg)
    ag = app_entry("adguard", {"main:/c": str(cfg / "AdGuard" / "conf")})
    cs = app_entry("crossseed", {"main:/config": str(cfg / "CrossSeed" / "config")})
    assert cutover.pass_roots_of(env, ag)[1] == []
    assert cutover.pass_roots_of(env, cs)[1] == [os.path.realpath(cfg / "CrossSeed")]
    assert cutover.roots_of(cs) == [str(cfg / "CrossSeed" / "config")]  # the trees alone, as before


# ---------------------------------------------------------------- the passes


def test_run_pass_chowns_a_top_itself_only(tmp_path, monkeypatch):
    cfg, data, settings = layout(tmp_path)
    calls = record_apply(monkeypatch)
    env = fake_env(tmp_path, settings)
    s7a.run_pass(env, "crossseed:7a", [cfg / "CrossSeed" / "config"], [cfg / "CrossSeed", tmp_path / "gone"])
    assert calls == [(str(cfg / "CrossSeed" / "config"), True, True), (str(cfg / "CrossSeed"), True, False)]
    assert env.ledger.data["ownership"]["crossseed:7a"]["roots"] == 2
    calls.clear()
    s7a.run_pass(env, "7b", [data], [cfg])  # an operator dir never has its own owner changed
    assert calls == [(str(data), False, True), (str(cfg), False, False)]


def test_both_cutover_passes_and_7b_get_the_tops(tmp_path, monkeypatch):
    cfg, _data, settings = layout(tmp_path)
    cs = app_entry("crossseed", {"main:/config": str(cfg / "CrossSeed" / "config")})
    ag = app_entry("adguard", {"main:/c": str(cfg / "AdGuard" / "conf")})
    env = fake_env(tmp_path, settings, [cs, ag], Registry(adguard="image", crossseed="uid"),
                   {"crossseed": "configured", "adguard": "configured"})  # fmt: skip
    seen = []
    monkeypatch.setattr(s7b, "run_pass", lambda e, label, roots, tops=(): seen.append((label, list(roots), list(tops))))
    s7b.do(env)
    assert seen == [("7b", [settings["data_root"], str(cfg / "CrossSeed" / "config"), str(cfg / "AdGuard" / "conf")],
                     [os.path.realpath(cfg / "CrossSeed")])]  # fmt: skip
    src = Path(cutover.__file__).read_text("utf-8")
    assert src.count("run_pass(env, f\"{aid}:7a\", *pass_roots_of(env, app))") == 1
    assert src.count("run_pass(env, f\"{aid}:topup\", *pass_roots_of(env, app))") == 1


# ---------------------------------------------------------------- section 8


def scan_ctx(tmp_path, monkeypatch, settings, rows, manifests=None):
    """A bare ``_Ctx`` with ``rows`` and a capturing ``owner_scan``."""
    ctx = object.__new__(dryrun._Ctx)
    ctx.rows, ctx.probes = rows, dryrun.Probes()
    ctx._cache = {f"mount_sources:{r['name']}": (({}, []), None) for r in rows}  # none proposed
    ctx.config_root, ctx.data_root = settings["config_root"], Path(settings["data_root"])
    manifests = manifests or {}
    ctx.manifest = lambda aid: manifests.get(aid)
    items = []
    monkeypatch.setattr(dryrun, "owner_scan", lambda roots, probes: items.extend(roots) or [])
    return ctx, items


def row(app, name, *sources, kind="app"):
    return {"name": name, "kind": kind, "app": app, "state": "running", "image": "x",
            "info": {"Mounts": [{"Type": "bind", "Source": s, "Destination": f"/m{i}"} for i, s in enumerate(sources)]}}


def test_section_8_scans_what_the_passes_chown(tmp_path, monkeypatch):
    cfg, data, settings = layout(tmp_path)
    (cfg / "CrossSeed" / "notmounted").mkdir()
    rows = [row("adguard", "AdGuard", str(cfg / "AdGuard" / "conf"), str(cfg / "AdGuard" / "work")),
            row("crossseed", "CrossSeed", str(cfg / "CrossSeed" / "config"), str(cfg / "CrossSeed" / "cross-seeds"))]
    image = SimpleNamespace(containers=SimpleNamespace(main=SimpleNamespace(runs_as="image", mounts=[])))
    ctx, items = scan_ctx(tmp_path, monkeypatch, settings, rows, {"adguard": image})
    ctx.owners()
    got = {str(i[1]): (i[0], i[2]) for i in items}
    assert got[os.path.realpath(data)] == ("data", False)
    cs_top = os.path.realpath(cfg / "CrossSeed")
    cs = dryrun.pass_roots([{"config_mounts": {"a": str(cfg / "CrossSeed" / "config"), "b": str(cfg / "CrossSeed" / "cross-seeds")}}], settings)
    assert got[cs_top] == ("crossseed", [(cs_top, True, False), *((t, True, True) for t in sorted(cs[0]))])
    ag_top = os.path.realpath(cfg / "AdGuard")
    assert got[ag_top][1] == [(str(cfg / "AdGuard" / "conf"), True, True), (str(cfg / "AdGuard" / "work"), True, True)]  # no top


def test_section_8_drops_a_tree_nested_in_another(tmp_path, monkeypatch):
    cfg, _data, settings = layout(tmp_path)
    (cfg / "CrossSeed" / "config" / "inner").mkdir()
    rows = [row("crossseed", "CrossSeed", str(cfg / "CrossSeed" / "config"), str(cfg / "CrossSeed" / "config" / "inner"))]
    ctx, items = scan_ctx(tmp_path, monkeypatch, settings, rows)
    ctx.owners()
    parts = next(i[2] for i in items if i[0] == "crossseed")
    assert [p for p, _, w in parts if w] == [str(cfg / "CrossSeed" / "config")]


# ---------------------------------------------------------------- the hook render keeps ``secret``


def test_render_passes_secret_to_write_not_the_template(monkeypatch):
    files = object.__new__(hookctx.Files)
    seen = {}
    files._c = SimpleNamespace(live=lambda: None, app=SimpleNamespace(id="crossseed"))
    files._templates, files._tctx = {"config.js": "{{ secret | default('unset') }}"}, {}
    monkeypatch.setattr(files, "write", lambda root, rel, text, **kw: seen.update(text=text, **kw) or True, raising=False)
    files.render("config", "config.js", "config.js.j2", secret=True)
    assert seen["secret"] is True and seen["text"] == "unset"


# ---------------------------------------------------------------- real walks (Linux)


@pytest.fixture
def chowns(monkeypatch):
    """Record ``os.chown`` (tests are not root); the walk itself is real."""
    monkeypatch.setattr(ownership, "apply", REAL_APPLY)
    out = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid, *, dir_fd=None, follow_symlinks=True: out.append((path, dir_fd)))
    return out


def change_list(led):
    with gzip.open(led.run_dir / s7a.CHANGE_LIST, "rt", encoding="utf-8") as fh:
        return [json.loads(x) for x in fh]


@LINUX
def test_a_top_is_chowned_itself_and_listed_for_the_revert(tmp_path, chowns):
    cfg, _data, settings = layout(tmp_path)
    (cfg / "CrossSeed" / "sibling.txt").write_text("x", encoding="utf-8")
    env = fake_env(tmp_path, settings)
    trees, tops = dryrun.pass_roots([{"config_mounts": {"m": str(cfg / "CrossSeed" / "config")}}], settings)
    s7a.run_pass(env, "crossseed:7a", trees, tops)
    top = os.path.realpath(cfg / "CrossSeed")
    assert (top, None) in chowns and not any(p == "sibling.txt" for p, _ in chowns)
    rows = change_list(env.ledger)
    st = os.lstat(top)
    assert {"root": top, "path": ".", "uid": st.st_uid, "gid": st.st_gid} in rows
    # the rollback leaves 911:911 in place and points at this list for an exact manual revert
    out = rollback.summary(env.ledger)
    assert out["ownership"]["crossseed:7a"]["changed"] == 2 and out["ownership_list"].endswith(s7a.CHANGE_LIST)
    revert = {os.path.normpath(os.path.join(r["root"], r["path"])): (r["uid"], r["gid"]) for r in rows}
    assert revert[top] == (st.st_uid, st.st_gid)
    sub = os.lstat(cfg / "CrossSeed" / "config")
    assert revert[str(cfg / "CrossSeed" / "config")] == (sub.st_uid, sub.st_gid)


@LINUX
def test_section_8_counts_equal_what_the_pass_changes(tmp_path, chowns):
    cfg, _data, settings = layout(tmp_path)
    (cfg / "CrossSeed" / "sibling.txt").write_text("x", encoding="utf-8")
    (cfg / "CrossSeed" / "config" / "config.js").write_text("x", encoding="utf-8")
    trees, tops = dryrun.pass_roots([{"config_mounts": {"m": str(cfg / "CrossSeed" / "config")}}], settings)
    top = os.path.realpath(cfg / "CrossSeed")
    counted = dryrun.owner_scan([("crossseed", Path(top), [(top, True, False), *((t, True, True) for t in trees)])], dryrun.Probes())
    env = fake_env(tmp_path, settings)
    s7a.run_pass(env, "crossseed:7a", trees, tops)
    assert counted[0]["wrong"] == env.ledger.data["ownership"]["crossseed:7a"]["changed"] == 3
