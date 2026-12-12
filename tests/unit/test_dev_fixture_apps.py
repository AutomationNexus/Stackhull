"""The dev fixture apps dir."""

from __future__ import annotations

import os
import sys

import pytest
from _api_helpers import make_api
from _lifecycle_helpers import write_app

from stackhull.apps.fixtures import apply_fixtures, check_fixture_apps, load_fixtures, record_loaded
from stackhull.core import activity
from stackhull.core.checks import CheckContext, run_checks

UID = os.getuid() if hasattr(os, "getuid") else 0


def build(tmp_path, ids=("fx",), *, dir_mode=0o755, toml_mode=0o644, hooks=None, extra=None):
    """A ``cs.toml`` and a fixture dir under ``tmp_path``; return ``(config_path, raw, fixture_dir)``."""
    fx = tmp_path / "fixtures"
    fx.mkdir()
    for app_id in ids:
        write_app(fx, app_id)
    if hooks:
        (fx / hooks / "hooks.py").write_text("x = 1\n", encoding="utf-8")
    for p in (extra or ()):
        p(fx)
    fx.chmod(dir_mode)
    toml = tmp_path / "cs.toml"
    toml.write_text(f'[dev]\nfixture_apps_dir = "{fx.as_posix()}"\n', encoding="utf-8")
    toml.chmod(toml_mode)
    return toml, {"dev": {"fixture_apps_dir": str(fx)}}, fx


def load(tmp_path, toml, raw, bundled=("traefik",)):
    return load_fixtures(toml, raw, set(bundled), root_uid=UID, top=tmp_path)


def test_unset_loads_nothing(cli):
    for raw in ({}, {"dev": {}}, {"dev": "x"}):
        state = load_fixtures(None, raw, {"a"})
        assert state.dir is None and state.ids == () and state.problems == () and state.manifests == {}
    api = make_api(cli, apps={"a": {}})
    assert api.rt.fixtures.dir is None
    assert api.rt.registry.source_of("a") == "bundled"
    ids = [r.id for r in run_checks(api.rt.check_context, phase="doctor")]
    assert "dev.fixture_apps" not in ids  # no entry while the key is unset
    assert check_fixture_apps(api.rt.check_context) is None
    record_loaded(api.rt)
    assert [r for r in activity.list_recent(api.rt.db, limit=50) if r.action == "dev.fixture_apps_loaded"] == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
@pytest.mark.linux
def test_set_chain_loads_apps_as_fixtures(cli, tmp_path):
    toml, raw, fx = build(tmp_path, ("fx", "gx"))
    state = load(tmp_path, toml, raw, bundled=("a",))
    assert state.problems == () and state.ids == ("fx", "gx") and state.dir == str(fx)
    api = make_api(cli, apps={"a": {}})
    api.rt.registry, state = apply_fixtures(api.rt.registry, state)
    api.rt.fixtures = state
    assert api.rt.registry.source_of("fx") == "fixture" and api.rt.registry.source_of("a") == "bundled"
    assert api.rt.registry.app_root("fx") == fx and api.rt.registry.app_root("a") is None
    apps = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert apps["fx"]["source"] == "fixture" and apps["a"]["source"] == "bundled"
    doc = {r.id: r for r in run_checks(api.rt.check_context, phase="doctor")}["dev.fixture_apps"]
    assert doc.status == "warn" and str(fx) in doc.summary and "fx" in doc.summary and "gx" in doc.summary
    record_loaded(api.rt)
    rows = [r for r in activity.list_recent(api.rt.db, limit=50) if r.action == "dev.fixture_apps_loaded"]
    assert len(rows) == 1 and rows[0].actor == "system" and rows[0].detail == {"ids": ["fx", "gx"]}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
@pytest.mark.linux
def test_refuses_an_unsafe_entry_inside_the_dir(tmp_path):
    def writable(fx):
        (fx / "fx" / "app.yml").chmod(0o666)

    def linked(fx):
        (fx / "fx" / "files").mkdir()
        (fx / "fx" / "files" / "x.conf").symlink_to(tmp_path / "elsewhere")

    for name, hook, word in (("w", writable, "writable"), ("l", linked, "symlink")):
        t = tmp_path / name
        t.mkdir()
        toml, raw, fx = build(t, ("fx", "gx"), extra=[hook])
        state = load(t, toml, raw)
        assert state.ids == () and state.manifests == {} and len(state.problems) == 1, state
        assert word in state.problems[0] and str(fx / "fx") in state.problems[0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
@pytest.mark.linux
def test_refuses_unsafe_chain_and_hooks(cli, tmp_path):
    # a group-writable fixture dir
    t1 = tmp_path / "a"
    t1.mkdir()
    toml, raw, fx = build(t1, dir_mode=0o775)
    state = load(t1, toml, raw)
    refused = state
    assert state.ids == () and state.manifests == {} and len(state.problems) == 1
    assert str(fx) in state.problems[0] and "writable" in state.problems[0]

    # a symlink in the chain
    t2 = tmp_path / "b"
    t2.mkdir()
    toml, raw, fx = build(t2)
    link = t2 / "link"
    link.symlink_to(fx)
    raw = {"dev": {"fixture_apps_dir": str(link)}}
    state = load_fixtures(toml, raw, {"a"}, root_uid=UID, top=t2)
    assert state.ids == () and "symlink" in state.problems[0] and str(link) in state.problems[0]

    # a group-writable cs.toml
    t3 = tmp_path / "c"
    t3.mkdir()
    toml, raw, fx = build(t3, toml_mode=0o664)
    state = load(t3, toml, raw)
    assert state.ids == () and "writable" in state.problems[0]

    # an owner that is not the expected root
    t4 = tmp_path / "d"
    t4.mkdir()
    toml, raw, fx = build(t4)
    state = load_fixtures(toml, raw, {"a"}, root_uid=UID + 1, top=t4)
    assert state.ids == () and "not owned by root" in state.problems[0]

    # hooks.py and a bundled id refuse that app only
    t5 = tmp_path / "e"
    t5.mkdir()
    toml, raw, fx = build(t5, ("fx", "bad", "traefik"), hooks="bad")
    state = load(t5, toml, raw)
    assert state.ids == ("fx",) and len(state.problems) == 2
    assert any("hooks.py" in p and "bad" in p for p in state.problems)
    assert any("bundled" in p and "traefik" in p for p in state.problems)

    # a refusal shows in the doctor as fail naming the path, and the apps do not load
    api = make_api(cli, apps={"a": {}})
    api.rt.fixtures = refused
    res = check_fixture_apps(CheckContext(api.rt.settings, None, None, 0, None, fixtures=api.rt.fixtures))
    assert res.status == "fail" and "refused" in res.summary


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
@pytest.mark.linux
def test_a_symlinked_manifest_or_wrong_id_is_refused(tmp_path):
    def extras(fx):
        (fx / "wrong").mkdir()
        write_app(fx, "other")
        (fx / "wrong" / "app.yml").write_text((fx / "other" / "app.yml").read_text(encoding="utf-8"), encoding="utf-8")
        (fx / "nomanifest").mkdir()

    toml, raw, fx = build(tmp_path, ("fx",), extra=[extras])
    state = load(tmp_path, toml, raw)
    assert "fx" in state.ids and "wrong" not in state.ids
    assert any("directory name" in p for p in state.problems)
    assert any("nomanifest" in p and "missing" in p for p in state.problems)


def test_the_key_is_not_in_the_settings_model_or_api():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "src" / "stackhull"
    for p in [root / "core" / "settings.py", *(root / "api").rglob("*.py")]:
        assert "fixture_apps_dir" not in p.read_text(encoding="utf-8"), p
