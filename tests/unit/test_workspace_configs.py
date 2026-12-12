"""Code-server can mount the config root behind the ``workspace_configs`` option."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest
import yaml
from _cutover_helpers import build_world
from test_manifest import main_with, make
from test_migrate_dryrun import go, section
from v1_fixture import add_app, build_v1

from stackhull.apps.manifest import load_manifest
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle import install, options, records
from stackhull.migrate import cutover, rollback
from stackhull.render.traefik import AppEdge, render_edge
from stackhull.render.compose import RenderContext, RenderError, config_root_problems, render_app

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
TARGET = "/home/workspace/configs"


def render(options: dict | None = None, state: str = "/var/lib/stackhull", **paths):
    m = load_manifest(BUNDLED / "code-server" / "app.yml")
    settings = Settings.model_validate({"network": NETWORK, "paths": paths})
    ctx = RenderContext(
        settings=settings, state=StatePaths(PurePosixPath(state)),  # type: ignore[arg-type]
        digests={"main": DIGEST}, rev=1, options=options or {},
    )  # fmt: skip
    return render_app(m, ctx, {})


def binds(res):
    vols = yaml.safe_load(res.compose_yaml)["services"]["code-server"]["volumes"]
    return {v["target"]: v for v in vols}


def test_option_off_adds_no_mount():
    assert TARGET not in binds(render())
    assert TARGET not in binds(render({"workspace_configs": False}))


def test_option_on_binds_the_config_root_read_write():
    res = render({"workspace_configs": True}, config_root="/srv/cs/config")
    b = binds(res)[TARGET]
    assert b["source"] == "/srv/cs/config" and b["read_only"] is False
    assert "/srv/cs/config/Code-Server/workspace/configs" in res.managed_config_dirs  # a StackHull-owned mountpoint stub


@pytest.mark.parametrize("state", ["/srv/cs/config/state", "/srv/cs/config"])
def test_a_state_root_inside_the_config_root_is_refused(state):
    with pytest.raises(RenderError, match="workspace_configs refused"):
        render({"workspace_configs": True}, state=state, config_root="/srv/cs/config")


def test_a_config_root_of_slash_is_refused():
    with pytest.raises(RenderError, match="workspace_configs refused"):
        render({"workspace_configs": True}, config_root="/")


def test_the_install_and_secrets_dirs_are_checked():
    got = config_root_problems(state_root="/var/lib/cs", install_root="/opt/stackhull",
                               secrets_dir="/srv/cfg/secrets", config_root="/srv/cfg")  # fmt: skip
    assert len(got) == 1 and "secrets dir" in got[0]
    assert config_root_problems(state_root="/var/lib/cs", install_root="/opt/stackhull",
                                secrets_dir="/var/lib/cs/secrets", config_root="/opt") == [
        "the install root /opt/stackhull is inside config_root"]  # fmt: skip
    assert config_root_problems(state_root="/var/lib/cs", install_root="/opt/cs", secrets_dir="/var/lib/cs/secrets",
                                config_root="/srv/cfg") == []  # fmt: skip


def test_the_allowlist_refuses_any_other_app(tmp_path):
    data = make(id="demo", containers=main_with(mounts=[{"kind": "config_root", "target": "/cfg"}]))
    d = tmp_path / "demo"
    d.mkdir()
    (d / "app.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(RegistryError, match="config_root is not allowed"):
        Registry.load(tmp_path)


def test_only_code_server_declares_a_config_root_mount():
    found = {(m.id, k) for m in Registry.load().all() for k, c in m.all_containers.items()
             if any(mo.kind == "config_root" for mo in c.mounts)}  # fmt: skip
    assert found == {("code-server", "main")}


# -- migration (scope 3)


def entry(rep, app):
    return next(a for a in rep.plan.apps if a["app_id"] == app)


@pytest.mark.parametrize("up", [0, 1])
def test_a_v1_workspace_covering_the_configs_enables_the_option(tmp_path, up):
    fx = build_v1(tmp_path)
    src = PurePosixPath(fx.config_root.as_posix())
    src = src.parent if up else src
    add_app(fx, "Code-Server", mounts=((src, "/home/workspace"),))
    rep = go(fx, tmp_path)
    assert entry(rep, "code-server")["workspace_configs"] is True
    assert any("workspace_configs will be enabled" in ln and "v1 install dir is not mounted" in ln
               for ln in section(rep, 3).lines)  # fmt: skip


def test_a_v1_workspace_elsewhere_leaves_the_option_unset(tmp_path):
    fx = build_v1(tmp_path)
    add_app(fx, "Code-Server", mounts=((PurePosixPath("/srv/projects"), "/home/workspace"),))
    rep = go(fx, tmp_path)
    assert "workspace_configs" not in entry(rep, "code-server")
    assert not any("workspace_configs" in ln for ln in section(rep, 3).lines)


def test_the_install_dir_workspace_stays_refused_and_enables_the_option(tmp_path):
    fx = build_v1(tmp_path)
    root = PurePosixPath(fx.config_root.as_posix()).parent
    fx.state["site"]["paths"]["install_root"] = str(root)
    fx.rewrite_state()
    add_app(fx, "Code-Server", mounts=((root, "/home/workspace"),))
    rep = go(fx, tmp_path)
    got = entry(rep, "code-server")
    assert got["mount_sources"] == {} and got["mount_sources_refused"][0]["key"] == "main:/home/workspace"
    assert got["workspace_configs"] is True


def test_apply_sets_the_option_only_when_planned(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    m = load_manifest(BUNDLED / "code-server" / "app.yml")
    cutover.write_options(x.env, {**x.app, "app_id": m.id, "workspace_configs": True}, m)
    assert records.get_app(x.rt.db, m.id).options["workspace_configs"] is True
    cutover.write_options(x.env, {**x.app, "app_id": m.id}, m)  # a re-run without the plan flag clears it
    assert "workspace_configs" not in records.get_app(x.rt.db, m.id).options


# -- review fixes: guard hardening, migration guard, rollback, re-auth, doctor, PUT


def test_the_data_root_a_relative_install_root_and_a_symlinked_state_dir_are_refused(tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    base = {"install_root": "/opt/cs", "config_root": cfg.as_posix()}
    got = config_root_problems(state_root="/var/lib/cs", secrets_dir="/var/lib/cs/secrets",
                               data_root=(cfg / "data").as_posix(), **base)  # fmt: skip
    assert got == [f"the data root {(cfg / 'data').as_posix()} is inside config_root"]
    got = config_root_problems(state_root="/var/lib/cs", secrets_dir="/var/lib/cs/secrets",
                               **{**base, "install_root": "opt/cs"})  # fmt: skip
    assert got == ["the install root opt/cs is not an absolute path"]
    real = cfg / "state"
    real.mkdir()
    link = tmp_path / "state-link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    got = config_root_problems(state_root=link.as_posix(), secrets_dir=(link / "secrets").as_posix(), **base)
    assert any("the state root" in g for g in got)


def put_rt(config_root, state):
    paths = SimpleNamespace(config_root=config_root, data_root="/srv/data")
    return SimpleNamespace(paths=SimpleNamespace(root=state), settings=SimpleNamespace(paths=paths))


def validate_wc(rt, value):
    errs = {}
    options._validate_workspace_configs(
        rt, load_manifest(BUNDLED / "code-server" / "app.yml"), value,
        lambda path, msg: errs.setdefault(path, []).append(msg),
    )  # fmt: skip
    return errs


def test_the_put_guard_refuses_unsafe_roots_and_non_booleans():
    ok = put_rt("/srv/cs/config", Path("/var/lib/cs"))
    assert validate_wc(ok, True) == {} and validate_wc(ok, False) == {}
    bad = validate_wc(put_rt("/srv/cs/config", Path("/srv/cs/config/state")), True)
    assert "the state root" in bad["workspace_configs"][0]
    assert validate_wc(put_rt("/", Path("/var/lib/cs")), True)["workspace_configs"] == ["refused: config_root is /"]
    for junk in ("true", 1, None, {}):
        assert validate_wc(ok, junk) == {"workspace_configs": ["must be true or false"]}


def test_turning_the_option_on_needs_recent_reauth(monkeypatch):
    monkeypatch.setattr(options.records, "get_app", lambda _db, _id: SimpleNamespace(options={}))
    m = SimpleNamespace(id="code-server")
    assert options.needs_reauth(SimpleNamespace(db=None), m, {"workspace_configs": True}) is True
    assert options.needs_reauth(SimpleNamespace(db=None), m, {"workspace_configs": False}) is False
    monkeypatch.setattr(options.records, "get_app", lambda _db, _id: SimpleNamespace(options={"workspace_configs": True}))
    assert options.needs_reauth(SimpleNamespace(db=None), m, {"workspace_configs": True}) is False  # already on: nothing new


def test_the_doctor_check_warns_only_when_the_option_is_on_and_unsafe(monkeypatch):
    from stackhull.core.checks import CheckContext
    from stackhull.lifecycle import workspace_check as wc

    def ctx(root):
        paths = SimpleNamespace(config_root="/srv/cs/config", data_root="/srv/data")
        return CheckContext(settings=SimpleNamespace(paths=paths), docker=None, paths=SimpleNamespace(root=Path(root)),
                            listen_port=0, host=None, db=object())  # fmt: skip

    def app(opts):
        monkeypatch.setattr(wc.records, "get_app", lambda _db, _id: SimpleNamespace(options=opts))

    app({})
    assert wc.check_workspace_configs(ctx("/var/lib/cs")) is None
    app({"workspace_configs": True})
    assert wc.check_workspace_configs(ctx("/var/lib/cs")).status == "ok"
    res = wc.check_workspace_configs(ctx("/srv/cs/config/state"))
    assert res.status == "warn" and "state root" in res.summary


def test_a_v1_compose_dir_inside_config_root_keeps_the_option_off(tmp_path):
    fx = build_v1(tmp_path)
    src = PurePosixPath(fx.config_root.as_posix()).parent
    add_app(fx, "Code-Server", mounts=((src, "/home/workspace"),), workdir=fx.config_root / "v1-code-server")
    rep = go(fx, tmp_path)
    assert "workspace_configs" not in entry(rep, "code-server")
    assert any("code-server: workspace_configs not enabled: the v1 compose dir" in w
               and "is inside config_root; move it or enable the option later" in w
               for w in section(rep, 3).warnings)  # fmt: skip
    assert not any("will be enabled" in ln for ln in section(rep, 3).lines)


def test_the_install_dir_sentence_is_kept_when_an_install_dir_is_known(tmp_path):
    fx = build_v1(tmp_path)
    src = PurePosixPath(fx.config_root.as_posix()).parent
    add_app(fx, "Code-Server", mounts=((src, "/home/workspace"),))
    lines = [ln for ln in section(go(fx, tmp_path), 3).lines if "will be enabled" in ln]
    assert lines and "the v1 install dir is not mounted" in lines[0]  # its compose dir under install/ is known


def test_apply_does_not_enable_the_option_when_a_v1_dir_is_inside_config_root(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    m = load_manifest(BUNDLED / "code-server" / "app.yml")
    root = x.rt.settings.paths.config_root
    x.env.plan["apps"] = [{"compose_working_dir": f"{root}/v1-compose"}]
    cutover.write_options(x.env, {**x.app, "app_id": m.id, "workspace_configs": True}, m)
    assert "workspace_configs" not in records.get_app(x.rt.db, m.id).options


def test_rollback_strips_the_option_from_the_kept_record(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    m = load_manifest(BUNDLED / "code-server" / "app.yml")
    cutover.write_options(x.env, {**x.app, "app_id": m.id, "workspace_configs": True}, m)
    assert records.get_app(x.rt.db, m.id).options["workspace_configs"] is True
    rollback._forget(x.rt, m.id)
    rec = records.get_app(x.rt.db, m.id)
    assert rec is not None and not rec.installed and "workspace_configs" not in rec.options


def test_a_failure_before_the_cutover_strips_the_option(life, tmp_path, monkeypatch):
    from stackhull.migrate.apply import StepError

    x = build_world(life, tmp_path, monkeypatch, hooks=True, fail=("adopt",))

    def seed(env, app, m):
        records.upsert_app(env.rt.db, app["app_id"], options={"workspace_configs": True},
                           exposure=m.exposure.default, auth_mode=m.auth.default)  # fmt: skip

    monkeypatch.setattr(cutover, "write_options", seed)
    with pytest.raises(StepError):
        cutover.cutover(x.env, x.app)
    assert "workspace_configs" not in records.get_app(x.rt.db, x.app["app_id"]).options


def test_removing_an_app_drops_the_option(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    records.upsert_app(x.rt.db, "alpha", options={"workspace_configs": True, "gpu": "none"},
                       exposure="internal", auth_mode="sso")  # fmt: skip
    records.mark_installed(x.rt.db, "alpha", 1)
    records.mark_removed(x.rt.db, "alpha")
    assert records.get_app(x.rt.db, "alpha").options == {"gpu": "none"}


def test_install_keeps_an_option_set_before_the_install(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    records.upsert_app(x.rt.db, "alpha", options={"workspace_configs": True, "gpu": "none"},
                       exposure="internal", auth_mode="sso")  # fmt: skip

    class Stop(Exception):
        pass

    def stop(*_a):
        raise Stop

    monkeypatch.setattr(install, "_host_conflicts", stop)
    with pytest.raises(Stop):
        install._install_one(SimpleNamespace(runtime=x.rt), "alpha", None)
    assert records.get_app(x.rt.db, "alpha").options == {"workspace_configs": True, "gpu": "none"}


def test_tautulli_starts_on_sso_then_keeps_only_api_open_to_its_own_login():
    m = load_manifest(BUNDLED / "tautulli" / "app.yml")
    # its own login is the default; a first install renders SSO first and moves once login_check passes
    assert m.auth.default == "app" and m.install_auth_mode == "sso+bypass"
    assert tuple(m.auth.bypass_paths) == ("/api",)
    out = render_edge(Settings.model_validate({"network": NETWORK, "edge": {"domain": "example.com"}}),
                      [AppEdge(m, "domain", "sso+bypass")], ("172.30.0.1", 8800))  # fmt: skip
    rs = {}
    for k, v in out.files.items():
        if k != "static.yml":
            rs |= yaml.safe_load(v)["http"].get("routers") or {}
    assert rs["app-tautulli"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    byp = rs["app-tautulli-bypass"]
    assert byp["middlewares"] == ["cs-hsts@file", "cs-strip@file"] and byp["priority"] > rs["app-tautulli"]["priority"]
    assert "Path(`/api`)" in byp["rule"] and "PathPrefix(`/api/`)" in byp["rule"] and "/home" not in byp["rule"]
