"""WP-14b: apply_edge, ensure_traefik, reconcile, set_app_edge, triggers, the S23 check."""

from __future__ import annotations

import shutil
import stat
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from _render_helpers import FIXTURES

from stackhull.apps.registry import Registry
from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.lifecycle import alloc, edge, records
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.render.traefik import EdgeRenderError

DEFAULT_APP = """
id: appdefault
name: appdefault
group: manage
manifest_version: 1
containers:
  main: { image: example.com/appdefault, tag: "1", runs_as: image, web_port: 8080 }
exposure: { default: domain, allowed: [internal, lan, domain] }
own_login: true
auth: { default: app, allowed: [app] }
health: { tcp: { container: main, port: 8080 } }
"""


@pytest.fixture
def env(life, tmp_path, monkeypatch):
    root = tmp_path / "manifests"
    shutil.copytree(FIXTURES / "traefik", root)
    (root / "appdefault").mkdir()
    (root / "appdefault" / "app.yml").write_text(DEFAULT_APP, encoding="utf-8")
    (tmp_path / "apps").mkdir()
    rt = life.build()
    rt.registry = Registry.load(root)
    rt.bootstrap = SimpleNamespace(port=8800)
    acts = []
    for name in ("install_app", "start_app", "redeploy_app", "restart_app"):
        monkeypatch.setattr(edge, name, lambda ctx, app_id, _n=name: acts.append((_n, app_id)))

    def redeploy(ctx, app_id):  # what a real redeploy leaves: the binds of the row's exposure (WP-261j checks them)
        acts.append(("redeploy_app", app_id))
        rec = records.get_app(rt.db, app_id)
        alloc.allocate_app(rt, rt.registry.get(app_id), rec.options, rec.exposure)

    monkeypatch.setattr(edge, "redeploy_app", redeploy)
    rt.acts = acts
    return rt


def add(rt, app_id, exposure="domain", auth="sso"):
    records.upsert_app(rt.db, app_id, options={}, exposure=exposure, auth_mode=auth)
    records.mark_installed(rt.db, app_id, 1)


def tree(rt):
    base = rt.paths.root / "traefik"
    return {p.relative_to(base).as_posix(): p.read_bytes() for p in base.rglob("*") if p.is_file()}


def run(rt, fn=edge.apply_edge, **kw):
    return fn(StubCtx(rt), **kw)


def test_apply_writes_files_with_mode_0600_and_only_changed_ones(env):
    add(env, "appsso")
    first = run(env)
    assert "static.yml" in first.written and "dynamic/appsso.yml" in first.written
    if edge.os.name == "posix":
        mode = stat.S_IMODE((env.paths.root / "traefik/dynamic/appsso.yml").stat().st_mode)
        assert mode == 0o600
    assert run(env).written == ()
    add(env, "appown")
    assert run(env).written == ("dynamic/appown.yml",)


def test_validation_failure_writes_nothing(env, monkeypatch):
    add(env, "appsso")
    run(env)
    before = tree(env)
    add(env, "appown")

    def refuse(*a, **kw):
        raise EdgeRenderError("appown: duplicate host")

    monkeypatch.setattr(edge, "render_edge", refuse)
    with pytest.raises(EdgeRenderError):
        run(env)
    assert tree(env) == before
    empty = env.paths.root / "fresh"
    assert not empty.exists()


def test_unclaimed_file_deleted_provider_file_kept(env, monkeypatch):
    add(env, "appsso")
    monkeypatch.setattr(edge, "_PROVIDERS", {"tls": lambda rt: {"dynamic/_tls.yml": b"tls: {}\n"}})
    run(env)
    stray = env.paths.root / "traefik/dynamic/stray.yml"
    stray.write_bytes(b"x: 1\n")
    result = run(env)
    assert result.deleted == ("dynamic/stray.yml",)
    assert not stray.exists()
    assert "dynamic/_tls.yml" in tree(env)


def test_provider_cannot_claim_a_core_file_or_a_bad_path(env, monkeypatch):
    add(env, "appsso")
    monkeypatch.setattr(edge, "_PROVIDERS", {"bad": lambda rt: {"dynamic/_edge.yml": b"x"}})
    with pytest.raises(LifecycleError, match="invalid file"):
        run(env)
    monkeypatch.setattr(edge, "_PROVIDERS", {"bad": lambda rt: {"../x.yml": b"x"}})
    with pytest.raises(LifecycleError, match="invalid file"):
        run(env)
    with pytest.raises(ValueError, match="already registered"):
        edge.register_edge_provider("tls", lambda rt: {})
        edge.register_edge_provider("tls", lambda rt: {})
    edge._PROVIDERS.pop("tls", None)


def test_reconcile_rewrites_an_edited_file_and_records_it(env):
    add(env, "appsso")
    run(env)
    path = env.paths.root / "traefik/dynamic/appsso.yml"
    good = path.read_bytes()
    path.write_bytes(b"edited: true\n")
    result = run(env, edge.reconcile_edge)
    assert result.written == ("dynamic/appsso.yml",) and path.read_bytes() == good
    actions = [r.action for r in activity.list_recent(env.db, 20)]
    assert "edge.reconciled" in actions
    n = actions.count("edge.reconciled")
    run(env, edge.reconcile_edge)  # nothing changed: nothing recorded
    assert [r.action for r in activity.list_recent(env.db, 20)].count("edge.reconciled") == n


def test_static_change_restarts_traefik_and_dynamic_only_does_not(env):
    add(env, "appsso")
    env.docker.add_container("cs-traefik", networks=[env.settings.network.name])
    run(env)  # first write: static.yml is new
    env.acts.clear()
    add(env, "appown")
    assert run(env).restarted is False
    assert ("restart_app", "traefik") not in env.acts
    env.settings = env.settings.model_copy(
        update={"edge": env.settings.edge.model_copy(update={"https_port": 8443})}
    )
    # the https port changes _middlewares.yml only; a trusted-CIDR change changes static.yml
    net = env.settings.network.model_copy(update={"v4_subnet": "172.31.0.0/24", "v4_gateway": "172.31.0.1"})
    env.settings = env.settings.model_copy(update={"network": net})
    assert run(env).restarted is True
    assert ("restart_app", "traefik") in env.acts


def test_an_upgrade_that_adds_the_metrics_block_restarts_traefik_once(env):
    """WP-257: a host upgraded from before ``metrics`` gets the block, and one restart, from the next edge apply."""
    add(env, "appsso")
    env.docker.add_container("cs-traefik", networks=[env.settings.network.name])
    run(env)
    static = env.paths.root / "traefik" / "static.yml"
    old = yaml.safe_load(static.read_bytes())
    assert old.pop("metrics")["prometheus"]["entryPoint"] == "ping"
    static.write_bytes(yaml.safe_dump(old, sort_keys=True).encode())  # the file the previous release wrote
    env.acts.clear()
    result = run(env, edge.reconcile_edge)  # the nightly edge.reconcile; any edge.apply does the same
    assert result.written == ("static.yml",) and result.restarted is True
    assert env.acts.count(("restart_app", "traefik")) == 1
    assert yaml.safe_load(static.read_bytes())["metrics"]["prometheus"]["entryPoint"] == "ping"
    env.acts.clear()
    assert run(env, edge.reconcile_edge).restarted is False and ("restart_app", "traefik") not in env.acts


def test_ensure_traefik_writes_files_before_the_container_exists(env):
    add(env, "appsso")
    seen = {}

    def install(ctx, app_id):
        seen["files"] = sorted(tree(env))
        seen["certs"] = (env.paths.root / "certs").is_dir()

    edge.install_app = install
    edge.ensure_traefik(StubCtx(env))
    assert "static.yml" in seen["files"] and "dynamic/_edge.yml" in seen["files"]
    assert seen["certs"] is True


def test_ensure_traefik_without_a_domain_does_nothing(env):
    env.settings = env.settings.model_copy(update={"edge": env.settings.edge.model_copy(update={"domain": None})})
    assert edge.ensure_traefik(StubCtx(env)) == edge.EdgeResult()
    assert not (env.paths.root / "traefik").exists()


def test_set_app_edge_refuses_what_the_manifest_does_not_allow(env):
    add(env, "appsso")
    add(env, "appown")
    before = records.get_app(env.db, "appsso")
    with pytest.raises(LifecycleError, match="auth mode 'app'"):
        edge.set_app_edge(StubCtx(env), "appsso", auth="app")
    with pytest.raises(LifecycleError, match="exposure"):
        edge.set_app_edge(StubCtx(env), "appown", exposure="nowhere")
    assert records.get_app(env.db, "appsso") == before
    assert not (env.paths.root / "traefik").exists()
    edge.set_app_edge(StubCtx(env), "appown", auth="app")
    assert records.get_app(env.db, "appown").auth_mode == "app"
    assert b"cs-strip@file" in tree(env)["dynamic/appown.yml"]
    edge.set_app_edge(StubCtx(env), "appown", exposure="lan")
    assert ("redeploy_app", "appown") in env.acts
    assert "dynamic/appown.yml" not in tree(env)


def test_edge_app_login_only_check(env):
    def check():
        ctx = CheckContext(env.settings, env.docker, env.paths, 8800, None, None, env.db, env.registry)
        return edge.check_app_login_only(ctx)

    assert check().status == "ok"
    add(env, "appown", auth="sso")
    assert check().status == "ok"
    add(env, "appown", auth="app")
    r = check()
    assert r.status == "warn" and "appown is reachable from the internet" in r.summary
    assert r.data == {"switched": ["appown"], "by_default": []}
    assert "secret" not in (r.summary + (r.hint or "")).lower()
    add(env, "appown", exposure="lan", auth="app")
    assert check().status == "ok"
    add(env, "appdefault", auth="app")
    r = check()
    assert r.status == "ok" and r.data["by_default"] == ["appdefault"]


def test_edge_app_login_only_check_warns_for_an_app_without_a_manifest(env):
    add(env, "appgone", auth="app")  # installed, but its manifest is no longer bundled
    ctx = CheckContext(env.settings, env.docker, env.paths, 8800, None, None, env.db, env.registry)
    r = edge.check_app_login_only(ctx)
    assert r.status == "warn" and r.data == {"switched": ["appgone"], "by_default": []}


def test_an_adguard_stored_on_its_own_login_before_the_sign_in_default_warns_without_saying_it_was_switched(env):
    """The real AdGuard manifest defaults to the sign-in: a host stored on ``app`` since before is named, never blamed."""
    add(env, "adguard", auth="app")
    ctx = CheckContext(env.settings, env.docker, env.paths, 8800, None, None, env.db, Registry.load())
    r = edge.check_app_login_only(ctx)
    assert r.status == "warn" and r.data == {"switched": ["adguard"], "by_default": []}
    assert "adguard is reachable from the internet behind its own login only" in r.summary
    assert r.hint == 'Turn "Require Stackhull login" on in app detail > Settings > Login (new installs now start behind it).'
    assert "back on" not in r.hint


def test_traefik_addresses_and_trigger(env):
    assert edge.traefik_addresses(env) == frozenset()
    env.docker.add_container("cs-traefik", networks=[env.settings.network.name])
    assert isinstance(edge.traefik_addresses(env), frozenset)
    sent = []
    env.runner = SimpleNamespace(accepting=True, submit=lambda *a, **k: sent.append(a))
    edge.trigger_apply(env)
    assert sent == [("edge.apply", {})]
    env.runner.accepting = False
    edge.trigger_apply(env)
    assert len(sent) == 1



def test_a_domain_change_asks_the_edge_apply_for_a_links_sync(env):
    """WP-109: only a changed ``edge.domain`` sets ``links``; other edge or network keys apply the edge alone."""
    sent = []
    env.runner = SimpleNamespace(accepting=True, submit=lambda *a, **k: sent.append(a))
    listener = edge._on_settings(env)
    listener("edge", ["domain", "domain_skipped"], "operator")
    listener("edge", ["https_port"], "operator")
    listener("network", ["domain"], "operator")
    listener("updates", ["domain"], "operator")
    assert sent == [("edge.apply", {"links": True}), ("edge.apply", {}), ("edge.apply", {})]


def test_the_edge_apply_queues_the_links_sync_only_after_it_succeeded(env, monkeypatch):
    from stackhull.links import reconcile

    calls = []
    monkeypatch.setattr(reconcile, "on_domain_changed", lambda rt: calls.append(rt) or 7)
    add(env, "appsso")
    ctx = StubCtx(env)
    assert "dynamic/appsso.yml" in edge._apply_job(ctx, {"links": True}).written
    assert calls == [env] and "edge.domain changed: queued links sync job 7" in ctx.lines
    edge._apply_job(StubCtx(env), {})
    assert len(calls) == 1  # an ordinary apply leaves the links alone

    def refuse(*a, **kw):
        raise EdgeRenderError("appsso: duplicate host")

    monkeypatch.setattr(edge, "render_edge", refuse)
    with pytest.raises(EdgeRenderError):
        edge._apply_job(StubCtx(env), {"links": True})
    assert len(calls) == 1  # a failed apply queues nothing: the old domain is still on the edge


def test_a_links_queue_failure_does_not_fail_the_edge_apply(env, monkeypatch):
    from stackhull.links import reconcile

    monkeypatch.setattr(reconcile, "on_domain_changed", lambda rt: (_ for _ in ()).throw(RuntimeError("queue gone")))
    ctx = StubCtx(env)
    edge._apply_job(ctx, {"links": True})
    assert any(line.startswith("warning: the links sync could not be queued: RuntimeError") for line in ctx.lines)

def test_a_domain_change_refreshes_the_watchers_tiles_after_the_apply(env, monkeypatch):
    """WP-272 M3: every tile href follows ``edge.domain``, so the watcher's configure runs once the new edge is written."""
    from stackhull.lifecycle import watchers
    from stackhull.links import reconcile

    refreshed = []
    monkeypatch.setattr(reconcile, "on_domain_changed", lambda rt: 7)
    monkeypatch.setattr(watchers, "after_change", lambda ctx, before=None: refreshed.append(before))
    add(env, "appsso")
    edge._apply_job(StubCtx(env), {})
    assert refreshed == []  # a plain apply moves no href
    edge._apply_job(StubCtx(env), {"links": True})
    assert refreshed == [None]

    monkeypatch.setattr(edge, "render_edge", lambda *a, **kw: (_ for _ in ()).throw(EdgeRenderError("appsso: duplicate host")))
    with pytest.raises(EdgeRenderError):
        edge._apply_job(StubCtx(env), {"links": True})
    assert refreshed == [None]  # a failed apply left the old domain on the edge: nothing to refresh


def test_app_links_url_for_domain_lan_port_for_lan_nothing_for_internal(env):
    from stackhull.lifecycle import status

    add(env, "appdefault")
    add(env, "appsso", exposure="lan")
    add(env, "appown", exposure="internal")

    def row(app_id):
        return {r["id"]: r for r in status.app_summaries(env, links=True)["apps"]}[app_id]

    assert (row("appdefault")["url"], row("appdefault")["lan_port"]) == ("https://appdefault.example.com", None)
    assert row("appsso")["url"] is None and isinstance(row("appsso")["lan_port"], int)
    assert (row("appown")["url"], row("appown")["lan_port"]) == (None, None)
    env.settings = env.settings.model_copy(
        update={"edge": env.settings.edge.model_copy(update={"https_port": 8443})}
    )
    assert row("appdefault")["url"] == "https://appdefault.example.com:8443"


def test_traefik_addresses_are_its_cs_network_ones_never_its_observe_ones(env, monkeypatch):
    """WP-261d: Traefik is on ``cs-observe`` too (scraped on 8082); the trusted edge addresses stay Stackhull-network only."""
    nets = {env.settings.network.name: {"IPAddress": "172.30.0.9", "GlobalIPv6Address": "2001:db8:30::9"},
            "cs-observe": {"IPAddress": "10.77.0.2", "GlobalIPv6Address": ""}}  # fmt: skip
    monkeypatch.setattr(env.docker, "inspect_container", lambda name: {
        "State": {"Running": True}, "NetworkSettings": {"Networks": nets}} if name == "cs-traefik" else None)
    assert edge.traefik_addresses(env) == frozenset({"172.30.0.9", "2001:db8:30::9"})


# ---- WP-326a: who may read Traefik's /ping and /metrics

def _observe(rt, subnets=("10.77.0.0/24",), **kw):
    rt.docker.network_create("cs-observe", driver="bridge", enable_ipv6=len(subnets) > 1, labels={}, **kw,
                             ipam=[{"subnet": s} for s in subnets])


def _observe_row(rt, v4="10.78.0.0/24", v6=None):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO stack_networks(stack, network, v4_subnet, v4_gateway, v6_subnet, v6_gateway, created_at)"
                     " VALUES ('observe','cs-observe',?,?,?,?,'2026-01-01T00:00:00Z')", (v4, v4[:-4] + "1", v6, None))


def test_ping_sources_are_the_core_gateways_and_the_live_observe_subnets(env):
    net = env.settings.network
    _observe(env)
    got = edge.ping_sources(env)
    assert f"{net.v4_gateway}/32" in got and "10.77.0.0/24" in got
    assert got == sorted(set(got))
    assert all(not s.startswith(("10.88.", "172.31.")) for s in got)  # no stack net is ever listed


def test_ping_sources_without_observe_are_the_core_gateways_alone(env):
    got = edge.ping_sources(env)
    assert got and all(s.endswith(("/32", "/128")) for s in got)


def test_ping_sources_follow_v6_mode(env):
    net = env.settings.network
    assert any(s.endswith("/128") for s in edge.ping_sources(env)) == (net.v6_mode != "off")
    env.settings = env.settings.model_copy(update={"network": net.model_copy(update={"v6_mode": "off"})})
    assert not any(s.endswith("/128") for s in edge.ping_sources(env))


def test_ping_sources_fall_back_to_the_stored_row_when_docker_is_down(env):
    from stackhull.docker.controller import DockerUnavailable

    _observe_row(env)
    env.docker.fail_next("network_inspect", DockerUnavailable("down"))
    assert "10.78.0.0/24" in edge.ping_sources(env)


def test_the_plan_renders_the_sources_into_the_middleware(env):
    _observe(env)
    files, _ = edge._plan(env)
    rng = yaml.safe_load(files["dynamic/_middlewares.yml"])["http"]["middlewares"]["cs-ping-allow"]["ipAllowList"]["sourceRange"]
    assert "10.77.0.0/24" in rng and "127.0.0.1/32" in rng
    assert "cs-ping-allow@file" in files["static.yml"].decode()


def test_trigger_reconcile_submits_the_existing_kind_and_swallows_a_conflict(env):
    from stackhull.core.jobs import JobConflict

    sent = []

    def submit(kind, params, actor):
        sent.append((kind, actor))
        if len(sent) == 2:
            raise JobConflict("queued")

    env.runner = SimpleNamespace(accepting=True, submit=submit)
    env.settings = env.settings.model_copy(update={"edge": env.settings.edge.model_copy(update={"domain": "example.com"})})
    edge.trigger_reconcile(env)
    edge.trigger_reconcile(env)  # a conflict is not an error
    assert sent == [("edge.reconcile", "system")] * 2
    env.runner = None
    edge.trigger_reconcile(env)
    assert len(sent) == 2


# -- raw TCP routes: the router/entrypoint read-back and the doctor check


def test_check_app_edge_reports_a_missing_raw_route_and_a_stale_entrypoint(env):
    _raw_on(env)
    add(env, "appraw", auth="app")
    edge.apply_edge(StubCtx(env))
    m = env.registry.get("appraw")
    assert edge.check_app_edge(env, m, "domain", "app") == []
    dyn = env.paths.root / "traefik" / "dynamic"
    data = yaml.safe_load((dyn / "_tcp.yml").read_text(encoding="utf-8"))
    del data["tcp"]["routers"]["app-appraw-raw-direct"]
    (dyn / "_tcp.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
    assert "its direct raw route is missing" in edge.check_app_edge(env, m, "domain", "app")
    edge.apply_edge(StubCtx(env))  # the route is back; moving off the domain must not leave the entrypoint
    records.upsert_app(env.db, "appraw", options={}, exposure="lan", auth_mode="app")
    assert "its direct raw entrypoint is still on the edge" in edge.check_app_edge(env, m, "lan", "app")


def test_check_app_edge_leaves_a_raw_route_off_the_edge_behind_the_stackhull_sign_in(env):
    _raw_on(env)
    add(env, "apprawsso", auth="sso")
    edge.apply_edge(StubCtx(env))
    m = env.registry.get("apprawsso")
    assert edge.check_app_edge(env, m, "domain", "sso") == []  # the render filled its part: the switch may go through
    tcp_file = env.paths.root / "traefik" / "dynamic" / "_tcp.yml"
    rendered = yaml.safe_load(tcp_file.read_text(encoding="utf-8")) if tcp_file.exists() else {}
    assert "app-apprawsso-raw-direct" not in ((rendered.get("tcp") or {}).get("routers") or {})


def test_check_app_edge_reports_a_raw_route_still_on_the_edge_behind_the_stackhull_sign_in(env):
    _raw_on(env)
    add(env, "apprawsso", auth="sso")
    edge.apply_edge(StubCtx(env))
    m = env.registry.get("apprawsso")
    tcp_file = env.paths.root / "traefik" / "dynamic" / "_tcp.yml"
    tcp_file.write_text(yaml.safe_dump({"tcp": {"routers": {"app-apprawsso-raw-direct": {
        "entryPoints": ["apprawsso-direct"], "rule": "HostSNI(`*`)", "service": "stale",
    }}}}), encoding="utf-8")  # the render leaves no _tcp.yml here: plant the stale router it would have removed
    problems = edge.check_app_edge(env, m, "domain", "sso")
    assert any("still on the edge while Stackhull login is on" in p for p in problems)
    assert any("turn the app's own login back on or remove the raw route" in p for p in problems)


def test_a_raw_route_app_moves_back_to_sso_when_its_login_is_off(env, monkeypatch):
    from stackhull.lifecycle import login_guard

    _raw_on(env)
    add(env, "apprawsso", auth="app")
    ctx = StubCtx(env)
    ctx.job_id = 0
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: "off")
    login_guard.run_guard(ctx, "apprawsso")
    assert records.get_app(env.db, "apprawsso").auth_mode == "sso"
    assert not [line for line in ctx.lines if "guard failed" in line]


def _raw_on(env):
    from stackhull.core.settings import Settings

    data = env.settings.model_dump(exclude_computed_fields=True)
    data["edge"]["raw_tcp"] = True
    env.settings = Settings.model_validate(data)


def _doctor(env):
    ctx = CheckContext(env.settings, env.docker, env.paths, 8800, None, None, env.db, env.registry)
    return edge.check_raw_tcp(ctx)


def test_the_raw_tcp_check_is_ok_while_the_setting_is_off(env):
    assert _doctor(env).status == "ok"


def test_the_raw_tcp_check_fails_when_the_edge_does_not_serve_the_route(env):
    _raw_on(env)
    add(env, "appraw", auth="app")
    r = _doctor(env)
    assert r.status == "fail" and r.data["missing"]


def test_the_raw_tcp_check_leaves_an_app_behind_the_stackhull_login_alone(env):
    _raw_on(env)
    add(env, "apprawsso", auth="sso")
    edge.apply_edge(StubCtx(env))
    r = _doctor(env)  # the render leaves the route off on purpose: not a failure, not a hint to apply again
    assert r.status == "ok" and r.data["routes"] == [] and r.data["missing"] == []


def test_the_raw_tcp_check_is_ok_once_the_edge_serves_the_route(env):
    _raw_on(env)
    add(env, "appraw", auth="app")
    edge.apply_edge(StubCtx(env))
    from _forward_helpers import bind

    bind(env, "traefik", "main", 32400)
    r = _doctor(env)
    assert r.status == "ok" and r.data == {"routes": ["appraw:32400"], "missing": [], "direct": []}


def test_the_raw_tcp_check_warns_while_the_direct_host_port_remains(env):
    _raw_on(env)
    add(env, "appraw", auth="app")
    edge.apply_edge(StubCtx(env))
    from _forward_helpers import bind

    bind(env, "traefik", "main", 32400)
    bind(env, "appraw", "main", 32400, host_port=64209)
    r = _doctor(env)
    assert r.status == "warn" and "appraw: 64209/tcp" in r.summary


def test_the_shared_middlewares_are_written_before_any_router_file(env):
    add(env, "appsso")
    written = run(env).written
    assert "dynamic/_middlewares.yml" in written and "dynamic/_edge.yml" in written
    assert written.index("dynamic/_middlewares.yml") < min(
        written.index(p) for p in written if p.startswith("dynamic/") and p != "dynamic/_middlewares.yml")


# -- a pending edge apply survives a manager restart -------------------------------------------------------------------


class FakeRunner:
    def __init__(self, accepting=True):
        self.accepting, self.submitted = accepting, []

    def submit(self, kind, params, *, actor):
        self.submitted.append((kind, params, actor))
        return len(self.submitted)


def pending(rt):
    from stackhull.core import runtime_state

    return runtime_state.get(rt.db, edge.PENDING_KEY)


def test_apply_request_survives_a_restart(env):
    env.runner = FakeRunner(accepting=False)  # the manager is stopping (or a CLI process): nothing can be queued
    edge.trigger_apply(env)
    assert env.runner.submitted == [] and pending(env)["links"] is False
    env.runner = FakeRunner()  # the next start
    edge.recover_pending_apply(env)
    assert env.runner.submitted == [("edge.apply", {}, "system")]


def test_a_recorded_links_request_is_replayed_with_the_links_sync(env):
    env.runner = FakeRunner(accepting=False)
    edge._on_settings(env)("edge", ["domain"], "operator")
    edge.trigger_apply(env)  # a plain request after it keeps the links sync that is still owed
    assert pending(env)["links"] is True
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == [("edge.apply", {"links": True}, "system")]


def test_a_successful_apply_clears_the_pending_request(env):
    env.runner = FakeRunner()
    add(env, "appsso")
    edge.trigger_apply(env)
    assert pending(env) is not None
    edge._apply_job(StubCtx(env), {})
    assert pending(env) is None
    edge.recover_pending_apply(env)
    assert len(env.runner.submitted) == 1  # nothing owed at the next start


def test_a_failed_apply_keeps_the_pending_request(env, monkeypatch):
    env.runner = FakeRunner()
    add(env, "appsso")
    edge.trigger_apply(env)
    monkeypatch.setattr(edge, "render_edge", lambda *a, **kw: (_ for _ in ()).throw(EdgeRenderError("appsso: dup")))
    with pytest.raises(EdgeRenderError):
        edge._apply_job(StubCtx(env), {})
    assert pending(env) is not None


def test_newer_apply_request_is_not_cleared_by_an_older_apply(env, monkeypatch):
    env.runner = FakeRunner()
    edge.trigger_apply(env)
    real = edge.apply_edge

    def apply_with_a_trigger_during_it(ctx, **kw):
        edge.trigger_apply(env)  # an install committed while this apply was running
        return real(ctx, **kw)

    monkeypatch.setattr(edge, "apply_edge", apply_with_a_trigger_during_it)
    edge._apply_job(StubCtx(env), {})
    assert pending(env) is not None
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == [("edge.apply", {}, "system")]


def test_an_apply_without_links_keeps_a_request_for_the_links_sync(env, monkeypatch):
    from stackhull.links import reconcile

    monkeypatch.setattr(reconcile, "on_domain_changed", lambda rt: None)
    env.runner = FakeRunner()
    edge.trigger_apply(env, links=True)
    edge._apply_job(StubCtx(env), {})
    assert pending(env)["links"] is True
    edge._apply_job(StubCtx(env), {"links": True})
    assert pending(env) is None


def test_the_nightly_reconcile_settles_a_plain_request(env):
    env.runner = FakeRunner()
    edge.trigger_apply(env)
    edge._reconcile_job(StubCtx(env), {})
    assert pending(env) is None


def test_the_pending_apply_hook_needs_a_domain(env, monkeypatch):
    env.runner = FakeRunner(accepting=False)
    edge.trigger_apply(env)
    env.runner = FakeRunner()
    monkeypatch.setattr(env, "settings", SimpleNamespace(edge=SimpleNamespace(domain="")))
    edge.recover_pending_apply(env)
    edge.trigger_apply(env)  # nothing to apply without a domain: nothing is recorded or queued either
    assert env.runner.submitted == []


def test_the_pending_apply_hook_leaves_a_queued_apply_alone(env):
    env.runner = FakeRunner(accepting=False)
    edge.trigger_apply(env)
    with env.db.transaction() as conn:
        conn.execute("INSERT INTO jobs(kind, status, created_at, actor, log_path) "
                     "VALUES ('edge.apply', 'queued', '2026-01-01T00:00:00Z', 'system', 'x.log')")
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == []


def test_the_pending_apply_hook_never_raises(env, monkeypatch, caplog):
    from stackhull.core import runtime_state

    monkeypatch.setattr(runtime_state, "get", lambda *a: (_ for _ in ()).throw(RuntimeError("db gone")))
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == [] and "pending edge apply could not be queued" in caplog.text


def test_a_failed_record_still_queues_the_apply(env, monkeypatch, caplog):
    from stackhull.core import runtime_state

    monkeypatch.setattr(runtime_state, "put", lambda *a: (_ for _ in ()).throw(RuntimeError("db locked")))
    env.runner = FakeRunner()
    edge.trigger_apply(env)
    assert env.runner.submitted == [("edge.apply", {}, "system")] and "could not record" in caplog.text


def test_the_pending_apply_hook_runs_after_the_route_takeover_recovery():
    from stackhull.api import lifespan
    from stackhull.lifecycle import route_takeover
    from stackhull.lifecycle import startup as startup_reconcile

    hooks = lifespan.STARTUP_HOOKS
    assert hooks.index(route_takeover.recover) < hooks.index(edge.recover_pending_apply)
    assert hooks.index(edge.recover_pending_apply) < hooks.index(startup_reconcile.start_reconcile)


def queue_row(rt, params_json):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO jobs(kind, params_json, status, created_at, actor, log_path) "
                     "VALUES ('edge.apply', ?, 'queued', '2026-01-01T00:00:00Z', 'system', 'x.log')", (params_json,))


def test_a_queued_plain_apply_does_not_hide_an_owed_links_sync(env):
    env.runner = FakeRunner(accepting=False)
    edge.trigger_apply(env, links=True)
    queue_row(env, "{}")
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == [("edge.apply", {"links": True}, "system")]
    queue_row(env, '{"links": true}')
    env.runner = FakeRunner()
    edge.recover_pending_apply(env)
    assert env.runner.submitted == []  # an apply carrying the links sync is already queued


def test_the_recovered_apply_settles_the_original_request(env, monkeypatch, caplog):
    from stackhull.links import reconcile

    monkeypatch.setattr(reconcile, "on_domain_changed", lambda rt: None)
    env.runner = FakeRunner(accepting=False)
    edge.trigger_apply(env)
    before = pending(env)
    env.runner = FakeRunner()
    with caplog.at_level("WARNING", logger=edge.log.name):
        edge.recover_pending_apply(env)
    assert pending(env) == before  # not restamped: the same id and since
    assert any(r.levelname == "WARNING" and "never finished" in r.getMessage() for r in caplog.records)
    edge._apply_job(StubCtx(env), env.runner.submitted[0][1])
    assert pending(env) is None
