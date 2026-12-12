"""No Traefik route exists for an app until its install, post_install included, has succeeded."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.apps.registry import Registry
from stackhull.lifecycle import alloc, edge, records, redeploy
from stackhull.lifecycle.hooks import HookResult
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app

ROUTE = "dynamic/web.yml"


@pytest.fixture
def env(life, tmp_path):
    srv, port = serve()
    rt = life.build(web={"port": port})
    app_yml = tmp_path / "apps" / "web" / "app.yml"
    app_yml.write_text(
        app_yml.read_text(encoding="utf-8").replace(
            "default: lan, allowed: [lan]", "default: domain, allowed: [domain]"
        ),
        encoding="utf-8",
    )
    rt.registry = Registry.load(tmp_path / "apps")
    rt.bootstrap = SimpleNamespace(port=8800)
    rt.settings = rt.settings.model_copy(
        update={"edge": rt.settings.edge.model_copy(update={"domain": "example.com"})}
    )
    yield rt
    srv.shutdown()


def files(rt):
    return edge._plan(rt)[0]


def spy_post_install(monkeypatch, seen, *, fail=False):
    real = redeploy.run_phase

    def run_phase(ctx, app_id, phase, **kw):
        if phase != "post_install":
            return real(ctx, app_id, phase, **kw)
        seen.append(
            sorted(files(ctx.runtime))
        )  # what an edge.apply would write right now
        return (
            HookResult(ok=False, status="failed", message="wizard refused")
            if fail
            else real(ctx, app_id, phase, **kw)
        )

    monkeypatch.setattr(redeploy, "run_phase", run_phase)


def test_the_route_appears_only_after_post_install_succeeded(env, monkeypatch):
    seen = []
    spy_post_install(monkeypatch, seen)
    assert ROUTE not in files(env)
    install_app(StubCtx(env), "web")
    assert seen and all(
        ROUTE not in names for names in seen
    )  # container up, post_install running: no router
    assert ROUTE in files(env)


def test_a_failed_post_install_leaves_no_route(env, monkeypatch):
    seen = []
    spy_post_install(monkeypatch, seen, fail=True)
    with pytest.raises(LifecycleError, match="post_install hook failed"):
        install_app(StubCtx(env), "web")
    assert seen and not records.get_app(env.db, "web").installed
    assert ROUTE not in files(env)


def test_a_redeploy_of_an_installed_app_keeps_the_route(env):
    install_app(StubCtx(env), "web")
    before = files(env)[ROUTE]
    redeploy_app(StubCtx(env), "web")
    assert files(env)[ROUTE] == before


def test_adguard_publishes_nothing_by_default_on_domain():
    m = Registry.load().get("adguard")
    settings = SimpleNamespace(network=SimpleNamespace(v6_mode="off"))
    assert alloc.desired_binds(m, {}, "domain", settings) == []
