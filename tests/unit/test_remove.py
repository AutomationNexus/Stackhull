"""Remove takes down only cs-<id>; config, data, secrets and the network are kept."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.lifecycle.remove import remove_app, remove_preview


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def installed(life, server, **extra):
    apps = {"web": {"port": server.port}, **extra}
    rt = life.build(**apps)
    install_app(StubCtx(rt), "web")
    return rt


def down_calls(rt):
    return [c for c in rt.docker.calls if c.method == "compose_down"]


def test_remove_takes_down_only_its_own_project(life, server):
    rt = installed(life, server)
    rt.docker.add_container("cs-other", project="cs-other", networks=["stackhull"])
    rt.secrets.set("web.token", "s3cret-value", kind="token", owner_app="web")
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert [c.args["project"] for c in down_calls(rt)] == ["cs-web"]
    assert rt.docker.inspect_container("cs-web") is None
    assert rt.docker.inspect_container("cs-other") is not None
    assert "stackhull" in rt.docker.networks  # the shared network stays
    assert rt.secrets.exists("web.token")
    assert not (rt.paths.stacks / "web").exists()
    app = records.get_app(rt.db, "web")
    assert app is not None and app.installed is False  # the row (options) is kept
    assert records.active_deployment(rt.db, "web") is None
    assert "config, data and secrets are kept" in ctx.text


def test_remove_job_refuses_a_builtin_app(life, server, monkeypatch):
    rt = installed(life, server)
    m = rt.registry.get("web").model_copy(update={"group": "builtin"})
    monkeypatch.setattr(rt.registry, "get", lambda app_id: m)
    with pytest.raises(LifecycleError, match="built in"):
        remove_app(StubCtx(rt), "web")
    assert not down_calls(rt)
    assert (rt.paths.stacks / "web").exists()


def test_remove_does_not_touch_config_or_data(life, server, tmp_path):
    rt = installed(life, server)
    keep = tmp_path / "config" / "Web"
    keep.mkdir(parents=True)
    (keep / "settings.xml").write_text("x", encoding="utf-8")
    remove_app(StubCtx(rt), "web")
    assert (keep / "settings.xml").read_text(encoding="utf-8") == "x"
    assert not any(c.method.startswith("network") and c.method not in ("network_create", "network_inspect")
                   for c in rt.docker.calls)  # fmt: skip


def test_remove_twice_is_a_noop(life, server):
    rt = installed(life, server)
    remove_app(StubCtx(rt), "web")
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert ctx.lines == ["web is not installed"]
    assert len(down_calls(rt)) == 1


def test_remove_refuses_while_a_dependent_is_installed(life, server):
    rt = life.build(
        web={"port": server.port, "requires": ["dep"]}, dep={"port": server.port}
    )
    install_app(StubCtx(rt), "web", with_requires=True)
    with pytest.raises(LifecycleError, match="dep is required by: web"):
        remove_app(StubCtx(rt), "dep")
    assert down_calls(rt) == []
    assert rt.docker.inspect_container("cs-dep") is not None
    remove_app(StubCtx(rt), "web")
    remove_app(StubCtx(rt), "dep")
    assert records.installed_apps(rt.db) == []


def test_remove_cleans_a_half_installed_app(life, server):
    rt = life.build(web={"port": server.port})
    rt.docker.add_container("cs-web", project="cs-web", networks=["stackhull"])
    stack = rt.paths.stacks / "web"  # a rendered stack, a stray container, no row
    stack.mkdir(parents=True)
    (stack / "compose.yml").write_text("services: {}\n", encoding="utf-8")
    remove_app(StubCtx(rt), "web")
    assert rt.docker.inspect_container("cs-web") is None
    assert not stack.exists()
    assert records.get_app(rt.db, "web") is None


def test_remove_cleans_an_empty_stack_dir_without_compose(life, server):
    rt = life.build(web={"port": server.port})
    (rt.paths.stacks / "web").mkdir(parents=True)  # nothing rendered, nothing running
    remove_app(StubCtx(rt), "web")
    assert not down_calls(rt)
    assert not (rt.paths.stacks / "web").exists()


def test_remove_refuses_when_containers_outlive_the_compose_file(life, server):
    rt = installed(life, server)
    (rt.paths.stacks / "web" / "compose.yml").unlink()
    with pytest.raises(LifecycleError, match="compose.yml is gone"):
        remove_app(StubCtx(rt), "web")
    assert not down_calls(rt)
    assert rt.docker.inspect_container("cs-web") is not None
    app = records.get_app(rt.db, "web")
    assert app is not None and app.installed is True  # never recorded removed while it runs


def test_preview_lists_what_goes_and_what_stays(life, server):
    rt = installed(life, server)
    lines = remove_preview(rt, "web")
    assert lines[0] == "containers removed: cs-web"
    assert lines[1].startswith("stack removed: ")
    assert lines[-1] == f"config kept: {rt.settings.paths.config_root}/Web"
    assert not any(line.startswith("blocked") for line in lines)


def test_preview_names_the_blockers(life, server):
    rt = life.build(
        web={"port": server.port, "requires": ["dep"]}, dep={"port": server.port}
    )
    install_app(StubCtx(rt), "web", with_requires=True)
    assert "blocked: dep is required by: web" in remove_preview(rt, "dep")


def test_reinstall_after_remove_works(life, server):
    rt = installed(life, server)
    remove_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web")
    assert records.installed_apps(rt.db) == ["web"]


def test_the_job_kind_runs_under_the_app_lock(life, server):
    from stackhull.core import jobs

    rt = installed(life, server)
    assert jobs._KINDS["app.remove"].locks({"app": "web"}, rt) == ["network", "app:web"]
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("app.remove", {"app": "web"}, app_id="web", actor="operator")
        assert rec.status == "succeeded", rec.error
    finally:
        runner.stop(timeout=5)
    assert records.installed_apps(rt.db) == []


def test_a_remove_that_dies_in_the_watcher_step_still_owes_the_route_removal(life, server, monkeypatch):
    from types import SimpleNamespace

    from stackhull.core import runtime_state
    from stackhull.lifecycle import edge, remove, watchers

    rt = installed(life, server)
    rt.runner = SimpleNamespace(accepting=False, submit=lambda *a, **k: None)  # the manager is going down

    def died(ctx):
        raise KeyboardInterrupt

    monkeypatch.setattr(watchers, "after_change", died)
    with pytest.raises(KeyboardInterrupt):
        remove._remove_job(StubCtx(rt), {"app": "web"})
    assert runtime_state.get(rt.db, edge.PENDING_KEY) is not None  # the next start drops the route file


def test_remove_clears_an_unfinished_exposure_change_record(life, server):
    from stackhull.core import runtime_state
    from stackhull.lifecycle import edge

    rt = installed(life, server)
    runtime_state.put(rt.db, edge.MOVE_PREFIX + "web", {"kind": "move"})
    remove_app(StubCtx(rt), "web")
    assert edge.MOVE_PREFIX + "web" not in runtime_state.keys(rt.db, edge.MOVE_PREFIX + "web")


def test_remove_leaves_other_apps_exposure_change_records(life, server):
    from stackhull.core import runtime_state
    from stackhull.lifecycle import edge

    rt = installed(life, server)
    runtime_state.put(rt.db, edge.MOVE_PREFIX + "web", {"kind": "move"})
    runtime_state.put(rt.db, edge.MOVE_PREFIX + "other", {"kind": "move"})
    remove_app(StubCtx(rt), "web")
    assert edge.MOVE_PREFIX + "other" in runtime_state.keys(rt.db, edge.MOVE_PREFIX + "other")
