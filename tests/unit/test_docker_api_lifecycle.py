"""The docker_api proxy counts as part of the app's lifecycle without being a manifest sidecar.

An installed app whose main sets ``docker_api: read`` has a second container, ``cs-<app>-dockerapi``, in its
compose project. Install brings it up, stop/start and remove cover it, health and status see it, and the nightly
drift check expects it (never ``extra``). It has no manifest key, no image digest in the deployment and no probe.
"""

from __future__ import annotations

import _lifecycle_helpers
import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.apps import registry
from stackhull.docker.controller import DockerError, ProjectName
from stackhull.lifecycle import drift, health, records, status
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import start_app, stop_app
from stackhull.lifecycle.remove import remove_app

PROXY = "cs-web-dockerapi"
VOLUME = "cs-web-dockerapi"  # ``dockerapi.volume_name("web")``: the proxy's socket volume


@pytest.fixture
def rt(life, monkeypatch):
    """An installed ``web`` whose main sets ``docker_api: read`` (the registry allowlist patched to accept it)."""
    srv, port = serve()
    monkeypatch.setattr(registry, "DOCKER_API_ALLOWED", frozenset({("web", "main")}))
    monkeypatch.setattr(_lifecycle_helpers, "APP", _lifecycle_helpers.APP.replace(
        "    mounts: {mounts}\n", "    mounts: {mounts}\n    docker_api: read\n"))  # fmt: skip
    runtime = life.build(web={"port": port})
    install_app(StubCtx(runtime), "web")
    yield runtime
    srv.shutdown()


def running(rt, name):
    return (rt.docker.inspect_container(name) or {}).get("State", {}).get("Running")


def test_install_brings_the_proxy_up_in_the_apps_project(rt):
    c = next(c for c in rt.docker.list_containers({health.PROJECT_LABEL: "cs-web"}) if c.name == PROXY)
    assert c.state == "running" and c.labels["io.stackhull.app"] == "web"
    assert running(rt, "cs-web") and running(rt, PROXY)
    assert PROXY in (rt.paths.stacks / "web" / "compose.yml").read_text(encoding="utf-8")


def test_the_deployment_records_main_only(rt):
    """The proxy is not a manifest container: no image_refs row, so no update check, probe or digest pin."""
    from stackhull.lifecycle import records

    assert set(records.active_deployment(rt.db, "web").image_refs) == {"main"}
    assert set(rt.registry.get("web").all_containers) == {"main"}


def test_the_health_project_check_names_a_stopped_proxy(rt):
    assert health._project(rt, "web") is None
    rt.docker.stop_container(PROXY)
    result = health._project(rt, "web")
    assert result is not None and not result.ok and PROXY in result.detail


def test_status_counts_the_proxy(rt):
    assert status._state(status._ps(rt, "web")) == "running"
    rt.docker.stop_container(PROXY)
    assert status._state(status._ps(rt, "web")) == "partial"


def test_stop_and_start_cover_the_proxy(rt):
    stop_app(StubCtx(rt), "web")
    assert not running(rt, "cs-web") and not running(rt, PROXY)
    start_app(StubCtx(rt), "web")
    assert running(rt, "cs-web") and running(rt, PROXY)


def test_start_recreates_a_proxy_that_is_gone(rt):
    """The rendered stack is the declaration, so a removed proxy comes back with ``compose up``."""
    rt.docker.remove_container(PROXY, force=True)
    ctx = StubCtx(rt)
    start_app(ctx, "web")
    assert running(rt, PROXY)
    assert PROXY in ctx.text and "missing" in ctx.text


def test_remove_takes_the_proxy_down_with_the_app(rt):
    remove_app(StubCtx(rt), "web")
    assert rt.docker.inspect_container("cs-web") is None and rt.docker.inspect_container(PROXY) is None


def test_install_makes_the_socket_volume_and_compose_down_alone_keeps_it(rt):
    assert VOLUME in rt.docker.volumes
    rt.docker.compose_down(ProjectName.for_app("web"), rt.paths.stacks / "web")
    assert VOLUME in rt.docker.volumes  # the leftover the app removal removes


def test_remove_takes_the_socket_volume_with_the_app_and_says_so(rt):
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert VOLUME not in rt.docker.volumes
    assert [c.args["name"] for c in rt.docker.calls if c.method == "volume_remove"] == [VOLUME]
    assert any(VOLUME in line and "removed" in line for line in ctx.lines)


def test_remove_survives_a_volume_that_cannot_be_removed(rt):
    """An orphan socket volume is harmless: the removal is logged, not failed, and the app is still gone."""
    rt.docker.fail_next("volume_remove", DockerError(409, "volume is in use"))
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert rt.docker.inspect_container("cs-web") is None and not records.get_app(rt.db, "web").installed
    assert any("warning" in line and VOLUME in line for line in ctx.lines)
    assert VOLUME in rt.docker.volumes


def test_remove_twice_is_still_a_no_op(rt):
    remove_app(StubCtx(rt), "web")
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert any("not installed" in line for line in ctx.lines)
    assert [c.method for c in rt.docker.calls].count("volume_remove") == 1


def test_remove_never_asks_compose_for_the_volumes(rt):
    """``down --volumes`` would take an image's anonymous volumes too; the one volume goes by its exact name."""
    remove_app(StubCtx(rt), "web")
    assert [c.method for c in rt.docker.calls if c.method == "compose_down"]
    assert all("volumes" not in c.args for c in rt.docker.calls if c.method == "compose_down")


def test_an_app_without_docker_api_never_touches_a_volume(life):
    srv, port = serve()
    try:
        runtime = life.build(web={"port": port})
        install_app(StubCtx(runtime), "web")
        remove_app(StubCtx(runtime), "web")
    finally:
        srv.shutdown()
    assert "volume_remove" not in [c.method for c in runtime.docker.calls]
    assert runtime.docker.volumes == {}


def test_drift_expects_the_proxy(rt):
    assert drift.check_drift(rt).drift == {}  # not "extra"
    rt.docker.remove_container(PROXY, force=True)
    assert drift.check_drift(rt).drift == {"web": ["missing"]}


def test_drift_checks_the_proxys_labels(rt):
    rt.docker.add_container(PROXY, image="example.com/proxy@sha256:" + "e" * 64, project="cs-web",
                            labels={"io.stackhull.rev": "99", "io.stackhull.render-hash": "sha256:x"})  # fmt: skip
    assert drift.check_drift(rt).drift == {"web": ["labels"]}
