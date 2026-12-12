"""A VPN app shares gluetun's network namespace, so a replaced gluetun strands it until it restarts.

The gluetun is always the shared ``cs-vpn-gluetun``; only a recorded member has its namespace.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import ProbeDocker, StubCtx, serve

from stackhull.apps.manifest import load_manifest
from stackhull.core.settings import Settings
from stackhull.lifecycle import health, redeploy
from stackhull.lifecycle.health import (
    HealthGateFailed,
    health_gate,
    namespace_stale,
    probe_once,
)
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import (
    LifecycleError,
    fix_namespace,
    restart_app,
)
from stackhull.net import preflight

NET = "stackhull"
OLD, NEW = (
    "2026-01-01T10:00:00.5Z",
    "2026-01-01T10:00:00.75Z",
)  # Go trims trailing zeros of the fraction


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def stamp(docker, name, value):
    docker._need(name).started_at = value


def pair(docker, app_stamp, side_stamp, **kw):
    docker.add_container("cs-web", project="cs-web", service="web", **kw)
    docker.add_container(
        "cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun", **kw
    )
    stamp(docker, "cs-web", app_stamp)
    stamp(docker, "cs-vpn-gluetun", side_stamp)


@pytest.fixture
def member(monkeypatch):
    """The app is on the last ``cs-vpn`` render's member list."""
    monkeypatch.setattr(health, "on_shared", lambda r, app_id: True)


@pytest.mark.parametrize(
    ("app", "side", "stale"),
    [
        ("2026-01-01T10:00:00Z", "2026-01-01T10:00:05Z", True),
        ("2026-01-01T10:00:05Z", "2026-01-01T10:00:00Z", False),
        (OLD, NEW, True),  # 0.5 s is before 0.75 s although "5Z" sorts after "75Z"
        (NEW, OLD, False),
        ("2026-01-01T10:00:00.000000100Z", "2026-01-01T10:00:00.000000200Z", True),
        (
            "2026-01-01T10:00:00Z",
            "2026-01-01T10:00:00Z",
            False,
        ),  # same instant is not stale
    ],
)
def test_staleness_compares_started_at_as_instants(app, side, stale, member):
    docker = ProbeDocker()
    pair(docker, app, side)
    assert namespace_stale(SimpleNamespace(docker=docker), "web") is stale


def test_a_stopped_or_missing_container_is_never_stale(member):
    docker = ProbeDocker()
    assert namespace_stale(SimpleNamespace(docker=docker), "web") is False
    pair(docker, OLD, NEW, status="exited")
    assert namespace_stale(SimpleNamespace(docker=docker), "web") is False


def test_only_a_recorded_member_can_be_stale(monkeypatch):  # a pending joiner never joined it
    docker = ProbeDocker()
    pair(docker, OLD, NEW)
    monkeypatch.setattr(health, "on_shared", lambda r, app_id: False)
    assert namespace_stale(SimpleNamespace(docker=docker), "web") is False


def test_vpn_enabled_needs_the_stored_group(life, server):
    rt = life.build(web={"port": server.port})
    install_app(StubCtx(rt), "web")
    assert health.vpn_enabled(rt, "web") is False
    assert (
        health.vpn_enabled(SimpleNamespace(), "web") is False
    )  # no database: not a VPN app


@pytest.fixture
def rt(life, server, monkeypatch):
    runtime = life.build(web={"port": server.port})
    install_app(
        StubCtx(runtime), "web"
    )  # installed plainly; only then is it treated as VPN-routed
    for mod in (health, redeploy, preflight):
        monkeypatch.setattr(mod, "vpn_enabled", lambda r, app_id: True)
    monkeypatch.setattr(health, "on_shared", lambda r, app_id: True)
    return runtime


def test_a_recreated_gluetun_restarts_the_app_and_never_runs_up(rt):
    docker = rt.docker
    docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun")
    stamp(docker, "cs-web", "2000-01-01T00:00:00Z")
    stamp(
        docker, "cs-vpn-gluetun", "2000-01-02T00:00:00Z"
    )  # newer than the app's start
    assert namespace_stale(rt, "web")
    docker.calls.clear()
    ctx = StubCtx(rt)
    fix_namespace(ctx, "web")
    methods = [c.method for c in docker.calls]
    assert "compose_restart" in methods and "compose_up" not in methods
    restart = next(c for c in docker.calls if c.method == "compose_restart")
    assert restart.args["services"] == ["web"]
    assert "replaced gluetun" in ctx.text


def test_a_current_namespace_is_left_alone(rt):
    rt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun")
    stamp(rt.docker, "cs-vpn-gluetun", "2000-01-01T00:00:00Z")
    rt.docker.calls.clear()
    fix_namespace(StubCtx(rt), "web")
    assert rt.docker.calls == [] or all(
        c.method == "inspect_container" for c in rt.docker.calls
    )


def test_a_restart_that_leaves_the_app_stale_fails(rt):
    rt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun")
    stamp(rt.docker, "cs-web", "2000-01-01T00:00:00Z")
    stamp(rt.docker, "cs-vpn-gluetun", "2000-01-02T00:00:00Z")
    rt.docker.freeze_restart("cs-web")
    with pytest.raises(
        LifecycleError, match="did not restart onto the new VPN namespace"
    ):
        fix_namespace(StubCtx(rt), "web")


def test_restart_app_fixes_the_namespace_before_the_health_gate(rt, monkeypatch):
    seen = []
    monkeypatch.setattr(
        redeploy,
        "fix_namespace",
        lambda ctx, app_id: seen.append(("fix", tuple(ctx.steps))),
    )
    monkeypatch.setattr(
        redeploy,
        "health_gate",
        lambda ctx, app, **kw: seen.append(("gate", tuple(ctx.steps))),
    )
    restart_app(StubCtx(rt), "web")
    assert [s[0] for s in seen] == ["fix", "gate"]


def test_doctor_reports_a_stale_namespace_and_a_missing_tun(rt):
    ctx = SimpleNamespace(
        db=rt.db, docker=rt.docker, host=SimpleNamespace(run=lambda argv: (0, ""))
    )
    assert preflight.check_vpn_tun(ctx).status == "ok"
    ok = preflight.check_vpn_namespace(ctx)
    assert ok.status == "ok"
    rt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun")
    stamp(rt.docker, "cs-web", "2000-01-01T00:00:00Z")
    stamp(rt.docker, "cs-vpn-gluetun", "2000-01-02T00:00:00Z")
    stale = preflight.check_vpn_namespace(ctx)
    assert stale.status == "warn" and "web" in stale.summary
    missing = SimpleNamespace(
        db=rt.db, docker=rt.docker, host=SimpleNamespace(run=lambda argv: (1, ""))
    )
    assert preflight.check_vpn_tun(missing).status == "fail"


def test_doctor_checks_do_not_apply_without_a_vpn_app(life, server):
    rt = life.build(web={"port": server.port})
    install_app(StubCtx(rt), "web")
    ctx = SimpleNamespace(
        db=rt.db, docker=rt.docker, host=SimpleNamespace(run=lambda argv: (0, ""))
    )
    assert (
        preflight.check_vpn_tun(ctx) is None
        and preflight.check_vpn_namespace(ctx) is None
    )
    assert preflight.check_vpn_tun(SimpleNamespace(db=None)) is None


# -- the health gate -----------------------------------------------------------------------------


@pytest.fixture
def gate(monkeypatch):
    """A manifest whose app probe is a local stub; gluetun is the only container with an address."""
    srv, port = serve()
    base = load_manifest(
        __import__("pathlib").Path(__file__).parents[2]
        / "src"
        / "stackhull"
        / "apps"
        / "prowlarr"
        / "app.yml"
    )
    app = base.model_copy(
        update={
            "health": base.health.model_copy(
                update={"http": base.health.http.model_copy(update={"port": port})}
            )
        }
    )
    docker = ProbeDocker()
    docker.network_create(NET, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    docker.add_container(
        "cs-prowlarr", project="cs-prowlarr", service="prowlarr",
        inspect_extra={"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}},
    )  # joins no network: it lives in the shared gluetun's namespace
    docker.add_container(
        "cs-vpn-gluetun",
        project="cs-vpn",
        service="vpn-gluetun",
        networks=[NET],
    )
    docker.set_health("cs-vpn-gluetun", "healthy")
    rt = SimpleNamespace(docker=docker, settings=Settings(network={"name": NET}))
    monkeypatch.setattr(health, "vpn_enabled", lambda r, app_id: True)
    yield app, rt, srv
    srv.shutdown()


def test_the_probe_targets_the_gluetun_bridge_address_and_gluetun_health_comes_first(
    gate,
):
    app, rt, _ = gate
    result = probe_once(app, rt)
    assert result.ok, result.detail
    # the app has no address of its own: the probe reached the stub through gluetun's; the sidecar's Docker health is reported before the app's HTTP probe line
    assert result.detail.index("docker health healthy") < result.detail.index("-> 200")


def test_an_unhealthy_gluetun_fails_the_gate_before_the_app_is_probed(gate):
    app, rt, srv = gate
    rt.docker.set_health("cs-vpn-gluetun", "unhealthy")
    srv.status = 500  # would fail too, but must not be reached
    result = probe_once(app, rt)
    assert not result.ok and result.detail.startswith("vpn sidecar:")
    assert "-> 500" not in result.detail


def test_a_failing_app_probe_also_logs_gluetuns_tail(gate):
    app, rt, srv = gate
    srv.status = 503
    rt.docker.add_log_lines("cs-vpn-gluetun", ["tunnel up"])
    lines: list[str] = []
    ctx = SimpleNamespace(runtime=rt, log=lines.append)
    now = [0.0]

    def sleep(s):
        now[0] += s

    with pytest.raises(HealthGateFailed):
        health_gate(ctx, app, timeout=20, clock=lambda: now[0], sleep=sleep)
    text = "\n".join(lines)
    assert "log lines of cs-vpn-gluetun" in text and "tunnel up" in text


def test_a_vpn_app_without_any_address_reports_it(gate):
    app, rt, _ = (
        gate  # gluetun's own check passes, but the app has no network and gluetun is absent
    )
    rt2 = SimpleNamespace(docker=ProbeDocker(), settings=rt.settings)
    rt2.docker.add_container("cs-prowlarr", project="cs-prowlarr", service="prowlarr")
    result = probe_once(app, rt2)
    assert not result.ok


def test_a_saved_vpn_no_redeploy_applied_yet_does_not_send_the_probe_to_a_missing_gluetun(gate):
    # the VM's qbittorrent: a group was stored (enabled) but its running main is still on the bridge network, so
    # no gluetun namespace was joined; the probe followed the stored group and failed every links.sync
    app, rt, _ = gate
    rt2 = SimpleNamespace(docker=ProbeDocker(), settings=rt.settings)
    rt2.docker.network_create(NET, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    rt2.docker.add_container("cs-prowlarr", project="cs-prowlarr", service="prowlarr", networks=[NET],
                             inspect_extra={"HostConfig": {"NetworkMode": NET}})  # fmt: skip
    result = probe_once(app, rt2)
    assert result.ok, result.detail
    rt2.docker.containers["cs-prowlarr"].inspect_extra = {"HostConfig": {"NetworkMode": "container:" + "0" * 64}}
    result = probe_once(app, rt2)  # in a gluetun's namespace: the sidecar is probed (and is missing)
    assert not result.ok and result.detail == "vpn sidecar: container cs-vpn-gluetun does not exist"
