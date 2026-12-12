"""The migration's edge preflight (s5 skips it, s6 guards the edge ports, the dry-run predicts both)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _cutover_helpers import build_world
from _edge_helpers import DUMPER, EDGE, calls, edge_world

from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle import alloc, records
from stackhull.lifecycle.edge import edge_apps
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.migrate import cutover, edge
from stackhull.migrate.steps import s06_edge

APPS = Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps"
NET = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip


def published(*ports: int) -> dict:
    """An inspect ``NetworkSettings.Ports`` block publishing ``ports`` on all addresses."""
    return {"NetworkSettings": {"Networks": {}, "Ports": {f"{p}/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(p)}] for p in ports}}}


@pytest.fixture
def rt(life, tmp_path):
    """A runtime with the bundled registry and the default mail entrypoints (25, 587, 465, 993)."""
    (tmp_path / "apps").mkdir()
    rt = life.build()
    rt.registry = Registry.load(APPS)
    rt.bootstrap = SimpleNamespace(port=8800)
    rt.settings = Settings.model_validate({"network": NET, "edge": {"domain": "example.com"}})
    return rt


# -- Scope 1: s5 skips the entrypoint preflight; every other caller keeps it


def test_s5_brings_up_a_routes_tcp_app_while_v1_traefik_publishes_its_entrypoints(rt):
    rt.docker.add_container("Traefik", inspect_extra=published(80, 443, 25, 465, 587, 993))  # v1's edge: unlabelled
    plan = alloc.allocate_app(rt, rt.registry.get("stalwart"), {}, "domain", edge_preflight=False)
    assert plan is not None


def test_a_non_migration_stalwart_install_with_a_foreign_25_holder_is_still_refused(rt):
    rt.docker.add_container("postfix", inspect_extra=published(25))
    with pytest.raises(alloc.AllocationError, match="25"):
        alloc.allocate_app(rt, rt.registry.get("stalwart"), {}, "domain")


def test_cutover_bring_up_passes_edge_preflight_false(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    seen = []
    real = alloc.allocate_app
    monkeypatch.setattr(alloc, "allocate_app", lambda *a, **k: seen.append(k) or real(*a, **k))
    cutover.cutover(x.env, x.app)
    assert seen and all(k.get("edge_preflight") is False for k in seen)


# -- Scope 2: s6 allocates Traefik's binds, the mail entrypoints included, after v1's edge stops


def s5_adopted(rt, *ids):
    """Record ``ids`` as s5 leaves them: installed, routed through the edge."""
    for app_id in ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="domain", auth_mode="sso")
        records.mark_installed(rt.db, app_id, 1)


def test_s6_sees_the_apps_s5_adopted_and_binds_their_entrypoints(rt):
    s5_adopted(rt, "stalwart")
    assert "stalwart" in {a.manifest.id for a in edge_apps(rt)}
    traefik = rt.registry.get("traefik")
    rt.docker.add_container("Traefik", status="exited", inspect_extra=published(80, 443, 25, 465, 993))  # v1's, stopped
    plan = alloc.allocate_app(rt, traefik, {}, traefik.exposure.default)
    assert {25, 465, 993} <= {b.host_port for b in plan.binds}


@pytest.mark.parametrize("port", [25, 465, 993])
def test_s6_refuses_when_a_foreign_holder_keeps_a_mail_port(rt, port):
    s5_adopted(rt, "stalwart")
    rt.docker.add_container("postfix", inspect_extra=published(port))
    traefik = rt.registry.get("traefik")
    with pytest.raises(alloc.AllocationError, match=str(port)):
        alloc.allocate_app(rt, traefik, {}, traefik.exposure.default)


@pytest.fixture
def ex(life, tmp_path, monkeypatch):
    """The step 6 world of ``test_migrate_edge`` with the TLS and HTTP seams stubbed."""
    w = edge_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(edge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(edge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(edge, "http_status", lambda a, p, host: 200)
    monkeypatch.setattr(edge, "clock", lambda: 0.0)
    return w


def test_s6_fails_and_its_undo_restores_v1s_edge_when_traefik_cannot_bind_25(ex, monkeypatch):
    def apply_edge(ctx):  # what install_app(traefik) raises when allocate_app refuses 25/tcp
        raise LifecycleError("traefik: host port 25/tcp is in use by the container postfix")

    monkeypatch.setattr(edge.lifecycle_edge, "apply_edge", apply_edge)
    with pytest.raises(LifecycleError, match="25/tcp"):
        s06_edge.do(ex.env)
    assert [n for _, n in calls(ex, "v1_stop")] == [EDGE, DUMPER]
    s06_edge.undo(ex.env)
    assert [n for _, n in calls(ex, "v1_start")] == [EDGE, DUMPER]
    assert all(ex.docker.containers[n].status == "running" for n in (EDGE, DUMPER))


# -- Scope 3: the dry-run predicts both: no clash at s5 from v1's edge, a foreign holder blocks s6


def dry_run_with_stalwart(tmp_path, *, foreign=None, listener=None, edge_ports=(80, 443, 25, 465, 993)):
    """Run the dry-run on a v1 host whose Traefik publishes the mail ports, plus an optional foreign holder."""
    from test_migrate_dryrun import build_v1, go
    from v1_fixture import add_app

    fx = build_v1(tmp_path)
    (fx.config_root / "Stalwart").mkdir()
    add_app(fx, "Stalwart", mounts=((fx.config_root / "Stalwart", "/opt/stalwart"),))
    fx.docker.containers["Traefik"].inspect_extra["NetworkSettings"] = {"Networks": {}, **published(*edge_ports)["NetworkSettings"]}
    if foreign:
        fx.docker.add_container(foreign[0], inspect_extra=published(foreign[1]))
    if listener:
        fx.outputs["ss -Htlnp"] = (0, f'LISTEN 0 128 0.0.0.0:{listener} 0.0.0.0:* users:(("master",pid=901,fd=13))')
    return go(fx, tmp_path)


def held(rep):
    return [b for b in rep.blockers if b["code"] == "edge_port_held"]


def test_the_dry_run_does_not_flag_v1_traefiks_edge_ports(tmp_path):
    rep = dry_run_with_stalwart(tmp_path)
    assert held(rep) == []
    assert {25, 465, 993, 80, 443} <= set(rep.sections[4].data["edge_ports"]["ports"])


@pytest.mark.parametrize(("foreign", "listener", "port"), [(("postfix", 25), None, 25), (None, 993, 993)])
def test_a_foreign_mail_port_holder_is_a_step_6_blocker(tmp_path, foreign, listener, port):
    edge_ports = (80, 443) if listener else (80, 443, 25, 465, 993)  # a v1-published port's listener is its docker-proxy
    rep = dry_run_with_stalwart(tmp_path, foreign=foreign, listener=listener, edge_ports=edge_ports)
    blocks = held(rep)
    assert blocks and all(b["section"] == 5 and b["message"].startswith("step 6:") for b in blocks)
    assert any(f"{port}/tcp" in b["message"] for b in blocks)


def test_apply_agrees_with_the_dry_run(rt):
    """s5 passes with v1's Traefik holding the ports (no dry-run blocker); s6's allocation refuses what the dry-run blocked."""
    rt.docker.add_container("Traefik", inspect_extra=published(25, 465, 993))
    alloc.allocate_app(rt, rt.registry.get("stalwart"), {}, "domain", edge_preflight=False)
    rt.docker.containers["Traefik"].status = "exited"  # s6 stops v1's edge
    s5_adopted(rt, "stalwart")
    traefik = rt.registry.get("traefik")
    alloc.allocate_app(rt, traefik, {}, traefik.exposure.default)
    rt.docker.add_container("postfix", inspect_extra=published(25))
    with pytest.raises(alloc.AllocationError, match="25"):
        alloc.allocate_app(rt, traefik, {}, traefik.exposure.default)
