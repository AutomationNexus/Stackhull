"""install/remove/redeploy allocate and release ports and addresses."""

from __future__ import annotations

import ipaddress
import json

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.core import jobs
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle import alloc, stack_net
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app
from stackhull.lifecycle.remove import remove_app

MANIFEST = """
id: web
name: Web
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/web
    tag: "1"
    runs_as: image
    web_port: 21000
    ports:
{ports}
own_login: true
auth: {{ default: sso, allowed: [sso] }}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ http: {{ container: main, port: 1, path: / }}, timeout: 3 }}
"""


@pytest.fixture
def server():
    srv, port = serve()
    yield srv
    srv.shutdown()


def make(life, server, tmp_path, ports=("      - { container: 6881, proto: tcp, default_host: 6881 }",)):
    root = tmp_path / "apps" / "web"
    root.mkdir(parents=True)
    text = MANIFEST.format(ports="\n".join(ports) if ports else "      []")
    text = text.replace("port: 1,", f"port: {server.server_address[1]},")
    (root / "app.yml").write_text(text, encoding="utf-8")
    return life.build()


def rows(rt, table="ports"):
    cur = rt.db.connection().execute(f"SELECT * FROM {table} WHERE app_id = 'web'")  # noqa: S608
    return [dict(r) for r in cur]


def host_ports(rt):
    return sorted({(r["host_port"], r["proto"]) for r in rows(rt)})


def test_install_takes_network_before_the_app_lock_and_allocates_at_step_three(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    assert jobs._KINDS["app.install"].locks({"app": "web"}, rt) == []
    assert install_module._locks({"app": "web"}, rt) == ["network", "app:web"]
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert "assign ports and IPs" in ctx.steps
    assert host_ports(rt) == [(6881, "tcp"), (21000, "tcp")]
    assert {r["family"] for r in rows(rt)} == {"v4", "v6"} or {r["family"] for r in rows(rt)} == {"v4"}


def test_a_failure_after_step_three_leaves_no_rows(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    rt.docker.fail_next("compose_up", ComposeResult(False, 1, ("boom",), 0.0))
    with pytest.raises(LifecycleError):
        install_app(StubCtx(rt), "web")
    assert rows(rt) == [] and rows(rt, "addresses") == []


@pytest.mark.parametrize(
    "text",
    [
        "Error response: Bind for 0.0.0.0:6881 failed: port is already allocated",
        "listen tcp4 0.0.0.0:6881: bind: address already in use",
    ],
)
def test_a_compose_up_race_names_the_port_and_releases_the_rows(life, server, tmp_path, text):
    rt = make(life, server, tmp_path)
    rt.docker.fail_next("compose_up", ComposeResult(False, 1, (text,), 0.0))
    with pytest.raises(LifecycleError, match="6881"):
        install_app(StubCtx(rt), "web")
    assert rows(rt) == []


def test_an_unrelated_compose_failure_keeps_the_generic_message(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    rt.docker.fail_next("compose_up", ComposeResult(False, 1, ("no space left on device",), 0.0))
    with pytest.raises(LifecycleError, match="compose up failed"):
        install_app(StubCtx(rt), "web")


def test_remove_releases_the_rows_only_after_compose_down(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    install_app(StubCtx(rt), "web")
    seen = []
    real = rt.docker.compose_down

    def down(*a, **k):
        seen.append(len(rows(rt)))  # the rows still exist while the stack comes down
        return real(*a, **k)

    rt.docker.compose_down = down
    ctx = StubCtx(rt)
    remove_app(ctx, "web")
    assert seen and seen[0] > 0
    assert rows(rt) == [] and rows(rt, "addresses") == []
    assert "released" in ctx.text
    assert jobs._KINDS["app.remove"].locks({"app": "web"}, rt) == ["network", "app:web"]


def test_a_failed_compose_down_keeps_the_rows(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    install_app(StubCtx(rt), "web")
    rt.docker.fail_next("compose_down", ComposeResult(False, 1, ("down failed",), 0.0))
    with pytest.raises(LifecycleError):
        remove_app(StubCtx(rt), "web")
    assert rows(rt) != []


def set_options(rt, options):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET options_json = ? WHERE id = 'web'", (json.dumps(options),))


def test_redeploy_releases_a_dropped_bind_and_allocates_an_added_one(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    install_app(StubCtx(rt), "web")
    bind = {"container": "main", "container_port": 6881, "proto": "tcp", "host_port": 7000, "family": "v4"}
    set_options(rt, {"network": {"binds": [bind]}})
    redeploy_app(StubCtx(rt), "web")
    assert host_ports(rt) == [(7000, "tcp"), (21000, "tcp")]
    assert {r["family"] for r in rows(rt) if r["host_port"] == 7000} == {"v4"}
    set_options(rt, {})
    redeploy_app(StubCtx(rt), "web")
    assert host_ports(rt) == [(6881, "tcp"), (21000, "tcp")]


def test_a_redeploy_clash_restores_the_previous_rows(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    install_app(StubCtx(rt), "web")
    before = rows(rt)
    bind = {"container": "main", "container_port": 6881, "proto": "tcp", "host_port": 8123, "family": "v4"}
    set_options(rt, {"network": {"binds": [bind]}})
    rt.docker.fail_next(
        "compose_up", ComposeResult(False, 1, ("Bind for 0.0.0.0:8123 failed: port is already allocated",), 0.0)
    )
    with pytest.raises(LifecycleError, match="8123"):
        redeploy_app(StubCtx(rt), "web")
    assert rows(rt) == before


def manifest_of(rt):
    return rt.registry.get("web")


def test_without_bind_restores_the_manifest_default_row(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    m = manifest_of(rt)
    bind = {"container": "main", "container_port": 6881, "proto": "tcp", "host_port": 7000, "family": "both"}
    opts = {"network": {"binds": [bind]}}
    got = alloc.desired_binds(m, opts, "lan", rt.settings)
    assert {b.host_port for b in got if b.container_port == 6881} == {7000}
    back = alloc.desired_binds(m, alloc.without_bind(opts, "main", 6881, "tcp"), "lan", rt.settings)
    assert {b.host_port for b in back if b.container_port == 6881} == {6881}


def test_without_bind_with_default_host_null_leaves_no_row(life, server, tmp_path):
    rt = make(life, server, tmp_path, ports=("      - { container: 6881, proto: tcp, default_host: null }",))
    m = manifest_of(rt)
    assert [b for b in alloc.desired_binds(m, {}, "lan", rt.settings) if b.container_port == 6881] == []
    bind = {"container": "main", "container_port": 6881, "proto": "tcp", "host_port": 7000, "family": "v4"}
    opts = {"network": {"binds": [bind]}}
    assert [b.host_port for b in alloc.desired_binds(m, opts, "lan", rt.settings) if b.container_port == 6881] == [7000]
    gone = alloc.without_bind(opts, "main", 6881, "tcp")
    assert [b for b in alloc.desired_binds(m, gone, "lan", rt.settings) if b.container_port == 6881] == []


def test_docker_and_host_probes_run_outside_the_db_write_transaction(life, server, tmp_path, monkeypatch):
    rt = make(life, server, tmp_path)
    install_app(StubCtx(rt), "web")
    seen = []

    def spy(name):
        real = getattr(rt.docker, name)

        def call(*a, **kw):
            seen.append((name, rt.db.connection().in_transaction))
            return real(*a, **kw)

        monkeypatch.setattr(rt.docker, name, call)

    for name in ("list_containers", "inspect_container", "network_inspect"):
        spy(name)
    alloc.allocate_app(rt, manifest_of(rt), {"network": {"static_v4": "auto"}}, "lan")
    assert {n for n, _ in seen} >= {"list_containers", "network_inspect"}
    assert not any(held for _, held in seen)
    assert [r["family"] for r in rows(rt, "addresses")] == ["v4"]


def test_the_dry_render_plan_reads_the_persisted_auto_address(life, server, tmp_path):
    """A redeploy reuses an ``auto`` address, so the options dry render must read the same row."""
    rt = make(life, server, tmp_path)
    m, opts = manifest_of(rt), {"network": {"static_v4": "auto"}}
    alloc.allocate_app(rt, m, opts, "lan")
    stored = {(r["container"], r["family"]): r["address"] for r in rows(rt, "addresses")}
    plan = alloc.rendered_plan(rt, m, opts, "lan")
    assert plan.addresses == {"main": {"v4": stored[("main", "v4")]}}  # not none: the redeploy renders this address
    assert plan.binds == tuple(alloc.desired_binds(m, opts, "lan", rt.settings))  # the same binds allocate_app wrote


def test_the_dry_render_plan_normalizes_a_literal_address(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    plan = alloc.rendered_plan(rt, manifest_of(rt), {"network": {"static_v4": " 172.30.0.9 "}}, "lan")
    assert plan.addresses == {"main": {"v4": "172.30.0.9"}}  # ipam.allocate_address's canonical form


# --- the internal sidecar network's subnets ---------------------------------------------

SIDECAR_MANIFEST = MANIFEST.replace("exposure:", "sidecars:\n  cache:\n    image: example.com/cache\n    tag: \"1\"\n    runs_as: image\n"
                                    "capabilities: [vpn]\nexposure:", 1)
VPN_ON = {"vpn": {"enabled": True, "provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}}


def sidecar_app(life, server, tmp_path):
    root = tmp_path / "apps" / "web"
    root.mkdir(parents=True)
    text = SIDECAR_MANIFEST.format(ports="      []").replace("port: 1,", f"port: {server.server_address[1]},")
    (root / "app.yml").write_text(text, encoding="utf-8")
    rt = life.build()
    return rt, rt.registry.get("web")


def test_a_vpn_app_with_sidecars_gets_stable_subnets_clear_of_the_cs_network(life, server, tmp_path):
    rt, m = sidecar_app(life, server, tmp_path)
    alloc.allocate_app(rt, m, VPN_ON, "lan")
    first = alloc.vpn_subnets(rt.db, "web")
    assert len(first) == (2 if rt.settings.network.v6_mode != "off" else 1) and first[0].startswith("10.")
    assert str(rt.settings.network.v4_subnet) != first[0]
    alloc.allocate_app(rt, m, VPN_ON, "lan")  # a redeploy keeps them: the network may already exist
    assert alloc.vpn_subnets(rt.db, "web") == first
    alloc.allocate_app(rt, m, {}, "lan")  # off: released with the other rows
    assert alloc.vpn_subnets(rt.db, "web") == ()
    alloc.allocate_app(rt, m, VPN_ON, "lan")
    first = alloc.vpn_subnets(rt.db, "web")
    saved = alloc.save_rows(rt.db, "web")
    alloc.release_app(rt.db, "web")
    assert alloc.vpn_subnets(rt.db, "web") == ()
    alloc.restore_rows(rt.db, "web", saved)
    assert alloc.vpn_subnets(rt.db, "web") == first


def test_an_app_without_sidecars_or_without_the_vpn_gets_none(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    alloc.allocate_app(rt, rt.registry.get("web"), VPN_ON, "lan")
    assert alloc.vpn_subnets(rt.db, "web") == ()


# -- statics live on the app's stack network once ``stack_networks`` has a row for its stack


def _stack_row(rt, stack="manage"):
    stack_net.allocate_all(rt)
    stack_net.set_phase(rt.db, "done")  # the migration finished: an app with no ledger row is on its stack net
    return stack_net.get(rt.db, stack)


def _upper(row, host=200):
    return str(ipaddress.ip_network(row["v4_subnet"])[host])


def _web(rt):
    return rt.registry.get("web")


def test_empty_options_request_no_address_and_write_no_rows(life, server, tmp_path):
    assert alloc.requested_addresses({}) == {} and alloc.requested_addresses({"network": {}}) == {}
    rt = make(life, server, tmp_path)
    _stack_row(rt)
    alloc.allocate_app(rt, _web(rt), {}, "lan")
    assert rows(rt, "addresses") == []


def test_a_literal_static_is_written_on_the_stack_network(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    row = _stack_row(rt)
    addr = _upper(row)
    plan = alloc.allocate_app(rt, _web(rt), {"network": {"static_v4": addr}}, "lan")
    assert plan.addresses == {"main": {"v4": addr}}
    assert [(r["network"], r["address"]) for r in rows(rt, "addresses")] == [("cs-manage", addr)]
    assert alloc.rendered_plan(rt, _web(rt), {"network": {"static_v4": "auto"}}, "lan").addresses == {"main": {"v4": addr}}


def test_auto_allocates_inside_the_stack_subnet_and_is_kept(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    row = _stack_row(rt)
    opts = {"network": {"static_v4": "auto"}}
    first = alloc.allocate_app(rt, _web(rt), opts, "lan").addresses["main"]["v4"]
    assert ipaddress.ip_address(first) in ipaddress.ip_network(row["v4_subnet"])
    assert alloc.allocate_app(rt, _web(rt), opts, "lan").addresses["main"]["v4"] == first


def test_an_address_outside_the_stack_subnet_is_refused(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    _stack_row(rt)
    other = _upper(stack_net.get(rt.db, "arr"))
    with pytest.raises(alloc.AllocationError):
        alloc.allocate_app(rt, _web(rt), {"network": {"static_v4": other}}, "lan")
    with pytest.raises(alloc.AllocationError):  # the core subnet is no longer the one that counts
        alloc.allocate_app(rt, _web(rt), {"network": {"static_v4": "172.30.0.200"}}, "lan")
    assert rows(rt, "addresses") == []
    assert alloc.validate_network_options(rt, _web(rt), {"static_v4": other}).get("network.static_v4")


def test_a_v6_static_errors_when_the_stack_network_has_no_v6(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    rt.db.connection().execute(
        "INSERT INTO stack_networks VALUES ('manage','cs-manage','10.89.5.0/24','10.89.5.1',NULL,NULL,'x')")
    stack_net.set_phase(rt.db, "done")
    with pytest.raises(alloc.AllocationError, match="no v6 subnet"):
        alloc.allocate_app(rt, _web(rt), {"network": {"static_v6": "auto"}}, "lan")


def test_with_no_stack_row_the_core_network_still_carries_the_static(life, server, tmp_path):
    rt = make(life, server, tmp_path)
    plan = alloc.allocate_app(rt, _web(rt), {"network": {"static_v4": "172.30.0.200"}}, "lan")
    assert plan.addresses == {"main": {"v4": "172.30.0.200"}}
    assert [r["network"] for r in rows(rt, "addresses")] == [rt.settings.network.name]


def test_app_network_follows_the_migration_not_the_mere_existence_of_a_row(life, server, tmp_path):
    from types import SimpleNamespace

    rt = make(life, server, tmp_path)
    m = _web(rt)
    stack_net.allocate_all(rt)
    core = rt.settings.network.name
    assert stack_net.app_network(rt.db, m) is None  # rows exist, phase pending, no app row
    assert alloc._static_net(rt, m)[0] == core
    for status, want in (("segmented", "cs-manage"), ("rolled_back", None), ("failed", None), ("pending", None)):
        stack_net.set_app_state(rt.db, "web", "manage", "cs-manage", status)
        assert stack_net.app_network(rt.db, m) == want, status
        assert alloc._static_net(rt, m)[0] == (want or core)
    rt.db.connection().execute("DELETE FROM net_segmentation")
    stack_net.set_phase(rt.db, "done")
    assert stack_net.app_network(rt.db, m) == "cs-manage"
    stack_net.set_app_state(rt.db, "web", "manage", "cs-manage", "failed")
    assert stack_net.app_network(rt.db, m) is None  # a failed move stays on core even when the phase is done
    assert stack_net.app_network(rt.db, SimpleNamespace(id="traefik", group="builtin")) is None
    assert stack_net.app_network(rt.db, SimpleNamespace(id="x", group="nosuchstack")) is None
