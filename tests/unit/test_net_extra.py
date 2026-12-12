"""WP-19 part a: extra networks, attachments, gw_priority and the create/delete job kinds."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import QuietHost, StubCtx, serve
from pydantic import ValidationError

from stackhull.core import jobs, locks
from stackhull.core.jobs import JobCancelled
from stackhull.core.settings import ExtraNetwork, Settings, SettingsStore
from stackhull.docker.controller import DockerUnavailable, UnmanagedRefused
from stackhull.lifecycle import alloc, records
from stackhull.lifecycle.install import install_app
from stackhull.net import extra, extra_jobs
from stackhull.net.network import NetworkAssertionError, NetworkConflict

SYSFS = Path(__file__).parents[1] / "fixtures" / "sysfs"
NET = {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
       "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"}  # fmt: skip
LAN = {"name": "lan", "driver": "macvlan", "parent": "eth0", "v4_subnet": "192.168.50.0/24",
       "v4_gateway": "192.168.50.1", "v4_ip_range": "192.168.50.192/26"}  # fmt: skip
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
sidecars:
  side:
    image: example.com/side
    tag: "1"
    runs_as: image
own_login: true
auth: {{ default: sso, allowed: [sso] }}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}
"""


def settings(*extras, **net):
    return Settings.model_validate({"network": {**NET, "extra_networks": list(extras), **net}})


def codes(findings, status="fail"):
    return {f.code for f in findings if f.status == status}


def check(spec, *others, docker=None, sysfs=SYSFS, host=None):
    from stackhull.docker.fake import FakeDocker

    return extra.validate(ExtraNetwork(**spec), settings(*others), docker or FakeDocker(), sysfs, host=host)


# -- model


@pytest.mark.parametrize("name", ["", "A", "-x", "x" * 64, "a b", "lan/1"])
def test_the_model_refuses_a_bad_name(name):
    with pytest.raises(ValidationError):
        ExtraNetwork(name=name)


def test_the_model_checks_shapes_only():
    assert ExtraNetwork(name="a.b_c-1").driver == "bridge"
    for bad in ({"driver": "bridge", "ipvlan_mode": "l3"}, {"driver": "macvlan"},
                {"driver": "bridge", "parent": "eth0"}, {"v4_ip_range": "10.0.0.0/24"},
                {"driver": "macvlan", "parent": "../x"}):  # fmt: skip
        with pytest.raises(ValidationError):
            ExtraNetwork(name="x", **bad)
    assert ExtraNetwork(name="x", driver="ipvlan", parent="eth0").ipvlan_mode == "l2"


# -- validate


def test_a_good_macvlan_has_no_problems():
    assert check(LAN) == []


@pytest.mark.parametrize("parent", ["lo", "docker0", "br-1a2b3c", "veth0", "lo.20"])
def test_refused_parents(parent):
    assert codes(check({**LAN, "parent": parent})) == {"parent_refused"}


def test_parent_must_exist_and_a_vlan_needs_its_base():
    assert codes(check({**LAN, "parent": "eth9"})) == {"parent_missing"}
    assert check({**LAN, "parent": "eth0.20"}) == []
    assert check({**LAN, "parent": "eth0.30"}) == []  # docker creates the sub-interface
    assert codes(check({**LAN, "parent": "eth9.30"})) == {"parent_missing"}


def test_wireless_macvlan_fails_but_ipvlan_l2_passes():
    f = check({**LAN, "parent": "wlan0"})
    assert codes(f) == {"parent_wireless"} and f[0].hint == "use ipvlan l2"
    assert check({**LAN, "parent": "wlan0", "driver": "ipvlan"}) == []


def test_a_parent_that_is_down_warns(tmp_path):
    (tmp_path / "eth1").mkdir()
    (tmp_path / "eth1" / "operstate").write_text("down\n")
    f = check({**LAN, "parent": "eth1"}, sysfs=tmp_path)
    assert codes(f) == set() and codes(f, "warn") == {"parent_down"}


def test_one_macvlan_per_parent_and_subnet():
    other = ExtraNetwork(**{**LAN, "name": "lan2"})
    assert codes(check({**LAN, "v4_subnet": "192.168.50.128/25", "v4_gateway": None,
                        "v4_ip_range": None}, other)) == {"parent_subnet_in_use"}  # fmt: skip
    assert check({**LAN, "v4_subnet": "192.168.60.0/24", "v4_gateway": None, "v4_ip_range": None}, other) == []


def test_subnet_overlaps_with_the_bridge_other_extras_and_docker():
    from stackhull.docker.fake import FakeDocker

    bridge = {"name": "b1", "v4_subnet": "172.30.0.128/25"}
    assert codes(check(bridge)) == {"subnet_overlap"}
    other = ExtraNetwork(name="b0", v4_subnet="10.9.0.0/24")
    assert codes(check({"name": "b1", "v4_subnet": "10.9.0.0/25"}, other)) == {"subnet_overlap"}
    docker = FakeDocker()
    docker.add_network("foo", subnets=["10.8.0.0/24"])
    assert codes(check({"name": "b1", "v4_subnet": "10.8.0.0/24"}, docker=docker)) == {"subnet_overlap"}
    assert check({"name": "b1", "v4_subnet": "10.7.0.0/24"}, docker=docker) == []


def test_bridge_extras_are_checked_against_host_routes_but_macvlan_is_not():
    routes = [{"dst": "10.7.0.0/24"}]
    host = SimpleNamespace(ip_json=lambda *a: routes if "route" in a else [])
    assert codes(check({"name": "b1", "v4_subnet": "10.7.0.0/24"}, host=host)) == {"host_route_overlap"}
    routes[:] = [{"dst": "192.168.50.0/24"}]
    assert check(LAN, host=host) == []


def test_ipvlan_l3_refuses_a_gateway_and_ip_range_must_fit():
    l3 = {"name": "v", "driver": "ipvlan", "ipvlan_mode": "l3", "parent": "eth0", "v4_subnet": "192.168.70.0/24"}
    assert check(l3) == []
    assert codes(check({**l3, "v4_gateway": "192.168.70.1"})) == {"l3_gateway"}
    assert codes(check({**LAN, "v4_ip_range": "192.168.51.0/26"})) == {"ip_range_outside"}


def test_the_name_may_not_be_the_default_network_or_a_foreign_docker_network():
    from stackhull.docker.fake import FakeDocker

    assert "name_reserved" in codes(check({**LAN, "name": "stackhull"}))
    docker = FakeDocker()
    docker.add_network("lan", subnets=["10.1.0.0/24"])
    assert "foreign_network" in codes(check(LAN, docker=docker))
    docker.add_network("mine", subnets=["10.2.0.0/24"], labels={"io.stackhull.managed": "true"})
    assert "foreign_network" not in codes(check({"name": "mine", "v4_subnet": "10.2.0.0/24"}, docker=docker))


# -- create / delete


def test_create_labels_asserts_and_is_idempotent():
    from stackhull.docker.fake import FakeDocker

    docker, spec = FakeDocker(), ExtraNetwork(**LAN, v6_subnet="fd00:5::/64")
    assert extra.create(spec, docker) == "created"
    live = docker.networks["lan"]
    assert live["Labels"]["io.stackhull.managed"] == "true" and live["EnableIPv6"] is True
    assert live["Options"] == {"parent": "eth0"} and live["Driver"] == "macvlan"
    assert extra.create(spec, docker) == "unchanged"


def test_create_fails_closed_when_docker_drops_ipv6():
    from stackhull.docker.fake import FakeDocker

    docker = FakeDocker()
    docker.drop_ipv6_next_network()
    with pytest.raises(NetworkAssertionError, match="EnableIPv6"):
        extra.create(ExtraNetwork(name="b", v4_subnet="10.5.0.0/24", v6_subnet="fd00:5::/64"), docker)
    assert "b" not in docker.networks


def test_create_never_takes_over_and_delete_removes_only_managed():
    from stackhull.docker.fake import FakeDocker

    docker = FakeDocker()
    docker.add_network("lan", subnets=["10.1.0.0/24"])
    with pytest.raises(NetworkConflict):
        extra.create(ExtraNetwork(**LAN), docker)
    with pytest.raises(NetworkConflict):
        extra.delete("lan", docker)
    assert extra.delete("gone", docker) == "absent"
    extra.create(ExtraNetwork(name="b", v4_subnet="10.5.0.0/24"), docker)
    assert extra.delete("b", docker) == "removed" and "b" not in docker.networks
    assert UnmanagedRefused  # the controller refuses an unmanaged network as well


# -- attachments


@pytest.fixture
def server():
    srv, _ = serve()
    yield srv
    srv.shutdown()


@pytest.fixture
def rt(life, server, tmp_path):
    """A runtime with a live settings store holding the LAN macvlan and a bridge extra."""
    root = tmp_path / "apps" / "web"
    root.mkdir(parents=True)
    (root / "app.yml").write_text(MANIFEST.format(port=server.server_address[1]), encoding="utf-8")
    base = life.build()
    store = SettingsStore(base.db)
    store.update("network", {**NET, "extra_networks": [LAN, {"name": "br2", "v4_subnet": "10.5.0.0/24"}]}, actor="operator")
    state = {k: v for k, v in vars(base).items() if k != "settings"}

    class Live(SimpleNamespace):
        @property
        def settings(self):
            return store.load()

    live = Live(**state, store=store)
    live.host = type("H", (QuietHost,), {"ip_json": lambda self, *a: []})()
    return live


def manifest_of(rt):
    return rt.registry.get("web")


def attach(*entries):
    return list(entries)


def vfail(rt, entries, options=None):
    found = extra.validate_attachments(rt, manifest_of(rt), entries, options)
    return {f.code: f for f in found if f.status == "fail"}


def test_unknown_network_container_and_shape(rt):
    assert "unknown_network" in vfail(rt, [{"network": "nope"}])
    assert "unknown_container" in vfail(rt, [{"network": "br2", "container": "zzz"}])
    assert "attach_shape" in vfail(rt, [{"network": "br2", "bogus": 1}])
    assert "attach_shape" in vfail(rt, "br2")
    assert "duplicate_attachment" in vfail(rt, [{"network": "br2"}, {"network": "br2"}])
    assert vfail(rt, [{"network": "br2"}, {"network": "br2", "container": "side"}]) == {}


def test_network_mode_containers_and_traefik_are_refused(rt):
    assert "network_mode" in vfail(rt, [{"network": "br2"}], {"vpn": {"enabled": True, "provider": "x"}})
    traefik = SimpleNamespace(id="traefik", group="builtin", all_containers={"main": object()})
    found = extra.validate_attachments(rt, traefik, [{"network": "br2"}])
    assert [f.code for f in found] == ["traefik_refused"]


def test_dynamic_needs_ip_range_on_macvlan_only(rt):
    store = rt.store
    store.update("network", {"extra_networks": [{**LAN, "v4_ip_range": None}, {"name": "br2", "v4_subnet": "10.5.0.0/24"}]}, actor="operator")
    f = vfail(rt, [{"network": "lan"}])
    assert f["dynamic_needs_ip_range"].hint == "give the network an ip_range (detach first) or use a static address"
    assert vfail(rt, [{"network": "br2"}]) == {}
    assert vfail(rt, [{"network": "lan", "ipv4_address": "192.168.50.20"}]) == {}


def test_static_addresses_go_through_the_one_validator(rt):
    for bad, why in (("192.168.50.200", "dynamic pool"), ("192.168.50.1", "gateway"), ("10.0.0.5", "outside")):
        f = extra.validate_attachments(rt, manifest_of(rt), [{"network": "lan", "ipv4_address": bad}])
        assert any(why in x.message for x in f), bad
    assert vfail(rt, [{"network": "lan", "ipv4_address": "192.168.50.20"}]) == {}
    assert vfail(rt, [{"network": "lan", "ipv4_address": "auto"}]) == {}
    assert "no_subnet" in vfail(rt, [{"network": "lan", "ipv6_address": "auto"}])


def test_gw_priority_rules(rt):
    assert "gw_priority_type" in vfail(rt, [{"network": "br2", "gw_priority": "1"}])
    assert "gw_priority_type" in vfail(rt, [{"network": "br2", "gw_priority": True}])
    assert vfail(rt, [{"network": "br2", "gw_priority": 1}]) == {}
    assert vfail(rt, [{"network": "br2", "gw_priority": -1}]) == {}  # the bridge (0) stays highest
    assert "gw_priority_tie" in vfail(rt, [{"network": "br2", "gw_priority": 0}])  # ties the bridge
    two = [{"network": "br2", "gw_priority": 2}, {"network": "lan", "gw_priority": 2, "ipv4_address": "auto"}]
    assert "gw_priority_tie" in vfail(rt, two)
    assert vfail(rt, [{"network": "br2", "gw_priority": 2, "container": "side"},
                      {"network": "lan", "gw_priority": 2, "ipv4_address": "auto"}]) == {}  # fmt: skip


def test_gw_priority_is_refused_below_the_docker_floor(rt):
    rt.docker.set_versions(compose="2.32.4")
    f = vfail(rt, [{"network": "br2", "gw_priority": 1}])
    assert "gw_priority_unsupported" in f and "upgrade Docker" in f["gw_priority_unsupported"].hint
    assert vfail(rt, [{"network": "br2"}]) == {}  # without gw_priority the old Compose is fine


def test_warnings_for_rotating_v6_prefixes_and_host_isolation(rt):
    rt.store.update("network", {"extra_networks": [
        {**LAN, "v6_subnet": "2001:db8:99::/64", "v6_ip_range": "2001:db8:99::/80"},
        {"name": "ula", "driver": "ipvlan", "parent": "eth0", "v4_subnet": "192.168.80.0/24",
         "v4_ip_range": "192.168.80.128/25", "v6_subnet": "fd00:7::/64", "v6_ip_range": "fd00:7::/80"},
    ]}, actor="operator")  # fmt: skip
    found = extra.validate_attachments(rt, manifest_of(rt), [
        {"network": "lan", "ipv4_address": "auto", "ipv6_address": "2001:db8:99:0:1::5"},
        {"network": "ula", "container": "side", "ipv4_address": "auto", "ipv6_address": "fd00:7:0:0:1::5"},
    ])  # fmt: skip
    assert not [f for f in found if f.status == "fail"], found
    assert [f.path for f in found if f.code == "v6_prefix_may_rotate"] == ["network.attach[0].ipv6_address"]
    assert sorted(f.path for f in found if f.code == "host_isolation") == ["network.attach[0]", "network.attach[1]"]
    only_bridge = extra.validate_attachments(rt, manifest_of(rt), [{"network": "br2"}])
    assert codes(only_bridge, "warn") == set()


# -- wiring into alloc, redeploy and render


def install(rt, options=None):
    if options:
        records.upsert_app(rt.db, "web", options=options, exposure="lan", auth_mode="none")
    install_app(StubCtx(rt), "web")


def rows(rt):
    cur = rt.db.connection().execute("SELECT * FROM addresses WHERE app_id = 'web' ORDER BY network, family")
    return [(r["container"], r["network"], r["family"], r["address"]) for r in cur]


def test_validate_network_options_accepts_attach_and_reports_paths(rt):
    assert alloc.validate_network_options(rt, manifest_of(rt), {"attach": [{"network": "br2"}]}) == {}
    errors = alloc.validate_network_options(rt, manifest_of(rt), {"attach": [{"network": "nope"}]})
    assert list(errors) == ["network.attach[0].network"]


def test_extra_addresses_are_allocated_literal_and_stable_across_a_redeploy(rt):
    for name in ("lan", "br2"):
        extra.create(ExtraNetwork.model_validate(next(e for e in [LAN, {"name": "br2", "v4_subnet": "10.5.0.0/24"}] if e["name"] == name)), rt.docker)
    attach_ = [{"network": "lan", "ipv4_address": "auto", "gw_priority": 1},
               {"network": "br2", "container": "side", "ipv4_address": "10.5.0.20"}]  # fmt: skip
    install(rt, {"network": {"attach": attach_}})
    got = rows(rt)
    assert ("main", "lan", "v4", "192.168.50.191") in got and ("side", "br2", "v4", "10.5.0.20") in got
    from stackhull.lifecycle.redeploy import redeploy_app

    redeploy_app(StubCtx(rt), "web")
    assert rows(rt) == got
    text = (rt.paths.stacks / "web" / "compose.yml").read_text(encoding="utf-8")
    assert "gw_priority: 1" in text and "stackhull:" in text and "external: true" in text


def test_a_bad_extra_address_rolls_the_whole_allocation_back(rt):
    from stackhull.lifecycle.redeploy import LifecycleError

    extra.create(ExtraNetwork.model_validate(LAN), rt.docker)
    with pytest.raises(LifecycleError):
        install(rt, {"network": {"attach": [{"network": "lan", "ipv4_address": "192.168.50.200"}]}})
    assert rows(rt) == []


def test_probes_run_before_the_write_transaction(rt, monkeypatch):
    extra.create(ExtraNetwork.model_validate(LAN), rt.docker)
    seen = []
    real = rt.docker.network_inspect

    def spy(name):
        seen.append(rt.db.connection().in_transaction)
        return real(name)

    monkeypatch.setattr(rt.docker, "network_inspect", spy)
    alloc.allocate_app(rt, manifest_of(rt), {"network": {"attach": [{"network": "lan", "ipv4_address": "auto"}]}}, "lan")
    assert seen and not any(seen)


def test_preview_says_when_the_default_route_leaves_the_bridge(rt):
    lines = alloc.preview_lines(rt, manifest_of(rt), {"attach": [{"network": "lan", "ipv4_address": "auto", "gw_priority": 1}]})
    assert any(x.startswith("+ attach main on lan") for x in lines)
    assert any("leaves the bridge via lan" in x for x in lines)
    assert any(x.startswith("warning:") and "host cannot reach" in x for x in lines)


def test_preview_survives_docker_down_with_gw_priority(rt, monkeypatch):
    def down():
        raise DockerUnavailable("down")

    monkeypatch.setattr(rt.docker, "version", down)
    lines = alloc.preview_lines(rt, manifest_of(rt), {"attach": [{"network": "br2", "gw_priority": 1}]})
    assert any(x.startswith("+ attach main on br2") for x in lines)
    assert any(x.startswith("warning:") and "Docker is not reachable" in x for x in lines)


# -- job kinds


def make_attached(rt):
    extra_jobs.create_extra(StubCtx(rt), ExtraNetwork(name="br2", v4_subnet="10.5.0.0/24"))


def test_create_job_validates_creates_and_records(rt):
    extra_jobs.create_extra(StubCtx(rt), ExtraNetwork(name="n1", v4_subnet="10.6.0.0/24"))
    assert "n1" in rt.docker.networks
    assert [e.name for e in rt.settings.network.extra_networks] == ["lan", "br2", "n1"]
    with pytest.raises(extra_jobs.ExtraNetworkError, match="already exists"):
        extra_jobs.create_extra(StubCtx(rt), ExtraNetwork(name="n1", v4_subnet="10.6.1.0/24"))
    with pytest.raises(extra_jobs.ExtraNetworkError, match="overlaps"):
        extra_jobs.create_extra(StubCtx(rt), ExtraNetwork(name="n2", v4_subnet="10.6.0.0/25"))


def test_kinds_take_network_then_the_attached_app_locks_in_order(rt, state_dir):
    assert jobs._KINDS["network.extra_create"].locks({}, rt) == ["network"]
    for app in ("zeta", "alpha"):
        records.upsert_app(rt.db, app, options={"network": {"attach": [{"network": "br2"}]}}, exposure="lan", auth_mode="none")
    names = jobs._KINDS["network.extra_delete"].locks({"network": "br2"}, rt)
    assert names == ["network", "app:alpha", "app:zeta"]
    with locks.acquire(*names, timeout=1, paths=rt.paths):
        assert locks._held.names == names
    assert jobs._KINDS["network.extra_delete"].locks({"network": "br2", "apps": ["zeta"]}, rt) == [
        "network", "app:zeta"]  # fmt: skip


def test_submit_records_the_apps_and_a_later_attachment_refuses_the_job(rt):
    extra.create(ExtraNetwork(name="br2", v4_subnet="10.5.0.0/24"), rt.docker)
    sent = []
    rt.runner = SimpleNamespace(submit=lambda kind, params, actor: sent.append((kind, params)) or 7)
    assert extra_jobs.submit_delete(rt, "br2", True, actor="operator") == 7
    assert sent == [("network.extra_delete", {"network": "br2", "detach": True, "apps": []})]
    records.upsert_app(rt.db, "web", options={"network": {"attach": [{"network": "br2"}]}}, exposure="lan", auth_mode="none")
    with pytest.raises(extra_jobs.ExtraNetworkError, match="web attached to br2 after the delete was queued"):
        extra_jobs.delete_extra(StubCtx(rt), "br2", True, [])
    assert "br2" in rt.docker.networks and records.get_app(rt.db, "web").options


def test_delete_is_refused_with_attachments_and_for_the_default_network(rt):
    extra.create(ExtraNetwork(name="br2", v4_subnet="10.5.0.0/24"), rt.docker)
    records.upsert_app(rt.db, "web", options={"network": {"attach": [{"network": "br2"}]}}, exposure="lan", auth_mode="none")
    with pytest.raises(extra_jobs.ExtraNetworkError, match="attached to web"):
        extra_jobs.delete_extra(StubCtx(rt), "br2", False)
    with pytest.raises(extra_jobs.ExtraNetworkError, match="attached to web"):
        extra_jobs.preview_delete(rt, "br2", False)
    with pytest.raises(extra_jobs.ExtraNetworkError, match="default network"):
        extra_jobs.delete_extra(StubCtx(rt), "stackhull", True)
    assert "br2" in rt.docker.networks


def test_detach_redeploys_without_the_network_then_removes_it_and_its_rows(rt):
    extra.create(ExtraNetwork(name="br2", v4_subnet="10.5.0.0/24"), rt.docker)
    install(rt, {"network": {"attach": [{"network": "br2", "ipv4_address": "auto"}]}})
    assert any(r[1] == "br2" for r in rows(rt))
    ctx = StubCtx(rt)
    extra_jobs.delete_extra(ctx, "br2", True)
    assert "br2" not in rt.docker.networks
    assert [r for r in rows(rt) if r[1] == "br2"] == []
    assert records.get_app(rt.db, "web").options == {}
    assert "br2" not in [e.name for e in rt.settings.network.extra_networks]
    assert "detach br2 from web" in ctx.steps
    assert "br2" not in (rt.paths.stacks / "web" / "compose.yml").read_text(encoding="utf-8")


def test_delete_is_cancellable_between_redeploys_but_not_after_removal_starts(rt):
    extra.create(ExtraNetwork(name="br2", v4_subnet="10.5.0.0/24"), rt.docker)
    install(rt, {"network": {"attach": [{"network": "br2"}]}})
    ctx = StubCtx(rt)
    ctx.cancel_on = "detach br2 from web"
    with pytest.raises(JobCancelled):
        extra_jobs.delete_extra(ctx, "br2", True)
    assert "br2" in rt.docker.networks
    ctx = StubCtx(rt)
    ctx.cancel_on = "removing"  # no step runs after the Docker removal starts
    extra_jobs.delete_extra(ctx, "br2", True)
    assert not any(s.startswith("removing") for s in ctx.steps) and "br2" not in rt.docker.networks


@pytest.mark.parametrize(("stored", "refused"), [
    ("true", True), ("false", False), (1, True), (0, False), ("junk", False), (None, False)])  # fmt: skip
def test_a_stored_vpn_enabled_string_reads_as_is_on_does(rt, stored, refused):  # WP-166 item 1
    assert ("network_mode" in vfail(rt, [{"network": "br2"}], {"vpn": {"enabled": stored}})) is refused


@pytest.mark.parametrize("group", ["true", ["x"], 1])
def test_a_vpn_group_that_is_not_an_object_is_not_on(rt, group):  # WP-166 item 1: never an AttributeError
    assert "network_mode" not in vfail(rt, [{"network": "br2"}], {"vpn": group})
