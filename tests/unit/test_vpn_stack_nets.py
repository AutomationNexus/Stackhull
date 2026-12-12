"""The shared tunnel joins its members' stack networks (nets, aliases, firewall list, redeploy, doctor)."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_shared_vpn import MANAGED, member
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.core.jobs import JobConflict
from stackhull.lifecycle import shared_vpn, stack_net
from stackhull.net import preflight
from stackhull.render.compose import SharedMember, render_shared_vpn

srt = _srt
GROUP = {"provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
         "server_countries": ["Sweden"]}
SECRETS = frozenset({"wireguard_private_key", "wireguard_preshared_key"})


@pytest.fixture(autouse=True)
def _mounts(monkeypatch):
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)


def layout(monkeypatch, homes, provs=None):
    """Pin each app's stack network (``None`` = legacy) and its providers."""
    monkeypatch.setattr(stack_net, "app_network", lambda db, m: homes.get(m.id))
    monkeypatch.setattr(stack_net, "providers",
                        lambda rt, m: [SimpleNamespace(id=p) for p in (provs or {}).get(m.id, ())])


def test_member_nets_derive_from_home_and_provider_homes(srt, monkeypatch):
    core = srt.settings.network.name
    member(srt, "a")
    layout(monkeypatch, {"a": "cs-downloads", "b": "cs-arr", "c": None}, {"a": ["b", "c"]})
    assert shared_vpn._member(srt, "a").nets == tuple(sorted({"cs-downloads", "cs-arr", core}))
    layout(monkeypatch, {"a": "cs-downloads", "b": "cs-downloads"}, {"a": ["b"]})
    assert shared_vpn._member(srt, "a").nets == ("cs-downloads",)  # a provider on its own net appears once
    layout(monkeypatch, {}, {"a": ["b"]})
    assert shared_vpn._member(srt, "a").nets == (core,)  # legacy: core only


def test_legacy_nets_leave_the_render_untouched(srt):
    core = srt.settings.network.name
    base = [SharedMember("a"), SharedMember("b")]
    legacy = [SharedMember("a", nets=(core,)), SharedMember("b", nets=(core,))]
    one = render_shared_vpn(GROUP, base, srt.settings, SECRETS)
    two = render_shared_vpn(GROUP, legacy, srt.settings, SECRETS)
    assert one.render_hash == two.render_hash


def test_render_joins_each_net_with_its_members_aliases(srt):
    core = srt.settings.network.name
    ms = [SharedMember("a", nets=("cs-arr", core)), SharedMember("b", nets=("cs-arr", "cs-media", core))]
    doc = yaml.safe_load(render_shared_vpn(GROUP, ms, srt.settings, SECRETS).compose_yaml)
    nets = doc["services"][vpn.SHARED_SERVICE]["networks"]
    assert nets[core] == {"aliases": ["a", "b"]}
    assert nets["cs-arr"] == {"aliases": ["a", "b"]} and nets["cs-media"] == {"aliases": ["b"]}


def test_gluetun_env_never_lists_a_stack_subnet():
    o = vpn.VpnOptions.model_validate({**GROUP, "enabled": True, "lan_subnets": ["192.168.1.0/24"]})
    env = vpn.gluetun_env(o, ["172.20.0.0/24"], False, ["10.89.2.0/24"])
    assert env["FIREWALL_OUTBOUND_SUBNETS"] == "172.20.0.0/24,192.168.1.0/24"
    assert vpn.gluetun_env(o, ["172.20.0.0/24"]) == env  # the stack subnet was never listed either way


def test_gluetun_env_guard_drops_a_connected_subnet_and_logs(caplog):
    o = vpn.VpnOptions.model_validate({**GROUP, "enabled": True, "lan_subnets": ["192.168.1.0/24"]})
    with caplog.at_level(logging.WARNING):
        env = vpn.gluetun_env(o, ["172.20.0.0/24", "10.89.2.0/24"], False, ["10.89.2.0/24"])
    assert env["FIREWALL_OUTBOUND_SUBNETS"] == "172.20.0.0/24,192.168.1.0/24"
    assert sum("dropped a subnet" in r.message for r in caplog.records) == 1


def test_nets_drift_and_redeploy_submit(srt, monkeypatch):
    ctx = StubCtx(srt)
    member(srt, "a")
    layout(monkeypatch, {})
    shared_vpn.reconcile(ctx, "a")
    assert shared_vpn.nets_drift(srt) is False
    submitted = []
    srt.runner = SimpleNamespace(accepting=True, submit=lambda *a, **kw: submitted.append((a, kw)))
    assert stack_net.request_vpn_redeploy(srt, ["a"]) is False and submitted == []
    stack_net.allocate_all(srt)
    layout(monkeypatch, {"a": "cs-downloads"})  # segmentation moved the member: cs-vpn must join cs-downloads
    assert shared_vpn.nets_drift(srt) is True
    assert stack_net.request_vpn_redeploy(srt, ["b"]) is False  # not a member
    lines = []
    assert stack_net.request_vpn_redeploy(srt, ["a"], lines.append) is True
    assert submitted == [(("vpn.redeploy", {"source": "stack_net"}), {"actor": "system"})]
    assert "only after that job" in lines[0]

    def busy(*a, **kw):
        raise JobConflict("busy")

    srt.runner = SimpleNamespace(accepting=True, submit=busy)
    assert stack_net.request_vpn_redeploy(srt, ["a"]) is True  # a conflict is tolerated


def test_reapply_never_connects_a_vpn_member_main(srt, monkeypatch):
    member(srt, "a")
    stack_net.allocate_all(srt)
    layout(monkeypatch, {"a": "cs-downloads", "b": "cs-arr"}, {"a": ["b"]})
    srt.docker.add_container("cs-a", project="cs-a", service="a", labels=MANAGED,
                             inspect_extra={"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}}, networks=[])
    assert stack_net.reapply_app(srt, "a") == []
    assert not [c for c in srt.docker.calls if c.method in ("network_connect", "network_disconnect")]


def test_trust_zone_check(srt, monkeypatch):
    ctx = SimpleNamespace(db=srt.db, registry=srt.registry, settings=srt.settings)
    assert preflight.check_vpn_trust_zone(ctx) is None  # no members
    member(srt, "a")
    layout(monkeypatch, {"a": None, "b": None})
    assert preflight.check_vpn_trust_zone(ctx).status == "ok"
    member(srt, "b")
    assert preflight.check_vpn_trust_zone(ctx).status == "ok"
    layout(monkeypatch, {"a": "cs-arr", "b": "cs-media"})
    r = preflight.check_vpn_trust_zone(ctx)
    assert r.status == "warn" and "a, b" in r.summary and "filtered ports" in r.summary
    from stackhull.core import checks

    assert checks._REGISTRY["vpn.trust_zone"].phases == {"doctor"}
