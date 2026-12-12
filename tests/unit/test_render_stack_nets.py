"""WP-286 (D50): the render puts an app's own containers on its stack network; ``stack_net=None`` is 1.6.1 as it was."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_link_network_lifecycle import lrt, put  # noqa: F401 - the fixture is used by name

from stackhull.apps import linknet, stacknet, vpn
from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle import options as app_options
from stackhull.lifecycle import records as app_records
from stackhull.lifecycle import stack_net as ledger
from stackhull.lifecycle.alloc import desired_binds
from stackhull.lifecycle.redeploy import redeploy_app as deploy
from stackhull.render import compose as render_compose
from stackhull.render.compose import RenderContext, RenderError, SharedMember, render_app, render_shared_vpn

ROOT = Path(__file__).parents[2]
GOLDEN = ROOT / "tests" / "golden"
BUNDLED = ROOT / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
CORE = "stackhull"
ARR = "cs-arr"
OBS = linknet.docker_name("observe")
SETTINGS = Settings.model_validate({
    "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
    "edge": {"domain": "example.com"},
})  # fmt: skip
GROUP = {"provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
         "server_countries": ["Sweden"]}  # fmt: skip
SECRETS = frozenset({"wireguard_private_key", "wireguard_preshared_key"})


def render(app_id, exposure="lan", options=None, **over):
    m = load_manifest(BUNDLED / app_id / "app.yml")
    opts = options or {}
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        options=opts, exposure=exposure, binds=desired_binds(m, opts, exposure, SETTINGS),
                        vpn_secrets=SECRETS, **over)  # fmt: skip
    return render_app(m, ctx, {})


def doc(result):
    return yaml.safe_load(result.compose_yaml)


def test_legacy_render_equals_the_golden_and_names_no_stack_net():
    out = render("qbittorrent", "lan").compose_yaml
    assert out == (GOLDEN / "qbittorrent-vpn-off" / "compose.yml").read_bytes()
    assert b"cs-arr" not in out


def test_segmented_app_leaves_the_core_net_with_aliases_intact():
    legacy, seg = doc(render("sonarr", "internal")), doc(render("sonarr", "internal", stack_net=ARR))
    assert CORE not in seg["networks"] and seg["networks"][ARR] == {"external": True, "name": ARR}
    for name, svc in seg["services"].items():
        assert CORE not in svc["networks"] and ARR in svc["networks"]
        assert svc["networks"][ARR]["aliases"] == legacy["services"][name]["networks"][CORE]["aliases"]


def test_network_mode_container_is_unchanged():
    a, b = render("qbittorrent", "lan", {"vpn": {"enabled": True}}), render(
        "qbittorrent", "lan", {"vpn": {"enabled": True}}, stack_net=ARR)  # fmt: skip
    for r in (a, b):
        assert doc(r)["services"]["qbittorrent"]["network_mode"] == f"container:{vpn.SHARED_CONTAINER}"
        assert "networks" not in doc(r)["services"]["qbittorrent"]


def test_static_address_lands_on_the_stack_net_only():
    addr = {"main": {"v4": "172.30.5.10", "v6": "2001:db8:30:5::10"}}
    svc = doc(render("sonarr", "internal", stack_net=ARR, addresses=addr))["services"]["sonarr"]["networks"]
    assert svc[ARR]["ipv4_address"] == "172.30.5.10" and svc[ARR]["ipv6_address"] == "2001:db8:30:5::10"
    assert CORE not in svc and all("ipv4_address" not in v for n, v in svc.items() if n != ARR)


def test_static_address_off_its_own_net_is_still_refused():
    with pytest.raises(RenderError, match="off the Stackhull network"):
        render("loki", "internal", stack_net=ARR, addresses={"main": {"v4": "172.30.5.10"}})


def test_exporter_sits_on_stack_net_and_observe_main_on_stack_net_only():
    nets = {k: v["networks"] for k, v in doc(render("sonarr", "internal", stack_net=ARR))["services"].items()}
    assert set(nets["sonarr"]) == {ARR} and set(nets["sonarr-exporter"]) == {ARR, OBS}
    assert nets["sonarr-exporter"][OBS]["aliases"] == nets["sonarr-exporter"][ARR]["aliases"]


def test_a_segmented_exporter_pins_cs_observe_below_the_home_default_route():
    """WP-303: the exporter joins cs-observe beside the home stack net, so cs-observe gets gw_priority -1."""
    nets = {k: v["networks"] for k, v in doc(render("sonarr", "internal", stack_net=ARR))["services"].items()}
    assert "gw_priority" not in nets["sonarr"][ARR]
    assert "gw_priority" not in nets["sonarr-exporter"][ARR]
    assert nets["sonarr-exporter"][OBS]["gw_priority"] == stacknet.JOIN_GW_PRIORITY == -1


def test_a_segmented_extra_hosts_net_is_pinned_below_the_home_default_route():
    """WP-303: an extra_hosts target's home net (WP-295) is joined in compose, so it too gets -1."""
    out = doc(render("sonarr", "internal", stack_net=ARR, extra_nets={"main": ("cs-media",)}))
    nets = out["services"]["sonarr"]["networks"]
    assert "gw_priority" not in nets[ARR]
    assert nets["cs-media"]["gw_priority"] == stacknet.JOIN_GW_PRIORITY
    assert out["networks"]["cs-media"] == {"external": True, "name": "cs-media"}


def test_a_segmented_join_needs_gw_priority_support():
    """WP-303: the same RenderError the edge path raises when the host cannot set gw_priority."""
    with pytest.raises(RenderError, match="gw_priority"):
        render("sonarr", "internal", stack_net=ARR, supports_gw_priority=False)
    # with nothing below the home net, no gw_priority is written and no support is needed
    render("jellyfin", "internal", stack_net=ARR, supports_gw_priority=False)


def test_isolated_sidecar_keeps_its_aliases_on_a_segmented_vpn_app():
    opts = {"vpn": {"enabled": True}}
    legacy, seg = doc(render("paperless", "internal", opts)), doc(render("paperless", "internal", opts, stack_net=ARR))
    isolated = [k for k, v in seg["services"].items() if v.get("networks") and set(v["networks"]) == {vpn.sidecar_network("paperless")}]
    assert isolated
    for k in isolated:
        assert seg["services"][k]["networks"] == legacy["services"][k]["networks"]
    assert CORE not in seg["networks"]


def test_stack_nets_join_every_net_with_the_same_aliases_and_core_gw_priority():
    nets = ("cs-arr", "cs-media")
    d = doc(render("grafana", "internal", stack_nets=nets))
    n = d["services"]["grafana"]["networks"]
    assert n[CORE]["gw_priority"] == 100 and "gw_priority" not in n["cs-arr"]
    assert n["cs-arr"]["aliases"] == n["cs-media"]["aliases"] == n[CORE]["aliases"]
    assert {"cs-arr", "cs-media", CORE} <= set(d["networks"])
    seg = doc(render("grafana", "internal", stack_net="cs-obs", stack_nets=("cs-arr", "cs-obs")))
    sn = seg["services"]["grafana"]["networks"]
    assert sn[CORE]["gw_priority"] == 100 and set(sn) >= {CORE, "cs-obs", "cs-arr"}


def test_stack_nets_need_gw_priority_support():
    with pytest.raises(RenderError, match="gw_priority"):
        render("grafana", "internal", stack_nets=("cs-arr",), supports_gw_priority=False)


def _members(**nets):
    m = load_manifest(BUNDLED / "qbittorrent" / "app.yml")
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests={}, rev=0, options={"vpn": {"enabled": True}},
                        binds=desired_binds(m, {"vpn": {"enabled": True}}, "lan", SETTINGS))  # fmt: skip
    base = SharedMember.of(m, ctx)
    return [SharedMember(**{**base.__dict__, **nets})]


def test_shared_vpn_joins_member_stack_nets_and_empty_nets_match_the_golden():
    plain = render_shared_vpn(GROUP, _members(), SETTINGS, SECRETS)
    # empty ``nets`` is today's render: the byte-for-byte goldens (test_shared_vpn, test_vpn_every_app) cover it
    assert list(doc(plain)["services"][vpn.SHARED_SERVICE]["networks"]) == [CORE]
    seg = doc(render_shared_vpn(GROUP, _members(nets=("cs-downloads",)), SETTINGS, SECRETS))
    g = seg["services"][vpn.SHARED_SERVICE]["networks"]
    assert g["cs-downloads"] == {"aliases": ["qbittorrent"]}
    assert g[CORE] == doc(plain)["services"][vpn.SHARED_SERVICE]["networks"][CORE]
    assert seg["networks"]["cs-downloads"] == {"external": True, "name": "cs-downloads"}


@pytest.mark.parametrize("state", ["legacy", "segmented"])
def test_dry_and_real_render_hash_agree_for_the_same_ledger_state(lrt, state):  # noqa: F811
    """``redeploy`` and ``options._hash`` both take ``stack_net`` from ``app_network``: one ledger state, one hash."""
    from stackhull.lifecycle import options, records, stack_net
    from stackhull.lifecycle.redeploy import redeploy_app

    m = lrt.registry.get("grafana")
    stack_net.allocate_all(lrt)
    if state == "segmented":
        lrt.docker.network_create("cs-observe-stack", driver="bridge", enable_ipv6=False, ipam=[], labels={})  # the fake needs the external net
        stack_net.set_app_state(lrt.db, "grafana", stacknet.stack_of(m), "cs-observe-stack", "segmented")
    put(lrt, "grafana")
    redeploy_app(StubCtx(lrt), "grafana")
    app = records.get_app(lrt.db, "grafana")
    deployed = records.active_deployment(lrt.db, "grafana").render_hash
    assert options._hash(lrt, m, app.options, "internal") == deployed
    compose = (lrt.paths.stacks / "grafana" / "compose.yml").read_text(encoding="utf-8")
    assert ("cs-observe-stack" in compose) == (state == "segmented")


def test_an_observe_apps_home_attachment_keeps_its_static_address():
    """WP-305: an observe app's link net is its home stack net; the link loop must not overwrite the home attachment."""
    addr = {"main": {"v4": "172.30.6.10", "v6": "2001:db8:30:6::10"}}
    nets = doc(render("grafana", "internal", stack_net=OBS, addresses=addr))["services"]["grafana"]["networks"]
    assert set(nets) == {OBS}
    assert nets[OBS]["ipv4_address"] == "172.30.6.10" and nets[OBS]["ipv6_address"] == "2001:db8:30:6::10"
    assert "gw_priority" not in nets[OBS]
    legacy = doc(render("grafana", "internal"))["services"]["grafana"]["networks"][CORE]
    assert nets[OBS]["aliases"] == legacy["aliases"]  # the retained home attachment is the same alias set


def test_the_core_attachment_is_pinned_only_when_the_flag_and_stack_nets_are_there():
    nets = ("cs-downloads",)
    plain = render_shared_vpn(GROUP, _members(nets=nets), SETTINGS, SECRETS)
    assert render_shared_vpn(GROUP, _members(nets=nets), SETTINGS, SECRETS, supports_gw_priority=False).compose_yaml == plain.compose_yaml  # the default is today's render, byte for byte
    assert b"gw_priority" not in plain.compose_yaml
    pinned = doc(render_shared_vpn(GROUP, _members(nets=nets), SETTINGS, SECRETS, supports_gw_priority=True))
    g = pinned["services"][vpn.SHARED_SERVICE]["networks"]
    assert g[CORE]["gw_priority"] == 100 and "gw_priority" not in g["cs-downloads"]
    assert g[CORE]["aliases"] == ["qbittorrent"]


def test_the_flag_alone_changes_nothing_without_stack_nets():
    a = render_shared_vpn(GROUP, _members(), SETTINGS, SECRETS)
    b = render_shared_vpn(GROUP, _members(), SETTINGS, SECRETS, supports_gw_priority=True)
    assert a.compose_yaml == b.compose_yaml


def test_app_subnets_are_empty_on_core_and_the_stack_rows_when_segmented(lrt):  # noqa: F811
    m = lrt.registry.get("grafana")
    ledger.allocate_all(lrt)
    assert ledger.app_subnets(lrt.db, m) == ()  # still on the core network
    row = ledger.get(lrt.db, stacknet.stack_of(m))
    lrt.docker.network_create(row["network"], driver="bridge", enable_ipv6=False, ipam=[], labels={})
    ledger.set_app_state(lrt.db, "grafana", stacknet.stack_of(m), row["network"], "segmented")
    own = ledger.app_subnets(lrt.db, m)
    assert own[0] == row["v4_subnet"]
    assert own[1:] == ((row["v6_subnet"],) if row["v6_subnet"] else ())


def test_the_render_hands_the_own_subnets_to_the_template_context(monkeypatch):
    own = ("198.51.100.0/24", "2001:db8:89:5::/64")
    seen = []
    real = render_compose.template_context
    monkeypatch.setattr(render_compose, "template_context",
                        lambda *a, **kw: seen.append(tuple(kw.get("trusted_subnets", ()))) or real(*a, **kw))
    render("grafana", "internal", stack_net=OBS, trusted_subnets=own)
    render("grafana", "internal")
    assert seen == [own, ()]


@pytest.mark.parametrize("state", ["legacy", "segmented"])
def test_dry_and_real_render_feed_the_same_trusted_subnets(lrt, state, monkeypatch):  # noqa: F811
    """Both render paths take the app's own subnets from the one ledger helper, so the env they build agrees."""
    m = lrt.registry.get("grafana")
    ledger.allocate_all(lrt)
    if state == "segmented":
        net = ledger.get(lrt.db, stacknet.stack_of(m))["network"]
        ledger.set_app_state(lrt.db, "grafana", stacknet.stack_of(m), net, "segmented")
    put(lrt, "grafana")
    seen = []
    real = render_compose.template_context
    monkeypatch.setattr(render_compose, "template_context",
                        lambda *a, **kw: seen.append(tuple(kw.get("trusted_subnets", ()))) or real(*a, **kw))
    deploy(StubCtx(lrt), "grafana")  # the real render
    real_calls = len(seen)
    assert app_records.active_deployment(lrt.db, "grafana") is not None
    assert app_options.has_pending(lrt, m) is False  # the dry render, which matches the deployed hash
    want = ledger.app_subnets(lrt.db, m)
    assert (want == ()) == (state == "legacy")
    assert real_calls and len(seen) > real_calls and set(seen) == {want}
