"""The gluetun render; VPN-off output stays byte-identical.

The per-app "own" sidecar is gone: a VPN app is a member of the shared tunnel ``cs-vpn-gluetun``,
so every tunnel property here is checked on ``render_shared_vpn`` and every app property on the member.
"""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps import vpn
from stackhull.apps.manifest import load_manifest
from stackhull.apps.vpn import GLUETUN, MOVED_LISTENERS, RESERVED_PORTS
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.docker.images import helper_image
from stackhull.lifecycle.alloc import desired_binds
from stackhull.net.extra import Attachment
from stackhull.render.compose import RenderContext, RenderError, SharedMember, render_app, render_shared_vpn

GOLDEN = Path(__file__).parents[1] / "golden"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
SETTINGS = {"network": NETWORK, "edge": {"domain": "example.com"}}
WG = {
    "enabled": True, "provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
    "server_countries": ["Sweden"], "lan_subnets": ["192.168.1.0/24"],
}  # fmt: skip
OVPN = {"enabled": True, "provider": "example-provider", "type": "openvpn", "server_countries": ["Norway", "Sweden"]}
ALL_SECRETS = frozenset({"wireguard_private_key", "wireguard_preshared_key", "openvpn_user", "openvpn_password"})
OFF = ("qbittorrent", "prowlarr")
ON = {"enabled": True}  # an app's whole VPN group
WG_TUNNEL = {k: v for k, v in WG.items() if k != "enabled"}
OVPN_TUNNEL = {k: v for k, v in OVPN.items() if k != "enabled"}
SECRET_VALUE = "synthetic"


def render(app_id, vpn=None, secrets=ALL_SECRETS, exposure="lan", addresses=None, adopted=False, attachments=()):
    m = load_manifest(BUNDLED / app_id / "app.yml")
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": vpn} if vpn is not None else {}
    ctx = RenderContext(
        settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options=options, exposure=exposure,
        binds=desired_binds(m, options, exposure, settings), addresses=addresses or {}, vpn_secrets=secrets,
        adopted_v1=adopted, attachments=attachments,
    )  # fmt: skip
    return render_app(m, ctx, {})


def member(app_id, exposure="lan", manifest=None, settings=SETTINGS):
    """Return what ``app_id`` hands the shared tunnel when its VPN is on."""
    m = manifest or load_manifest(BUNDLED / app_id / "app.yml")
    s = Settings.model_validate(settings)
    options = {"vpn": ON}
    ctx = RenderContext(settings=s, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options=options,
                        exposure=exposure, binds=desired_binds(m, options, exposure, s))  # fmt: skip
    return SharedMember.of(m, ctx)


def tunnel(group=WG_TUNNEL, members=None, secrets=ALL_SECRETS, settings=SETTINGS):
    """Render ``cs-vpn`` for ``group`` with ``members`` (default: qbittorrent on the LAN)."""
    members = [member("qbittorrent")] if members is None else members
    return render_shared_vpn(group, members, Settings.model_validate(settings), secrets)


def gluetun(result):
    return services(result)[vpn.SHARED_SERVICE]


def compare(name, actual):
    target = GOLDEN / name / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(on_disk.decode().splitlines(), actual.decode().splitlines(), name, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def services(result):
    return yaml.safe_load(result.compose_yaml)["services"]


@pytest.mark.parametrize("app_id", OFF)
def test_vpn_off_render_is_byte_identical(app_id):
    compare(f"{app_id}-vpn-off", render(app_id, exposure="lan").compose_yaml)


@pytest.mark.parametrize("app_id", OFF)
def test_a_disabled_or_absent_vpn_group_renders_no_gluetun(app_id):
    base = render(app_id, exposure="lan")
    for group in ({}, {"enabled": False, "provider": "mullvad", "type": "wireguard"}):
        again = render(app_id, group, exposure="lan")
        assert again.compose_yaml == base.compose_yaml and again.render_hash == base.render_hash
    assert f"{app_id}-{GLUETUN}" not in services(base)


@pytest.mark.parametrize("group", [ON, WG, OVPN, {**WG, "mode": "own"}])
def test_an_app_with_its_vpn_on_never_renders_a_gluetun_of_its_own(group):
    svcs = services(render("qbittorrent", group))
    # the exporter sidecar stays beside the app; the app itself keeps nothing of its own tunnel
    assert set(svcs) == {"qbittorrent", "qbittorrent-exporter"}
    app = svcs["qbittorrent"]
    assert app["network_mode"] == f"container:{vpn.SHARED_CONTAINER}"
    for key in ("ports", "networks", "hostname", "dns", "extra_hosts", "mac_address", "cap_add", "devices"):
        assert key not in app
    assert app["depends_on"] == {"qbittorrent-exporter": {"condition": "service_started"}}
    assert render("qbittorrent", group).compose_yaml == render("qbittorrent", ON).compose_yaml  # old fields inert


def test_alias_and_ports_move_to_the_shared_gluetun():
    g = gluetun(tunnel())
    assert g["networks"]["stackhull"]["aliases"] == ["qbittorrent"]
    ports = {(p["target"], p["protocol"]) for p in g["ports"]}
    assert (8080, "tcp") in ports  # lan exposure publishes the web port too
    assert not {(42069, "tcp"), (42069, "udp")} & ports  # the p2p port stays off the host
    assert g["container_name"] == vpn.SHARED_CONTAINER
    assert g["labels"]["io.stackhull.service"] == vpn.SHARED_SERVICE
    assert g["labels"]["io.stackhull.app"] == vpn.SHARED_ID


def test_net_admin_and_tun_are_on_the_shared_gluetun_only():
    g = gluetun(tunnel(OVPN_TUNNEL, [member("prowlarr", "internal")]))
    assert g["cap_add"] == ["NET_ADMIN"] and g["devices"] == ["/dev/net/tun:/dev/net/tun"]
    assert not {"cap_add", "devices"} & set(services(render("prowlarr", ON, exposure="internal"))["prowlarr"])


def test_the_firewall_subnets_come_from_the_settings_and_lan_subnets():
    env = gluetun(tunnel())["environment"]
    assert env["FIREWALL_OUTBOUND_SUBNETS"] == "172.30.0.0/24,2001:db8:30::/64,192.168.1.0/24"
    other = {"network": {**NETWORK, "v4_subnet": "172.31.8.0/24", "v4_gateway": "172.31.8.1", "v6_mode": "off"}}
    env = gluetun(tunnel(OVPN_TUNNEL, [member("prowlarr", "internal", settings=other)], settings=other))["environment"]
    assert env["FIREWALL_OUTBOUND_SUBNETS"] == "172.31.8.0/24"


def test_the_control_server_is_on_loopback_and_the_proxies_are_off():
    env = gluetun(tunnel())["environment"]
    assert env["HTTP_CONTROL_SERVER_ADDRESS"] == "127.0.0.1:8000"
    assert env["HTTPPROXY"] == "off" and env["SHADOWSOCKS"] == "off"
    # gluetun's own DNS: Docker's 127.0.0.11 as the namespace resolver leaks with the tunnel down
    assert env["DNS_SERVER"] == "on" and "DNS_ADDRESS" not in env
    assert env["VPN_SERVICE_PROVIDER"] == "mullvad" and env["VPN_TYPE"] == "wireguard"
    assert env["SERVER_COUNTRIES"] == "Sweden" and env["WIREGUARD_ADDRESSES"] == "10.64.0.2/32"


def test_the_image_is_the_repo_pin():
    g = gluetun(tunnel())
    assert g["image"] == helper_image("gluetun") and "@sha256:" in g["image"]
    assert g["image"].startswith("docker.io/qmcgaw/gluetun:v")


def test_credentials_are_references_in_gluetun_and_absent_from_the_app():
    result = tunnel()
    env = gluetun(result)["environment"]
    assert env["WIREGUARD_PRIVATE_KEY"] == "${CS_SECRET__VPN_WIREGUARD_PRIVATE_KEY:?missing}"
    assert env["WIREGUARD_PRESHARED_KEY"] == "${CS_SECRET__VPN_WIREGUARD_PRESHARED_KEY:?missing}"
    assert "OPENVPN_USER" not in env
    app = render("qbittorrent", ON)
    assert not any("CS_SECRET__VPN" in str(v) for v in services(app)["qbittorrent"].get("environment", {}).values())
    assert not any(k.startswith("CS_SECRET__VPN") for k in app.env_vars)
    assert result.env_vars["CS_SECRET__VPN_WIREGUARD_PRIVATE_KEY"] == "vpn.wireguard_private_key"


def test_the_preshared_key_is_optional_and_left_out_when_unset():
    result = tunnel(secrets=frozenset({"wireguard_private_key"}))
    assert "WIREGUARD_PRESHARED_KEY" not in gluetun(result)["environment"]
    assert "CS_SECRET__VPN_WIREGUARD_PRESHARED_KEY" not in result.env_vars


def test_render_hash_ignores_a_credential_value_but_not_which_ones_exist():
    # the render never sees a value: only the set of names, so a rotated value cannot change the hash
    one = tunnel(secrets=frozenset({"wireguard_private_key"}))
    again = tunnel(secrets=frozenset({"wireguard_private_key"}))
    assert one.render_hash == again.render_hash
    assert tunnel().render_hash != one.render_hash
    assert SECRET_VALUE.encode() not in one.compose_yaml


@pytest.mark.parametrize("secrets", [frozenset(), frozenset({"wireguard_preshared_key"})])
def test_a_missing_required_credential_refuses_the_render(secrets):
    with pytest.raises(RenderError, match="wireguard_private_key"):
        tunnel(secrets=secrets)
    with pytest.raises(RenderError, match="openvpn_password"):
        tunnel(OVPN_TUNNEL, secrets=frozenset({"openvpn_user"}))


def test_extra_networks_with_a_vpn_refuse_the_render():
    with pytest.raises(RenderError, match="extra network"):
        render("qbittorrent", ON, attachments=[Attachment("br2", "main", None, None, None)])


@pytest.mark.parametrize("port", sorted(RESERVED_PORTS))
def test_a_port_collision_with_gluetun_moves_its_listeners(port, tmp_path):
    text = (BUNDLED / "prowlarr" / "app.yml").read_text(encoding="utf-8").replace("9696", str(port))
    (tmp_path / "app.yml").write_text(text, encoding="utf-8")
    m = load_manifest(tmp_path / "app.yml")
    env = gluetun(tunnel(OVPN_TUNNEL, [member("prowlarr", "internal", manifest=m)]))["environment"]
    assert {k: env[k] for k in MOVED_LISTENERS} == MOVED_LISTENERS  # gluetun moves, the app keeps its port
    plain = gluetun(tunnel(OVPN_TUNNEL, [member("prowlarr", "internal")]))["environment"]
    assert all(plain.get(k) != v for k, v in MOVED_LISTENERS.items())  # without the clash they stay put


def test_a_bad_tunnel_refuses_the_render():
    with pytest.raises(RenderError, match="vpn"):
        tunnel({**WG_TUNNEL, "type": "ipsec"})


def test_custom_wireguard_renders_the_endpoint_and_key():
    group = {"provider": "custom", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
             "endpoint_ip": "192.0.2.1", "endpoint_port": 51820, "server_public_key": "A" * 43 + "="}  # fmt: skip
    env = gluetun(tunnel(group, secrets=frozenset({"wireguard_private_key"})))["environment"]
    assert env["WIREGUARD_ENDPOINT_IP"] == "192.0.2.1" and env["WIREGUARD_ENDPOINT_PORT"] == "51820"
    assert env["WIREGUARD_PUBLIC_KEY"] == "A" * 43 + "="


def test_two_apps_share_one_gluetun():
    a, b = services(render("qbittorrent", ON)), services(render("prowlarr", ON, exposure="internal"))
    assert a["qbittorrent"]["network_mode"] == b["prowlarr"]["network_mode"] == f"container:{vpn.SHARED_CONTAINER}"
    assert not any(GLUETUN in name for name in [*a, *b])
    g = gluetun(tunnel(members=[member("qbittorrent"), member("prowlarr", "internal")]))
    assert g["networks"]["stackhull"]["aliases"] == ["prowlarr", "qbittorrent"]


def test_the_shared_gluetun_has_a_pids_limit_and_keeps_its_caps_for_now():
    g = gluetun(tunnel())
    assert g["pids_limit"] == vpn.GLUETUN_PIDS_LIMIT == 512
    assert "cap_drop" not in g and "security_opt" not in g  # the gluetun cap set waits for a real host
