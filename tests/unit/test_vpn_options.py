"""The VPN groups' validation and credential handling.

The tunnel's settings and credentials live on the one shared tunnel (``vpn.shared_problems``, ``PUT /api/vpn``);
an app's own ``options.vpn`` is only its switch and extra LAN subnets.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from _panel_helpers import install

from stackhull.apps import vpn
from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import options, records

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
WG = {"provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}
OVPN = {"provider": "example-provider", "type": "openvpn"}
CUSTOM = {
    "provider": "custom", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
    "endpoint_ip": "192.0.2.1", "endpoint_port": 51820, "server_public_key": "A" * 43 + "=",
}  # fmt: skip
KEY = "wg-key-synthetic-0001"
ON = {"enabled": True}
SET = frozenset(vpn.SECRET_FIELDS).__contains__


@pytest.fixture
def rt(bundled):
    install(bundled, "qbittorrent")
    install(bundled, "prowlarr", exposure="internal")
    records.upsert_app(bundled.db, "vpn", options={"vpn": WG}, exposure="internal", auth_mode="none")
    bundled.secrets.set("vpn.wireguard_private_key", KEY, kind="password", owner_app="vpn")  # the shared tunnel
    return bundled


def check(rt, app_id, body):
    return options.validate(rt, rt.registry.get(app_id), body)


def put(rt, app_id, body):
    assert not (errs := check(rt, app_id, body)), errs
    return options.store(rt, rt.registry.get(app_id), body)


def paths(group, have=SET):
    return {p for p, _ in vpn.shared_problems(group, have)}


def test_vpn_is_refused_on_an_app_without_the_capability(rt):
    install(rt, "adguard")
    assert "DNS server for your LAN" in check(rt, "adguard", {"vpn": ON})["vpn"][0]  # its reason
    assert check(rt, "adguard", {"vpn": {}}) == {}  # an empty group stores nothing and is harmless


def test_an_app_turns_the_vpn_on_with_its_switch_only(rt):
    assert check(rt, "qbittorrent", {"vpn": ON}) == {}
    assert check(rt, "qbittorrent", {"vpn": {**ON, "mode": "shared"}}) == {}  # the panel's shared body


@pytest.mark.parametrize(
    ("group", "creds", "missing"),
    [
        (WG, set(), {"vpn.wireguard_private_key"}),
        (WG, {"wireguard_preshared_key"}, {"vpn.wireguard_private_key"}),
        (WG, {"wireguard_private_key"}, set()),
        (OVPN, set(), {"vpn.openvpn_user", "vpn.openvpn_password"}),
        (OVPN, {"openvpn_user"}, {"vpn.openvpn_password"}),
        (OVPN, {"openvpn_user", "openvpn_password"}, set()),
        (CUSTOM, set(), {"vpn.wireguard_private_key"}),
        (CUSTOM, {"wireguard_private_key"}, set()),
    ],
)
def test_the_tunnel_s_required_credentials_per_type(group, creds, missing):
    got = paths(group, frozenset(creds).__contains__)
    assert {p for p in got if p.split(".")[1] in vpn.SECRET_FIELDS} == missing
    assert not got - missing, got


@pytest.mark.parametrize(
    ("patch", "path"),
    [
        ({"endpoint_ip": None}, "vpn.endpoint_ip"),
        ({"endpoint_port": None}, "vpn.endpoint_port"),
        ({"server_public_key": None}, "vpn.server_public_key"),
        ({"wireguard_addresses": None}, "vpn.wireguard_addresses"),
        ({"type": "openvpn"}, "vpn.type"),
        ({"server_public_key": "not-a-key"}, "vpn.server_public_key"),
    ],
)
def test_a_custom_wireguard_tunnel_needs_its_endpoint(patch, path):
    group = {k: v for k, v in {**CUSTOM, **patch}.items() if v is not None}
    assert path in paths(group)


def test_a_named_provider_rejects_the_custom_endpoint_fields():
    got = vpn.shared_problems({**WG, "endpoint_ip": "192.0.2.1"}, SET)
    assert any(p == "vpn.endpoint_ip" and "custom provider" in m for p, m in got)


def test_provider_and_type_are_required_on_the_tunnel():
    assert {"vpn.provider", "vpn.type"} <= paths({})


@pytest.mark.parametrize(
    ("patch", "path"),
    [
        ({"lan_subnets": ["192.0.2.0/24"]}, "vpn.lan_subnets"),
        ({"lan_subnets": ["2001:db8::/32"]}, "vpn.lan_subnets"),
        ({"wireguard_addresses": ["nope"]}, "vpn.wireguard_addresses"),
        ({"server_countries": ["a,b"]}, "vpn.server_countries.0"),
        ({"surprise": 1}, "vpn.surprise"),
        ({"type": "ipsec"}, "vpn.type"),
    ],
)
def test_malformed_tunnel_fields_are_per_field_errors_that_do_not_echo_the_input(patch, path):
    got = vpn.shared_problems({**WG, **patch}, SET)
    assert path in {p for p, _ in got}
    assert "192.0.2.0" not in json.dumps(got) and "ipsec" not in json.dumps(got)


@pytest.mark.parametrize("subnet", ["192.0.2.0/24", "2001:db8::/32"])
def test_an_app_s_extra_lan_subnet_must_be_private_ipv4(rt, subnet):
    errs = check(rt, "qbittorrent", {"vpn": {**ON, "lan_subnets": [subnet]}})
    assert "vpn.lan_subnets" in errs and "192.0.2.0" not in json.dumps(errs)
    assert ":" in subnet or "RFC 1918" in json.dumps(errs)  # refused as not private, not as malformed (a documentation range)


def test_a_lan_subnet_must_be_rfc1918_and_is_kept_normalised(rt):
    assert check(rt, "qbittorrent", {"vpn": {**ON, "lan_subnets": ["10.0.0.0/16", "192.168.1.0/24"]}}) == {}


def test_extra_networks_and_a_vpn_are_refused_together(rt):
    install(rt, "qbittorrent", options={"network": {"attach": [{"network": "br2"}]}})
    errs = check(rt, "qbittorrent", {"vpn": ON})
    assert "extra networks" in errs["vpn"][0]
    # attaching in the same request is refused too
    body = {"vpn": ON, "network": {"attach": [{"network": "br2"}]}}
    assert "extra networks" in check(rt, "prowlarr", body)["vpn"][0]


@pytest.mark.parametrize("port", sorted(vpn.RESERVED_PORTS))
@pytest.mark.parametrize("where", ["web", "published", "provides"])
def test_a_reserved_gluetun_port_moves_the_listeners_instead_of_refusing(tmp_path, port, where):
    text = (BUNDLED / "prowlarr" / "app.yml").read_text(encoding="utf-8")
    if where == "web":
        text = text.replace("9696", str(port))
    elif where == "published":
        text = text.replace("    web_port: 9696\n", f"    web_port: 9696\n    ports:\n      - {{ container: {port}, proto: tcp, default_host: 18000 }}\n")
    else:
        text = text.replace("    port: 9696\n", f"    port: {port}\n")
    (tmp_path / "app.yml").write_text(text, encoding="utf-8")
    m = load_manifest(tmp_path / "app.yml")
    assert vpn.problems(m, ON, False) == []  # gluetun's listeners move
    assert vpn.moves_listeners(vpn.main_ports(m))


def test_the_bundled_vpn_apps_do_not_collide_with_gluetun():
    for app_id in ("qbittorrent", "prowlarr", "jackett"):
        m = load_manifest(BUNDLED / app_id / "app.yml")
        assert vpn.problems(m, ON, False) == [], app_id


def test_an_old_own_credential_is_shown_as_set_only_and_the_group_as_shared(rt):
    put(rt, "qbittorrent", {"vpn": ON})
    rt.secrets.set("qbittorrent.vpn_wireguard_private_key", KEY, kind="password", owner_app="qbittorrent")  # old key
    shown = options.view(rt, "qbittorrent", dict(records.get_app(rt.db, "qbittorrent").options))["vpn"]
    assert shown["wireguard_private_key"] == {"set": True} and shown["openvpn_user"] == {"set": False}
    assert KEY not in json.dumps(shown)
    assert shown["mode"] == "shared" and "provider" not in shown


@pytest.mark.parametrize("bad", ["a'b", "a\nb", "a\rb", "a\0b", ""])
def test_a_tunnel_credential_with_a_quote_or_line_break_is_refused(bad):
    errs = vpn.credential_errors({"wireguard_private_key": bad})
    assert "wireguard_private_key" in errs
    assert bad.strip() == "" or bad not in json.dumps(errs)


@pytest.mark.parametrize("bad", ["a'b", KEY])  # "" is the panel's clear (review #1 of #614): accepted, not stored
def test_an_app_put_never_takes_a_credential_and_never_echoes_it(rt, bad):
    errs = check(rt, "qbittorrent", {"vpn": {**ON, "wireguard_private_key": bad}})
    assert "vpn.wireguard_private_key" in errs and "shared VPN" in errs["vpn.wireguard_private_key"][0]
    assert bad not in json.dumps(errs)
    assert not rt.secrets.exists("qbittorrent.vpn_wireguard_private_key")


def test_an_unrelated_put_keeps_the_group_and_none_deletes_a_key(rt):
    put(rt, "qbittorrent", {"vpn": {**ON, "lan_subnets": ["10.0.0.0/16"]}})
    put(rt, "qbittorrent", {"vpn": {"enabled": True}})  # merged, not replaced
    group = records.get_app(rt.db, "qbittorrent").options["vpn"]
    assert group == {"enabled": True, "mode": "shared", "lan_subnets": ["10.0.0.0/16"]}  # the marker only
    put(rt, "qbittorrent", {"vpn": {"lan_subnets": None}})
    assert records.get_app(rt.db, "qbittorrent").options["vpn"] == {"enabled": True}
