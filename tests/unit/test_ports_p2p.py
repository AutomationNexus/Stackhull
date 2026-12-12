"""A p2p port is never published on the host while the app is on the shared VPN."""

from __future__ import annotations

import pytest
import yaml
from _ports_helpers import bind_set
from _render_helpers import SETTINGS
from test_render_vpn import ALL_SECRETS, BUNDLED as APPS_DIR
from test_render_vpn import WG_TUNNEL, member, tunnel
from test_shared_vpn import shared_member

from stackhull.apps import vpn
from stackhull.apps.manifest import PortSpec, load_manifest
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle import alloc
from stackhull.lifecycle.alloc import default_ports, desired_binds
from stackhull.render.compose import render_shared_vpn

QBT = Registry.load().get("qbittorrent")
S = Settings.model_validate(SETTINGS)
P2P = {("main", 42069, "tcp", 42069), ("main", 42069, "udp", 42069)}
ON = {"enabled": True, "mode": "shared"}
FWD = {**WG_TUNNEL, "provider": "protonvpn", "port_forwarding": True}


def binds(m=QBT, exposure="lan", options=None, **kw):
    return bind_set(desired_binds(m, options or {}, exposure, S, **kw))


def test_the_manifest_marks_qbittorrents_peer_port_p2p():
    assert {(p.container, p.proto) for p in QBT.containers.main.ports if p.p2p} == {(42069, "tcp"), (42069, "udp")}


def test_p2p_cannot_be_forwarded_and_needs_the_vpn_capability():
    with pytest.raises(ValueError, match="p2p"):
        PortSpec(container=1, default_host=1, p2p=True, forward="optional")
    m = load_manifest(APPS_DIR / "qbittorrent" / "app.yml")
    assert not [p for p in m._problems() if "p2p" in p]
    bare = m.model_copy(update={"capabilities": []})
    assert any("p2p needs capability vpn" in p for p in bare._problems())


@pytest.mark.parametrize("exposure", ["internal", "lan", "domain"])
def test_on_the_shared_vpn_a_p2p_port_is_never_seeded(exposure):
    got = binds(exposure=exposure, on_shared_vpn=True, publish_legacy=True)
    assert not {b for b in got if b[1] == 42069}
    assert not [k for k in default_ports(QBT, exposure, publish_legacy=True, on_shared_vpn=True) if k[1] == 42069]


def test_off_the_vpn_a_p2p_port_follows_the_exposure():
    assert P2P <= binds(exposure="lan", on_shared_vpn=False)
    assert P2P <= binds(exposure="domain", on_shared_vpn=False)
    assert not {b for b in binds(exposure="internal", on_shared_vpn=False) if b[1] == 42069}
    assert P2P <= binds(exposure="internal", on_shared_vpn=False, publish_legacy=True)  # grandfathered


def test_the_default_derives_from_the_stored_group_and_ignores_options_vpn_truthiness():
    assert not {b for b in binds(options={"vpn": ON}) if b[1] == 42069}
    assert not {b for b in binds(options={"vpn": {"enabled": True}}) if b[1] == 42069}
    assert P2P <= binds(options={})
    assert P2P <= binds(options={"vpn": {"enabled": False}})
    assert P2P <= binds(options={"vpn": {"mode": "shared"}})  # not enabled: not on the tunnel


def test_an_operator_bind_of_a_p2p_port_is_refused_and_a_stored_one_ignored():
    entry = {"container": "main", "container_port": 42069, "proto": "tcp", "host_port": 52000}
    problems = []
    alloc._check_binds(QBT, [entry], S, lambda path, why: problems.append((path, why)))
    assert problems == [("network.binds[0]", alloc.P2P_BIND)]
    off = binds(options={"network": {"binds": [entry]}})  # a bind stored by an older release never breaks a render
    assert ("main", 42069, "tcp", 52000) not in off


def test_the_tunnel_publishes_no_p2p_port_for_a_member():
    m = shared_member("qbittorrent")
    assert not [b for b in m.binds if b.container_port == 42069]
    g = yaml.safe_load(tunnel(members=[member("qbittorrent")]).compose_yaml)["services"][vpn.SHARED_SERVICE]
    assert 42069 not in {p["target"] for p in g.get("ports", [])}


def test_a_stale_ports_row_never_reaches_the_tunnel():
    """The real ``SharedMember.of`` filter: stale 42069 rows from an older release are dropped, other binds stay."""
    from stackhull.net.ports import HostBind
    from stackhull.render.compose import RenderContext, SharedMember
    from test_render_vpn import DIGEST, STATE

    stale = [HostBind("tcp", 42069, "v4", "0.0.0.0", "main", 42069), HostBind("udp", 42069, "v4", "0.0.0.0", "main", 42069)]
    web = HostBind("tcp", 8080, "v4", "0.0.0.0", "main", 8080)
    ctx = RenderContext(settings=S, state=STATE, digests=dict.fromkeys(QBT.all_containers, DIGEST), rev=1,
                        options={"vpn": ON}, exposure="lan", binds=[*stale, web])
    m = SharedMember.of(QBT, ctx)
    assert m.binds == (web,)
    g = yaml.safe_load(render_shared_vpn(WG_TUNNEL, [m], S, ALL_SECRETS).compose_yaml)["services"][vpn.SHARED_SERVICE]
    assert 42069 not in {p["target"] for p in g.get("ports", [])}


def test_forwarding_renders_the_env_script_and_never_a_credential():
    members = [member("qbittorrent")]
    r = render_shared_vpn(FWD, members, S, ALL_SECRETS, files_dir="/s/vpn/files", forward_auth=True)
    g = yaml.safe_load(r.compose_yaml)["services"][vpn.SHARED_SERVICE]
    env = g["environment"]
    assert env["VPN_PORT_FORWARDING"] == "on"
    assert env["VPN_PORT_FORWARDING_UP_COMMAND"] == "/bin/sh /cs/pf-up.sh {{PORTS}}"
    assert env["CS_PF_USER"].startswith("${CS_SECRET__VPN_PF_USER") and env["CS_PF_PASS"].startswith("${CS_SECRET__VPN_PF_PASS")
    assert r.env_vars["CS_SECRET__VPN_PF_PASS"] == "qbittorrent.webui_password"
    assert vpn.PF_SCRIPT in r.files and "{{" not in r.files[vpn.PF_SCRIPT] and "{%" not in r.files[vpn.PF_SCRIPT]
    assert {"type": "bind", "source": "/s/vpn/files/pf-up.sh", "target": "/cs/pf-up.sh", "read_only": True,
            "bind": {"create_host_path": False}} in g["volumes"]


def test_forwarding_off_renders_none_of_it():
    g = yaml.safe_load(tunnel().compose_yaml)["services"][vpn.SHARED_SERVICE]
    assert not {"VPN_PORT_FORWARDING", "VPN_PORT_FORWARDING_UP_COMMAND", "CS_PF_USER"} & set(g["environment"])
    assert "volumes" not in g
