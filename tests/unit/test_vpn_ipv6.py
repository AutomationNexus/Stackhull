"""An IPv4-only tunnel switches IPv6 off in gluetun, rendered and asserted.

The shared tunnel is the only VPN: the sysctl is on ``cs-vpn-gluetun``, decided by its settings.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _lifecycle_helpers import serve
from _panel_helpers import install
from test_render_vpn import render, services, tunnel

from stackhull.apps import vpn
from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import records
from stackhull.lifecycle.health import probe_once

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
NET = "stackhull"
V4 = {"enabled": True, "provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}
DUAL = {**V4, "wireguard_addresses": ["10.64.0.2/32", "2001:db8:64::2/128"]}
OVPN = {"enabled": True, "provider": "example-provider", "type": "openvpn"}


def opts(group):
    return vpn.VpnOptions.model_validate(group)


def bare(group):
    """The tunnel's stored group: the shared VPN has no ``enabled`` of its own."""
    return {k: v for k, v in group.items() if k != "enabled"}


@pytest.mark.parametrize(("group", "v4_only"), [(V4, True), (DUAL, False), (OVPN, True),
                                                ({**V4, "type": "openvpn"}, True)])
def test_ipv4_only_for_v4_dual_stack_and_openvpn(group, v4_only):
    assert vpn.ipv4_only(opts(group)) is v4_only


@pytest.mark.parametrize(("group", "rendered"), [(V4, True), (DUAL, False), (OVPN, True)])
def test_the_sysctl_is_rendered_only_for_an_ipv4_only_tunnel(group, rendered):
    g = services(tunnel(bare(group)))[vpn.SHARED_SERVICE]
    assert (g.get("sysctls") == {vpn.SYSCTL_IPV6: "1"}) is rendered


def test_a_member_never_carries_the_sysctl():
    assert "sysctls" not in services(render("qbittorrent", {"enabled": True}))["qbittorrent"]


@pytest.fixture
def stub():
    """A local 200-answering stub the app's own probe (not gluetun's) reaches."""
    srv, port = serve()
    yield port
    srv.shutdown()


def _repoint(health, stub):
    """Send an http probe at the stub's port instead of the container's own."""
    return health.model_copy(update={"http": health.http.model_copy(update={"port": stub})})


@pytest.fixture
def side(bundled, stub):
    """A qbittorrent on the shared tunnel whose gluetun is healthy, with a settable ``HostConfig.Sysctls``."""
    rt = bundled
    base = load_manifest(BUNDLED / "qbittorrent" / "app.yml")
    base = base.model_copy(update={
        "health": _repoint(base.health, stub),
        "sidecars": {k: s.model_copy(update={"health": _repoint(s.health, stub)}) if s.health is not None else s
                     for k, s in base.sidecars.items()},
    })  # fmt: skip
    rt.docker.add_container("cs-qbittorrent", project="cs-qbittorrent", service="qbittorrent",
                            inspect_extra={"HostConfig": {"NetworkMode": f"container:{vpn.SHARED_CONTAINER}"}})
    rt.docker.add_container("cs-qbittorrent-exporter", project="cs-qbittorrent", service="qbittorrent-exporter",
                            networks=[NET])  # fmt: skip

    def build(group, sysctls):
        install(rt, "qbittorrent", options={"vpn": {"enabled": True}})
        records.upsert_app(rt.db, vpn.SHARED_ID, options={"vpn": bare(group), "members": ["qbittorrent"]},
                           exposure="internal", auth_mode="none")  # fmt: skip
        rt.docker.add_container(
            vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE,
            networks=[NET], inspect_extra={"HostConfig": {"Sysctls": sysctls}},
        )
        rt.docker.set_health(vpn.SHARED_CONTAINER, "healthy")
        return rt, base

    return build


def test_the_probe_is_unhealthy_when_the_sysctl_is_missing(side):
    rt, app = side(V4, {})
    result = probe_once(app, rt)
    assert not result.ok and result.detail == "vpn sidecar: ipv6 not disabled"


def test_the_probe_is_unhealthy_when_the_sysctl_is_wrong(side):
    rt, app = side(V4, {vpn.SYSCTL_IPV6: "0"})
    assert probe_once(app, rt).detail == "vpn sidecar: ipv6 not disabled"


def test_the_probe_accepts_the_rendered_sysctl(side):
    rt, app = side(V4, {vpn.SYSCTL_IPV6: "1"})
    result = probe_once(app, rt)
    assert result.ok, result.detail  # the assert passed and the app probe ran on
    assert "ipv6 not disabled" not in result.detail


def test_a_dual_stack_tunnel_is_not_asserted(side):
    rt, app = side(DUAL, {})
    assert probe_once(app, rt).ok


def test_an_openvpn_tunnel_is_asserted_too(side):
    rt, app = side(OVPN, {})
    assert probe_once(app, rt).detail == "vpn sidecar: ipv6 not disabled"
