"""The health gate finds a VPN app's sidecar on its internal ``cs-<app>-vpn`` network."""

from __future__ import annotations

from types import SimpleNamespace

from stackhull.apps import vpn
from stackhull.lifecycle import health


def rt(containers=None):
    containers = containers or {}
    return SimpleNamespace(
        settings=SimpleNamespace(network=SimpleNamespace(name="stackhull")),
        docker=SimpleNamespace(inspect_container=containers.get),
    )


def sidecar(project, nets):
    return {
        "HostConfig": {"NetworkMode": "bridge"},
        "Config": {"Labels": {health.PROJECT_LABEL: project}},
        "NetworkSettings": {"Networks": {n: {"IPAddress": ip} for n, ip in nets.items()}},
    }


def test_a_vpn_apps_sidecar_is_probed_on_its_internal_network():
    info = sidecar("cs-paperless", {vpn.sidecar_network("paperless"): "172.30.0.5"})
    assert health._address(rt(), "cs-paperless-gotenberg", info) == "172.30.0.5"


def test_the_cs_bridge_address_still_wins_when_present():
    info = sidecar("cs-paperless", {"stackhull": "172.20.0.9", vpn.sidecar_network("paperless"): "172.30.0.5"})
    assert health._address(rt(), "cs-paperless-gotenberg", info) == "172.20.0.9"


def test_another_apps_internal_network_is_not_used():
    info = sidecar("cs-paperless", {vpn.sidecar_network("trawl"): "172.31.0.5"})
    assert health._address(rt(), "cs-paperless-gotenberg", info) is None


def test_an_unlabelled_container_on_an_unknown_network_has_no_address():
    info = {"NetworkSettings": {"Networks": {"other": {"IPAddress": "172.29.0.2"}}}}
    assert health._address(rt(), "cs-x", info) is None


def test_the_probe_reaches_the_sidecar_on_its_internal_network(monkeypatch):
    info = sidecar("cs-paperless", {vpn.sidecar_network("paperless"): "172.30.0.5"})
    info["State"] = {"Status": "running"}
    seen = {}

    class Conn:
        def close(self):
            pass

    def connect(addr, timeout):
        seen["addr"] = addr
        return Conn()

    monkeypatch.setattr(health.socket, "create_connection", connect)
    r = health._one(rt({"cs-paperless-redis": info}), "cs-paperless-redis", health.TcpProbe(container="redis", port=6379), {})
    assert r.ok and seen["addr"] == ("172.30.0.5", 6379)
