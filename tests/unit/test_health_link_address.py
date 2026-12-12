"""``health._address`` reaches an observe-only app on ``cs-observe``: StackHull network, then link, then vpn."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from stackhull.apps import linknet, vpn
from stackhull.lifecycle import health

OBS = linknet.docker_name("observe")


def rt():
    return SimpleNamespace(settings=SimpleNamespace(network=SimpleNamespace(name="stackhull")),
                           docker=SimpleNamespace(inspect_container=lambda name: None))  # fmt: skip


def info(project, nets):
    return {"HostConfig": {"NetworkMode": "bridge"}, "Config": {"Labels": {health.PROJECT_LABEL: project}},
            "NetworkSettings": {"Networks": {n: {"IPAddress": ip} for n, ip in nets.items()}}}  # fmt: skip


@pytest.mark.parametrize(("nets", "want"), [
    ({"stackhull": "172.20.0.9", OBS: "10.1.0.2", vpn.sidecar_network("grafana"): "172.30.0.5"}, "172.20.0.9"),
    ({OBS: "10.1.0.2", vpn.sidecar_network("grafana"): "172.30.0.5"}, "10.1.0.2"),
    ({vpn.sidecar_network("grafana"): "172.30.0.5"}, "172.30.0.5"),
    ({"stackhull": "", OBS: "10.1.0.2"}, "10.1.0.2"),
])  # fmt: skip
def test_the_address_order_is_cs_then_link_then_vpn(nets, want):
    assert health._address(rt(), "cs-grafana", info("cs-grafana", nets)) == want


def test_an_observe_only_container_is_probed_on_its_link_ip(monkeypatch):
    loki = info("cs-loki", {OBS: "10.1.0.3"})
    loki["State"] = {"Status": "running"}
    seen = {}

    class Conn:
        def close(self):
            pass

    def connect(addr, timeout):
        seen["addr"] = addr
        return Conn()

    monkeypatch.setattr(health.socket, "create_connection", connect)
    r = SimpleNamespace(settings=rt().settings, docker=SimpleNamespace(inspect_container=lambda n: loki))
    res = health._one(r, "cs-loki", health.TcpProbe(container="main", port=3100), {})
    assert seen["addr"] == ("10.1.0.3", 3100) and res.ok, res


def test_a_container_on_no_reachable_network_says_so_without_naming_the_cs_network():
    r = SimpleNamespace(settings=rt().settings,
                        docker=SimpleNamespace(inspect_container=lambda n: {"State": {"Status": "running"},
                                                                            "NetworkSettings": {"Networks": {}}}))  # fmt: skip
    res = health._one(r, "cs-loki", health.TcpProbe(container="main", port=3100), {})
    assert not res.ok and res.detail == "container cs-loki has no address this host can reach"
