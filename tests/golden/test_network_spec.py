"""Goldens of ``network_spec()`` for every v6 mode (the R15 golden test).

Regenerate with ``HULL_UPDATE_GOLDENS=1`` and review the diff.
"""

import ipaddress
import json
import os
from pathlib import Path

import pytest

from stackhull.core.settings import NetworkSettings, Settings
from stackhull.net.network import network_spec

GOLDEN = Path(__file__).parent / "network"
V6 = {
    "nat66": "2001:db8:1:2:3::/80",
    "ula": "fd12:3456:789a::/80",
    "routed": "3fff:0:0:1::/64",
    "off": None,
}


def settings_for(mode):
    return Settings(
        network=NetworkSettings(v4_subnet="10.89.0.0/24", v6_mode=mode, v6_subnet=V6[mode])
    )


def render(mode):
    return json.dumps(network_spec(settings_for(mode)), indent=2, sort_keys=True) + "\n"


@pytest.mark.parametrize("mode", list(V6))
def test_golden(mode):
    path = GOLDEN / f"{mode}.json"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        GOLDEN.mkdir(exist_ok=True)
        path.write_bytes(render(mode).encode("utf-8"))
    assert path.read_bytes().decode("utf-8").replace("\r\n", "\n") == render(mode)


@pytest.mark.parametrize("mode", list(V6))
def test_invariants(mode):
    spec = network_spec(settings_for(mode))
    assert spec["enable_ipv6"] is (mode != "off")
    assert len(spec["ipam"]) == (1 if mode == "off" else 2)
    for entry in spec["ipam"]:
        subnet = ipaddress.ip_network(entry["subnet"])
        assert ipaddress.ip_network(entry["ip_range"]) == next(subnet.subnets(prefixlen_diff=1))
    expected = {"nat66": "nat", "ula": "nat", "routed": "routed"}.get(mode)
    got = spec["options"].get("com.docker.network.bridge.gateway_mode_ipv6")
    assert got == expected
    assert spec["labels"] == {
        "io.stackhull.managed": "true",
        "io.stackhull.network": "default",
    }
