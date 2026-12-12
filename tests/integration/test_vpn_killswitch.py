"""Kill-switch proof on a real daemon (Linux + Docker, run as root). Marked ``docker_heavy``,
so it needs ``CS_TEST_DOCKER_HEAVY=1`` and is skipped in CI.

A busybox probe joins gluetun's namespace (``container:<gluetun>``), the way a VPN-routed app does.
The first test points gluetun at an RFC 5737 endpoint that never connects: the probe must reach only
the bridge, and no DNS query may leave. The second runs a throwaway WireGuard server on the test
bridge (alpine with ``wireguard-tools``, so it needs the registry and an apk mirror): with the tunnel
up, bridge aliases and external names resolve; with the server's ``wg0`` down, external names fail
and the alias still resolves (ADR-046). Keys are generated for the run; no address is printed.
"""

import base64
import os
import secrets
import time

import pytest
from docker.types import IPAMConfig, IPAMPool

from stackhull.apps import vpn
from stackhull.docker.controller import Docker
from stackhull.docker.images import helper_image

pytestmark = [pytest.mark.linux, pytest.mark.docker, pytest.mark.docker_heavy]

SUBNET = "10.250.78.0/24"
# Test-only digest-pinned alpine (alpine:3.22 index digest, checked 2026-10-18) for the WireGuard server.
TEST_ALPINE = (
    "docker.io/library/alpine:3.22"
    "@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8"
)
_SERVER = (
    "apk add -q wireguard-tools iptables >/dev/null && sk=$(wg genkey) && ck=$(wg genkey) && "
    'echo "$sk" > /k && ip link add wg0 type wireguard && '
    'wg set wg0 listen-port 51820 private-key /k peer "$(echo "$ck" | wg pubkey)" allowed-ips 10.64.0.2/32 && '
    "ip addr add 10.64.0.1/24 dev wg0 && ip link set wg0 up && "
    "iptables -t nat -A POSTROUTING -s 10.64.0.0/24 -o eth0 -j MASQUERADE && rm /k && "
    'echo "$sk" | wg pubkey && echo "$ck"'
)


def _key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def _run(client, image, name, **kw):
    return client.containers.run(image, name=name, detach=True, **kw)


def _sh(container, script):
    """Run ``script`` in the container; return ``(exit code, output)``."""
    code, out = container.exec_run(["sh", "-c", script])
    return code, out.decode(errors="replace")


@pytest.fixture
def lab(busybox):
    docker = Docker()
    client = docker._sdk()
    for ref in (helper_image("gluetun"), busybox):
        client.images.pull(ref)
    tag = secrets.token_hex(3)
    net = client.networks.create(
        f"cs-test-vpn-{tag}",
        driver="bridge",
        ipam=IPAMConfig(pool_configs=[IPAMPool(subnet=SUBNET)]),
    )
    made = []
    try:
        yield SimpleLab(client, net, tag, made, busybox)
    finally:
        for c in reversed(made):
            try:
                c.remove(force=True)
            except Exception:  # best effort: the container may already be gone
                pass
        net.remove()


class SimpleLab:
    """The started containers, removed by the fixture."""

    def __init__(self, client, net, tag, made, busybox):
        """Hold the SDK client, network, name tag and the list of started containers."""
        self.client, self.net, self.tag, self.made, self.busybox = (
            client,
            net,
            tag,
            made,
            busybox,
        )

    def start(self, image, name, **kw):
        """Start a detached container and remember it."""
        c = _run(self.client, image, f"{name}-{self.tag}", **kw)
        self.made.append(c)
        return c

    def ip(self, container):
        """Return the container's address on the test bridge."""
        container.reload()
        return container.attrs["NetworkSettings"]["Networks"][self.net.name]["IPAddress"]

    def peer(self):
        """Start a busybox on the bridge, the alias a VPN-routed app must still resolve."""
        return self.start(self.busybox, "cs-test-vpn-peer", command=["sleep", "600"], network=self.net.name)

    def gluetun(self, options, private_key):
        """Start gluetun with the rendered environment; ``private_key`` stands in for the secret."""
        env = vpn.gluetun_env(options, [SUBNET])
        env["WIREGUARD_PRIVATE_KEY"] = private_key
        return self.start(helper_image("gluetun"), "cs-test-vpn-gluetun", environment=env, cap_add=["NET_ADMIN"],
                          devices=["/dev/net/tun:/dev/net/tun"], network=self.net.name)  # fmt: skip

    def probe(self, gluetun):
        """Start a busybox in gluetun's namespace, the way a VPN-routed app runs."""
        return self.start(self.busybox, "cs-test-vpn-app", command=["sleep", "600"],
                          network_mode=f"container:{gluetun.name}")  # fmt: skip


def _custom(endpoint_ip, server_public_key):
    return vpn.VpnOptions(enabled=True, provider="custom", type="wireguard", wireguard_addresses=["10.64.0.2/32"],
                          endpoint_ip=endpoint_ip, endpoint_port=51820, server_public_key=server_public_key)  # fmt: skip


def _wait_healthy(container, seconds=90):
    for _ in range(seconds // 2):
        container.reload()
        if container.attrs["State"].get("Health", {}).get("Status") == "healthy":
            return True
        time.sleep(2)
    return False


def test_gluetun_leaves_a_namespace_sharer_no_way_out_and_keeps_the_bridge(lab):
    peer_ip = lab.ip(lab.peer())
    gluetun = lab.gluetun(_custom("192.0.2.1", _key()), _key())
    time.sleep(8)  # let gluetun install its firewall; the tunnel itself can never come up
    probe = lab.probe(gluetun)

    # the bridge stays reachable through gluetun's firewall exception
    assert _sh(probe, f"ping -c 1 -W 3 {peer_ip}")[0] == 0
    # nothing else does: no v4 egress, no v6 egress
    assert _sh(probe, "ping -c 1 -W 3 1.1.1.1")[0] != 0
    assert _sh(probe, "ping -6 -c 1 -W 3 2606:4700:4700::1111")[0] != 0
    # and no DNS query leaves, neither to a named server nor through the namespace's own resolver
    # (Docker's 127.0.0.11 would forward from the host namespace, past gluetun's firewall)
    assert _sh(probe, "nslookup example.com 1.1.1.1")[0] != 0
    assert _sh(probe, "nslookup example.com")[0] != 0

    # stopping gluetun leaves the sharer with loopback only: the kill switch never falls open
    gluetun.stop(timeout=5)
    code, out = _sh(probe, "ip -o addr show | grep -v ' lo ' | grep -c inet")
    assert out.strip() in ("0", "") or code != 0
    assert _sh(probe, "ping -c 1 -W 3 1.1.1.1")[0] != 0


def test_with_the_tunnel_up_names_resolve_and_a_dropped_tunnel_leaks_no_dns(lab):
    lab.client.images.pull(TEST_ALPINE)
    server = lab.start(TEST_ALPINE, "cs-test-vpn-wgserver", command=["sleep", "600"], network=lab.net.name,
                       cap_add=["NET_ADMIN"], sysctls={"net.ipv4.ip_forward": "1"})  # fmt: skip
    code, out = _sh(server, _SERVER)
    assert code == 0, "the lab WireGuard server did not start"
    server_public, client_private = out.split()[-2:]
    peer = lab.peer()
    gluetun = lab.gluetun(_custom(lab.ip(server), server_public), client_private)
    assert _wait_healthy(gluetun), "gluetun never reported the tunnel healthy"
    probe = lab.probe(gluetun)

    # tunnel up: the bridge alias and an external name both resolve, and egress goes through the tunnel
    assert _sh(probe, f"nslookup {peer.name}")[0] == 0
    assert _sh(probe, "nslookup example.com")[0] == 0
    assert _sh(probe, "ping -c 1 -W 3 1.1.1.1")[0] == 0

    # tunnel down at the server: external names fail, the alias stays. The name is one neither this test
    # nor gluetun asked before (its health check resolves github.com), so no cached answer hides a leak.
    assert _sh(server, "ip link set wg0 down")[0] == 0
    time.sleep(3)
    assert _sh(probe, "nslookup example.net")[0] != 0
    assert _sh(probe, "ping -c 1 -W 3 1.1.1.1")[0] != 0
    assert _sh(probe, f"nslookup {peer.name}")[0] == 0
