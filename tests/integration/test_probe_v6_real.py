"""Both IPv6 probes against a real dual-stack network (Linux + Docker, run as root).

Skipped in CI. The real-host proof is WP-10 check 2 on the gate VM.
"""

import secrets

import pytest

from stackhull.core.settings import NetworkSettings, Settings
from stackhull.docker.controller import Docker
from stackhull.docker.images import helper_image
from stackhull.net.network import ensure_network
from stackhull.net.probe_v6 import classify, run_probe

pytestmark = [pytest.mark.linux, pytest.mark.docker, pytest.mark.docker_heavy]


@pytest.mark.parametrize("libc", ["musl", "glibc"])
def test_probe_runs_on_a_real_dual_stack_network(libc, state_dir):
    docker = Docker()
    docker._sdk().images.pull(helper_image(f"probe-{libc}"))
    name = f"cs-test-probe-{secrets.token_hex(3)}"
    settings = Settings(network=NetworkSettings(
        name=name, v4_subnet="10.250.77.0/24", v6_mode="nat66",
        v6_subnet=f"2001:db8:{secrets.randbelow(0xFFFF):x}:77:1::/80",
    ))  # fmt: skip
    try:
        assert ensure_network(settings, docker, paths=state_dir) == "created"
        run = run_probe(docker, libc, settings)
        assert run.output is not None and run.output["libc"] == libc
        result = classify(run, "nat66")
        # egress depends on the host's v6 uplink; the probe itself must have run and parsed
        assert result.id == f"ipv6.probe.{libc}"
        assert result.data["libc"] == libc and "egress" in result.data
    finally:
        docker.network_remove(name)
