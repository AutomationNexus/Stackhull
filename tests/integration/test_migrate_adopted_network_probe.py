"""Adopt a foreign-labelled dual-stack network and probe IPv6 egress on it (RISKS R14).

Needs Linux, a Docker daemon (``CS_TEST_DOCKER=1``) and root. It is marked ``docker_heavy``, so it also
needs ``CS_TEST_DOCKER_HEAVY=1`` and is skipped in CI. Skipped otherwise, with a reason, by the ``linux``,
``docker`` and ``docker_heavy`` markers in ``tests/conftest.py``. The real proof is the release gate run.
"""

import secrets

import pytest

from stackhull.core.settings import Settings
from stackhull.docker.controller import Docker
from stackhull.docker.images import helper_image
from stackhull.net.network import adopt_network, ensure_network
from stackhull.net.probe_v6 import classify, run_probe

pytestmark = [pytest.mark.linux, pytest.mark.docker, pytest.mark.docker_heavy]

FOREIGN = {"com.docker.compose.project": "cs-test-foreign", "com.docker.compose.network": "default"}


@pytest.mark.parametrize("libc", ["musl", "glibc"])
def test_adopted_network_is_unchanged_and_the_probe_runs_on_it(libc, state_dir):
    docker = Docker()
    docker._sdk().images.pull(helper_image(f"probe-{libc}"))
    name = f"cs-test-adopt-{secrets.token_hex(3)}"
    docker.network_create(
        name, driver="bridge", enable_ipv6=True, labels=FOREIGN,
        ipam=[{"subnet": "10.11.12.0/24", "gateway": "10.11.12.1"},
              {"subnet": f"2001:db8:{secrets.randbelow(0xFFFF):x}:11:12::/80", "gateway": ""}],
    )  # fmt: skip
    try:
        before = docker.network_inspect(name)
        adopted = adopt_network(name, docker)
        settings = Settings(network=adopted)
        assert ensure_network(settings, docker, paths=state_dir) == "adopted"
        after = docker.network_inspect(name)
        assert (after["Id"], after["Labels"], after["EnableIPv6"], after["IPAM"]) == (
            before["Id"], before["Labels"], before["EnableIPv6"], before["IPAM"],
        )  # fmt: skip
        run = run_probe(docker, libc, settings)
        assert run.output is not None and run.output["libc"] == libc
        assert classify(run, adopted.v6_mode).id == f"ipv6.probe.{libc}"
    finally:
        docker.network_remove(name)
