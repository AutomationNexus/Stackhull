"""One scenario, run against the fake always and the real daemon when available."""

import secrets
import time

import pytest
import yaml

from stackhull.docker.controller import MANAGED_LABEL, Docker, DockerError, ProjectName
from stackhull.docker.fake import FakeDocker
from stackhull.docker.images import validate_pinned_ref

PARAMS = [
    pytest.param("fake", id="fake"),
    pytest.param("real", id="real", marks=[pytest.mark.docker, pytest.mark.linux]),
]


def _compose_file(image, container, network):
    return yaml.safe_dump(
        {
            "services": {
                "app": {
                    "image": image,
                    "container_name": container,
                    "command": ["sleep", "300"],
                    "labels": {MANAGED_LABEL: "true"},
                    "networks": ["net"],
                }
            },
            "networks": {"net": {"external": True, "name": network}},
        }
    )


@pytest.mark.parametrize("kind", PARAMS)
def test_docker_parity_scenario(kind, busybox, tmp_path):
    assert validate_pinned_ref(busybox)
    docker = FakeDocker() if kind == "fake" else Docker()
    tag = secrets.token_hex(3)
    project = ProjectName(f"cs-paritytest{tag}")
    network = f"cs-paritytest{tag}"
    container = f"cs-paritytest{tag}-app"
    n = secrets.randbelow(256)
    v4 = f"172.30.{n}.0/24"
    v6 = f"2001:db8:{n:x}:{n:x}:{n:x}::/80"
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "compose.yml").write_text(_compose_file(busybox, container, network))
    try:
        # 1. network: EnableIPv6 and both subnets through the same key paths
        net = docker.network_create(
            network,
            driver="bridge",
            enable_ipv6=True,
            ipam=[{"subnet": v4}, {"subnet": v6}],
            labels={MANAGED_LABEL: "true"},
        )
        assert net["EnableIPv6"] is True
        assert {p["Subnet"] for p in net["IPAM"]["Config"]} == {v4, v6}
        assert net["Labels"][MANAGED_LABEL] == "true"

        # 2-3. up; labels and StartedAt
        assert docker.compose_up(project, stack).ok
        first = docker.inspect_container(container)
        assert first["Config"]["Labels"][MANAGED_LABEL] == "true"
        assert first["Config"]["Labels"]["com.docker.compose.project"] == str(project)
        assert first["State"]["Status"] == "running"
        started = first["State"]["StartedAt"]
        assert network in first["NetworkSettings"]["Networks"]

        # 4. an unchanged up must not restart anything
        assert docker.compose_up(project, stack).ok
        assert docker.inspect_container(container)["State"]["StartedAt"] == started

        # 5. compose restart changes StartedAt
        assert docker.compose_restart(project, stack).ok
        restarted = docker.inspect_container(container)["State"]["StartedAt"]
        assert restarted != started

        # 6. restart_container is observed
        result = docker.restart_container(container)
        assert result.started_before != result.started_after

        # 7. exec
        res = docker.exec(container, ["echo", "ok"])
        assert (res.exit_code, res.stdout) == (0, "ok\n")

        # 8. no Config.Env by default
        assert "Env" not in docker.inspect_container(container)["Config"]

        # 9. down removes the container but keeps the external network
        assert docker.compose_down(project, stack).ok
        assert docker.inspect_container(container) is None
        assert docker.network_inspect(network) is not None
    finally:
        docker.compose_down(project, stack)
        docker.network_remove(network)
    # 10. cleanup
    assert docker.network_inspect(network) is None


@pytest.mark.docker
@pytest.mark.linux
def test_real_exec_deadline_holds_for_a_silent_command(busybox, tmp_path):
    """A command that prints nothing and never exits is cut at the deadline; needs a daemon."""
    docker = Docker()
    tag = secrets.token_hex(3)
    project = ProjectName(f"cs-execdeadline{tag}")
    network = f"cs-execdeadline{tag}"
    container = f"cs-execdeadline{tag}-app"
    stack = tmp_path / "stack"
    stack.mkdir()
    (stack / "compose.yml").write_text(_compose_file(busybox, container, network))
    n = secrets.randbelow(256)
    docker.network_create(
        network,
        driver="bridge",
        enable_ipv6=False,
        ipam=[{"subnet": f"172.31.{n}.0/24"}],
        labels={MANAGED_LABEL: "true"},
    )
    try:
        assert docker.compose_up(project, stack).ok
        start = time.monotonic()
        with pytest.raises(DockerError) as ei:
            docker.exec(container, ["sleep", "30"], timeout=2)
        assert ei.value.status == 408
        assert time.monotonic() - start < 6
    finally:
        docker.compose_down(project, stack)
        docker.network_remove(network)
