"""The cs-observe link network on a real daemon (ADR-093), the WSL smoke automated.

``link_net.ensure_link_networks`` creates the network under a throwaway prefix; busybox ``httpd`` containers
stand in for Loki (observe only) and for a member on both networks, and a plain container on a throwaway
"Stackhull" network shows the isolation. Needs Linux and Docker (``-m "linux and docker"``), as
``test_shared_vpn_real.py``. Marked ``docker_heavy`` and an expected failure: the fixture builds a runtime
without a database, and the network allocator now records its pick there. Every object
is named ``linknet-it-<random>-*`` and removed by exact name.
"""

from __future__ import annotations

import secrets
import subprocess
from types import SimpleNamespace

import pytest

from stackhull.apps.registry import Registry
from stackhull.core.checks import SystemHostProbe
from stackhull.docker.controller import Docker
from stackhull.lifecycle import link_net, stack_net

pytestmark = [
    pytest.mark.linux,
    pytest.mark.docker,
    pytest.mark.docker_heavy,
    pytest.mark.xfail(strict=True, raises=AttributeError, reason="the fixture's runtime has no database; the network allocator needs one"),
]

HTTPD = 'mkdir -p /www && echo ok > /www/ready && exec httpd -f -p 3100 -h /www'


def sh(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120, check=check)


def fetch(busybox: str, network: str, url: str) -> subprocess.CompletedProcess[str]:
    return sh("run", "--rm", "--network", network, busybox, "wget", "-T3", "-qO-", url, check=False)


@pytest.fixture
def smoke(busybox, monkeypatch):
    prefix = f"linknet-it-{secrets.token_hex(3)}-"
    names = {"cs": f"{prefix}cs", "observe": f"{prefix}observe", "loki": f"{prefix}loki", "both": f"{prefix}both"}
    monkeypatch.setattr(link_net, "_held", lambda: {"network"})  # no Stackhull state dir: act as a lock holder does
    reg = Registry.load()
    rt = SimpleNamespace(docker=Docker(), host=SystemHostProbe(), registry=reg, db=None, paths=None)
    ctx = SimpleNamespace(runtime=rt, log=lambda s: None)
    try:
        sh("network", "create", names["cs"])
        assert stack_net.ensure_app(ctx, reg.get("loki"), name_prefix=prefix) == [names["observe"]]
        assert stack_net.ensure_app(ctx, reg.get("grafana"), name_prefix=prefix) == []
        sh("run", "-d", "--name", names["loki"], "--network", names["observe"], "--network-alias", "loki",
           busybox, "sh", "-c", HTTPD)  # fmt: skip
        sh("run", "-d", "--name", names["both"], "--network", names["cs"], "--network-alias", "grafana",
           busybox, "sh", "-c", HTTPD.replace("3100", "3000"))  # fmt: skip
        sh("network", "connect", "--alias", "grafana", names["observe"], names["both"])
        yield names, rt
    finally:
        for c in (names["loki"], names["both"]):
            sh("rm", "-f", c, check=False)
        for n in (names["observe"], names["cs"]):
            sh("network", "rm", n, check=False)


def test_link_network_is_ours_v4_only_and_not_internal(smoke):
    names, rt = smoke
    net = rt.docker.network_inspect(names["observe"])
    assert net["Labels"]["io.stackhull.managed"] == "true"
    assert net["Labels"]["io.stackhull.network"] == "link:observe"
    assert net["Driver"] == "bridge" and not net["EnableIPv6"] and not net["Internal"]


def test_members_reach_loki_by_alias_and_cs_only_does_not(smoke, busybox):
    names, _ = smoke
    assert fetch(busybox, f"container:{names['both']}", "http://loki:3100/ready").stdout.strip() == "ok"
    plain = fetch(busybox, names["cs"], "http://loki:3100/ready")
    assert plain.returncode != 0 and plain.stdout.strip() == ""
    ip = sh("inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{names["observe"]}").IPAddress}}}}',
            names["loki"]).stdout.strip()  # fmt: skip
    assert ip
    assert fetch(busybox, names["cs"], f"http://{ip}:3100/ready").returncode != 0
    assert fetch(busybox, names["cs"], "http://grafana:3000/ready").stdout.strip() == "ok"  # the Stackhull side works
    nets = sh("inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", names["loki"])
    assert nets.stdout.split() == [names["observe"]]
