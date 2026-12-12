"""Golden tests for the ``ports:`` and static-address rendering (WP-18 part a2)."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app

HERE = Path(__file__).parent
EXPECTED = HERE / "ports"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
APP = """
id: seedbox
name: Seedbox
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/seedbox
    tag: "1"
    runs_as: image
    ports:
      - { container: 42069, proto: tcp, default_host: 42069 }
      - { container: 42069, proto: udp, default_host: 42069 }
exposure: { default: internal, allowed: [internal] }
health: { http: { container: main, port: 8080, path: / }, timeout: 3 }
"""


def bind(port, family="both", **extra):
    return {"container": "main", "container_port": port, "proto": "tcp", "host_port": port,
            "family": family, **extra}  # fmt: skip


def render(manifest, options, settings=None, addresses=None):
    settings = Settings.model_validate(settings or {"network": NETWORK})
    ctx = RenderContext(  # the fixture is an internal-only app: it is grandfathered, so its ports still render (D49)
        settings=settings, state=STATE, digests={"main": DIGEST}, rev=1, options=options,
        binds=desired_binds(manifest, options, "internal", settings, publish_legacy=True), addresses=addresses or {},
    )  # fmt: skip
    return render_app(manifest, ctx, {}).compose_yaml


def cases(tmp_path):
    path = tmp_path / "app.yml"
    path.write_text(APP, encoding="utf-8")
    m = load_manifest(path)
    traefik = load_manifest(BUNDLED / "traefik" / "app.yml")
    edge = {"network": NETWORK, "edge": {"https_port": 8443}}
    v6 = bind(42069, "v6", host_ip_v6="2001:db8::10")
    v4 = {"container": "main", "container_port": 42069, "proto": "tcp", "host_port": 42069, "family": "v4"}
    return {
        "dual_stack_tcp_udp": lambda: render(m, {}),
        "v4_only_bind": lambda: render(m, {"network": {"binds": [v4]}}),
        "v6_only_specific_host_ip": lambda: render(m, {"network": {"binds": [v6]}}),
        "static_addresses": lambda: render(
            m, {}, addresses={"main": {"v4": "172.30.0.50", "v6": "2001:db8:30::50"}}
        ),
        "traefik_edge_port_8443": lambda: render(traefik, {}, edge),
    }


NAMES = ["dual_stack_tcp_udp", "v4_only_bind", "v6_only_specific_host_ip", "static_addresses",
         "traefik_edge_port_8443"]  # fmt: skip


@pytest.mark.parametrize("name", NAMES)
def test_ports_golden(name, tmp_path):
    actual = cases(tmp_path)[name]()
    target = EXPECTED / f"{name}.compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        EXPECTED.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(
            on_disk.decode().splitlines(), actual.decode().splitlines(), name, "actual", lineterm=""
        )
        pytest.fail("\n".join(diff))


def test_the_dual_stack_case_has_four_entries_each_with_a_host_ip(tmp_path):
    text = cases(tmp_path)["dual_stack_tcp_udp"]().decode()
    assert text.count("host_ip:") == 4
    assert text.count("published:") == 4
    assert "published: '42069'" in text or 'published: "42069"' in text
