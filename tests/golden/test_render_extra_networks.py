"""Golden tests for extra-network attachments in the rendered compose file (WP-19 part a)."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.net.extra import Attachment
from stackhull.render.compose import RenderContext, RenderError, render_app

HERE = Path(__file__).parent
EXPECTED = HERE / "extra_networks"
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
exposure: { default: internal, allowed: [internal] }
health: { http: { container: main, port: 8080, path: / }, timeout: 3 }
"""


def render(manifest, attachments, *, supports=True, stack_net=None, extra_nets=None):
    settings = Settings.model_validate({"network": NETWORK})
    ctx = RenderContext(
        settings=settings, state=STATE, digests={"main": DIGEST}, rev=1, options={},
        binds=desired_binds(manifest, {}, "internal", settings), addresses={},
        attachments=attachments, supports_gw_priority=supports, stack_net=stack_net,
        extra_nets=extra_nets or {},
    )  # fmt: skip
    return render_app(manifest, ctx, {}).compose_yaml


def cases(tmp_path):
    path = tmp_path / "app.yml"
    path.write_text(APP, encoding="utf-8")
    m = load_manifest(path)
    return {
        "macvlan_gw_priority_static": lambda: render(
            m, (Attachment("lan", "main", 1, "192.0.2.20", "2001:db8:50::20"),)
        ),
        "ipvlan_l2_no_gw_priority": lambda: render(m, (Attachment("vlan", "main", None, "192.0.2.30", None),)),
        "macvlan_gw_priority_minus_one": lambda: render(m, (Attachment("lan", "main", -1, None, None),)),
    }


@pytest.mark.parametrize("name", ["macvlan_gw_priority_static", "ipvlan_l2_no_gw_priority", "macvlan_gw_priority_minus_one"])
def test_extra_network_golden(name, tmp_path):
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


def test_the_default_bridge_and_alias_stay_and_unset_keys_are_omitted(tmp_path):
    text = cases(tmp_path)["ipvlan_l2_no_gw_priority"]().decode()
    assert "stackhull:" in text and "seedbox" in text and "gw_priority" not in text
    assert "ipv6_address: null" not in text and "external: true" in text


def test_gw_priority_on_compose_2_32_is_refused_before_render(tmp_path):
    path = tmp_path / "app.yml"
    path.write_text(APP, encoding="utf-8")
    m = load_manifest(path)
    with pytest.raises(RenderError, match="gw_priority"):
        render(m, (Attachment("lan", "main", 1, None, None),), supports=False)
    render(m, (Attachment("lan", "main", None, None, None),), supports=False)  # no gw_priority: fine


def test_an_operator_gw_priority_wins_over_the_segmented_minus_one(tmp_path):
    """WP-303: a segmented render pins a StackHull-managed non-home net at -1; the operator's positive value stays highest."""
    path = tmp_path / "app.yml"
    path.write_text(APP, encoding="utf-8")
    m = load_manifest(path)
    out = render(m, (Attachment("lan", "main", 5, None, None),), stack_net="cs-media",
                 extra_nets={"main": ("cs-arr",)})  # fmt: skip
    nets = yaml.safe_load(out)["services"]["seedbox"]["networks"]
    assert nets["cs-media"] == {"aliases": ["seedbox"]}  # home keeps Docker's default 0
    assert nets["cs-arr"]["gw_priority"] == -1  # a StackHull-managed join sits below home
    assert nets["lan"]["gw_priority"] == 5  # the operator's value is untouched and is the highest
