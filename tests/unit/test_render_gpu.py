"""The ``gpu`` option renders devices/group_add (dri) or a device reservation (nvidia)."""

from __future__ import annotations

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, RenderError, render_app

GOLDEN = Path(__file__).parents[1] / "golden"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = {
    "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
    "edge": {"domain": "example.com"},
}  # fmt: skip
EXPOSURE = {"plex": "lan", "stash": "domain"}
CASES = {
    "plex-gpu-dri": ("plex", "dri", (105, 44)),
    "plex-gpu-nvidia": ("plex", "nvidia", ()),
    "stash-gpu-dri": ("stash", "dri", (105, 44, 105)),
}


def render(app_id, gpu=None, gids=(), manifest_path=None):
    m = load_manifest(manifest_path or BUNDLED / app_id / "app.yml")
    settings = Settings.model_validate(SETTINGS)
    options = {} if gpu is None else {"gpu": gpu}
    ctx = RenderContext(
        settings=settings, state=STATE, digests={"main": DIGEST, "redis": DIGEST}, rev=1, options=options,
        binds=desired_binds(m, {}, EXPOSURE[app_id], settings), addresses={}, exposure=EXPOSURE[app_id],
        cert="default" if m.certs else None, gpu_gids=gids,
    )  # fmt: skip
    return render_app(m, ctx, {})


@pytest.mark.parametrize("case", list(CASES))
def test_gpu_golden(case):
    app_id, mode, gids = CASES[case]
    actual = render(app_id, mode, gids).compose_yaml
    target = GOLDEN / case / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(on_disk.decode().splitlines(), actual.decode().splitlines(), case, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def main_service(result):
    return next(iter(yaml.safe_load(result.compose_yaml)["services"].values()))


@pytest.mark.parametrize("app_id", ["plex", "stash"])
def test_gpu_none_renders_exactly_as_before(app_id):
    base = render(app_id)
    for off in ("none", None, False):
        same = render(app_id, off, gids=(44,))  # facts are ignored without the option
        assert same.compose_yaml == base.compose_yaml and same.render_hash == base.render_hash


def test_dri_adds_the_device_and_the_sorted_unique_numeric_groups():
    svc = main_service(render("plex", "dri", (105, 44, 105)))
    assert svc["devices"] == ["/dev/dri:/dev/dri"] and svc["group_add"] == ["44", "105"]
    assert "deploy" not in svc and "NVIDIA_VISIBLE_DEVICES" not in svc.get("environment", {})


def test_dri_without_group_facts_adds_no_group():
    assert "group_add" not in main_service(render("plex", "dri", ()))


def test_nvidia_reserves_the_gpu_with_the_video_capability_and_no_device_nodes():
    svc = main_service(render("plex", "nvidia"))
    assert svc["deploy"]["resources"]["reservations"]["devices"] == [
        {"driver": "nvidia", "count": "all", "capabilities": ["gpu"]}]  # fmt: skip
    assert svc["environment"]["NVIDIA_VISIBLE_DEVICES"] == "all"
    assert svc["environment"]["NVIDIA_DRIVER_CAPABILITIES"] == "compute,video,utility"
    assert "devices" not in svc and "group_add" not in svc


def test_a_changed_gid_changes_the_render_hash():
    one, two = render("plex", "dri", (44,)), render("plex", "dri", (44, 105))
    assert one.render_hash != two.render_hash
    assert render("plex", "dri", (44,)).render_hash == one.render_hash


@pytest.mark.parametrize("mode", ["none", "dri", "nvidia"])
def test_no_runtime_key_is_ever_rendered(mode):
    assert "runtime:" not in render("plex", mode, (44,)).compose_yaml.decode()


def test_gpu_on_an_app_without_the_capability_is_rejected(tmp_path):
    src = (BUNDLED / "plex" / "app.yml").read_text(encoding="utf-8")
    assert "capabilities: [certs, gpu, vpn]" in src
    (tmp_path / "app.yml").write_text(src.replace("capabilities: [certs, gpu, vpn]", "capabilities: [certs, vpn]"),
                                      encoding="utf-8")  # fmt: skip
    with pytest.raises(RenderError, match="gpu capability"):
        render("plex", "dri", manifest_path=tmp_path / "app.yml")


@pytest.mark.parametrize("bad", [True, "all", "intel", ["dri"]])
def test_an_unknown_gpu_value_is_rejected(bad):
    with pytest.raises(RenderError, match="gpu option must be"):
        render("plex", bad)


def test_a_stored_dri_value_renders_after_the_option_guard_lifted():
    """A stored value no longer breaks the app's next redeploy."""
    assert main_service(render("stash", "dri", (44,)))["devices"] == ["/dev/dri:/dev/dri"]
