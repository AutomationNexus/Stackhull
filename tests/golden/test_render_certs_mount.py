"""Golden tests for the ``certs`` mount kind in the rendered compose file (WP-22 part a)."""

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
EXPECTED = HERE / "certs_mount"
APPS = HERE.parent / "fixtures" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip


def render(app_id: str, cert: str | None) -> bytes:
    manifest = load_manifest(APPS / app_id / "app.yml")
    settings = Settings.model_validate({"network": NETWORK})
    ctx = RenderContext(
        settings=settings, state=STATE, digests={"main": DIGEST}, rev=1, options={},
        binds=desired_binds(manifest, {}, "domain", settings), addresses={}, attachments=(), cert=cert,
    )  # fmt: skip
    return render_app(manifest, ctx, {}).compose_yaml


CASES = {
    "plexlike_default": lambda: render("plexlike", "default"),
    "stalwartlike_default": lambda: render("stalwartlike", "default"),
    "plexlike_not_a_consumer": lambda: render("plexlike", None),
}


@pytest.mark.parametrize("name", list(CASES))
def test_certs_mount_golden(name):
    actual = CASES[name]()
    target = EXPECTED / f"{name}.compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        EXPECTED.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(on_disk.decode().splitlines(), actual.decode().splitlines(), name, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def test_the_mount_is_read_only_at_the_target_and_only_for_consumers():
    mounted = CASES["plexlike_default"]().decode()
    assert "source: /var/lib/stackhull/certs/default" in mounted and "target: /certs" in mounted
    assert mounted.count("read_only: true") >= 2
    assert "/certs" not in CASES["plexlike_not_a_consumer"]().decode()


def test_an_image_user_with_the_certs_mount_gets_the_media_group_only_as_a_consumer():
    import yaml

    svc = next(iter(yaml.safe_load(CASES["stalwartlike_default"]())["services"].values()))
    assert svc["group_add"] == [str(Settings.model_validate({"network": NETWORK}).media.pgid)]
    plain = next(iter(yaml.safe_load(CASES["plexlike_not_a_consumer"]())["services"].values()))
    assert "group_add" not in plain
