"""``options.mount_sources`` -- the shared validator and the compose host-source override."""

from __future__ import annotations

from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, RenderError, mount_source_problems, render_app

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = Settings.model_validate({
    "network": {
        "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
        "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
    },
    "edge": {"domain": "example.com"},
})  # fmt: skip
KEY = "main:/usr/src/paperless/media"
ROOTS = {
    "state_root": "/var/lib/stackhull",
    "config_root": SETTINGS.paths.config_root,
    "data_root": SETTINGS.paths.data_root,
}


def manifest():
    return load_manifest(BUNDLED / "paperless" / "app.yml")


def problems(raw, **kw):
    return mount_source_problems(manifest(), raw, **{**ROOTS, **kw})


def sources(options):
    m = manifest()
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
        options=options, binds=desired_binds(m, {}, "domain", SETTINGS), addresses={},
        exposure="domain", cert="default",
    )  # fmt: skip
    doc = yaml.safe_load(render_app(m, ctx, {}).compose_yaml)
    return {b["target"]: b["source"] for b in doc["services"]["paperless"]["volumes"] if b["type"] == "bind"}


def test_the_named_config_mount_takes_the_override_and_the_rest_keep_the_default():
    got = sources({"mount_sources": {KEY: "/srv/old/media"}})
    assert got["/usr/src/paperless/media"] == "/srv/old/media"
    assert got["/usr/src/paperless/data"] == f"{SETTINGS.paths.config_root}/Paperless/data"


def test_no_override_renders_the_default():
    assert sources({})["/usr/src/paperless/media"] == f"{SETTINGS.paths.config_root}/Paperless/media"


def test_a_valid_entry_has_no_problems():
    assert problems({KEY: "/srv/old/media"}) == {}


@pytest.mark.parametrize(
    "key,path",
    [
        ("paperless:/nowhere", "/srv/x"),  # names no config mount
        (KEY, "relative/media"),
        (KEY, 5),
        (KEY, "/srv/old/../media"),  # not normalized
        (KEY, "/srv/old/"),
        (KEY, "/"),
        (KEY, "/var/lib/stackhull/x"),  # inside the state root
        (KEY, "/var/lib"),  # contains the state root
        (KEY, f"{SETTINGS.paths.config_root}/Paperless/media"),  # inside config_root
        (KEY, SETTINGS.paths.data_root),
    ],
)
def test_each_refusal_names_the_entry(key, path):
    assert set(problems({key: path})) == {key}


def test_the_avoid_roots_refuse_the_v1_install_dir():
    bad = problems({KEY: "/opt/v1/app"}, avoid=("/opt/v1",))
    assert "install or state dir" in bad[KEY]
    assert problems({KEY: "/opt/v1x/app"}, avoid=("/opt/v1",)) == {}


def test_the_renderer_raises_on_the_first_problem():
    with pytest.raises(RenderError, match="invalid options.mount_sources entry"):
        sources({"mount_sources": {KEY: "/"}})
