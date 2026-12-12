"""Golden tests for the pilot trio's rendered stacks (WP-21 part b): qbittorrent, sonarr, prowlarr."""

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
EXPECTED = HERE / "pilot"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
SETTINGS = {"network": NETWORK, "edge": {"domain": "example.com"}}
APPS = ["qbittorrent", "sonarr", "prowlarr", "radarr", "whisparr", "lidarr", "sabnzbd", "bazarr", "profilarr", "jackett"]


def render(app_id, exposure="lan"):
    m = load_manifest(BUNDLED / app_id / "app.yml")
    settings = Settings.model_validate(SETTINGS)
    ctx = RenderContext(
        settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options={},
        binds=desired_binds(m, {}, exposure, settings), addresses={}, exposure=exposure,
    )  # fmt: skip
    return render_app(m, ctx, {})


@pytest.mark.parametrize("app_id", APPS)
def test_pilot_golden(app_id):
    actual = render(app_id).compose_yaml
    target = EXPECTED / f"{app_id}.compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        EXPECTED.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(
            on_disk.decode().splitlines(), actual.decode().splitlines(), app_id, "actual", lineterm=""
        )
        pytest.fail("\n".join(diff))


def test_data_root_is_mounted_whole_for_qbittorrent_and_sonarr_only():
    for app_id, expect in (("qbittorrent", True), ("sonarr", True), ("prowlarr", False)):
        text = render(app_id).compose_yaml.decode()
        assert ("/homeserver/data" in text) is expect, app_id


def test_qbittorrent_publishes_42069_tcp_and_udp_for_both_families():
    text = render("qbittorrent").compose_yaml.decode()
    assert text.count("published: '42069'") == 4 and text.count("protocol: udp") == 2


def test_docker_mods_is_pinned_by_digest():
    text = render("qbittorrent").compose_yaml.decode()
    assert "DOCKER_MODS: ghcr.io/vuetorrent/vuetorrent-lsio-mod:2.36.1@sha256:2750543c" in text


@pytest.mark.parametrize(("app_id", "env"), [("sonarr", "SONARR__AUTH__APIKEY"), ("prowlarr", "PROWLARR__AUTH__APIKEY")])
def test_the_servarr_key_is_a_reference_and_the_value_lives_only_in_env(app_id, env):
    res = render(app_id)
    assert f"{env}: ${{CS_SECRET__API_KEY:?missing}}" in res.compose_yaml.decode()
    assert res.env_vars == {"CS_SECRET__API_KEY": f"{app_id}.api_key"}  # store names, never values


def test_qbittorrent_credentials_never_reach_the_compose_file():
    res = render("qbittorrent")
    text = res.compose_yaml.decode()
    # WP-267: the exporter is the only container that gets them, and only as store references
    assert text.count("${CS_SECRET__WEBUI_USERNAME:?missing}") == 1
    assert text.count("${CS_SECRET__WEBUI_PASSWORD:?missing}") == 1
    assert res.env_vars == {"CS_SECRET__WEBUI_USERNAME": "qbittorrent.webui_username",
                            "CS_SECRET__WEBUI_PASSWORD": "qbittorrent.webui_password"}
    assert "qbittorrent.webui_password" not in text and "qbittorrent.webui_username" not in text  # references only
