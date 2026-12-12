"""The Homepage bundled app (manifest, the second ``docker_api: read`` allowlist entry, its compose)."""

from __future__ import annotations

import re

import pytest
import yaml
from _render_helpers import ctx, settings

from stackhull.apps import dockerapi
from stackhull.apps.registry import APP_WATCH_ALLOWED, DOCKER_API_ALLOWED, DOCKER_API_ENDPOINTS, Registry
from stackhull.apps.stacks import STACK_IDS, STACKS
from stackhull.docker.images import helper_image
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("homepage")


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "b" * 64}), load_templates("homepage"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))


def test_the_manifest_is_in_the_registry_and_a_non_core_member_of_the_manage_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("homepage", "manage")
    assert (main.image, main.tag, main.runs_as, main.web_port) == (
        "ghcr.io/gethomepage/homepage", "v2.9.1", "uid", 3000)
    assert "homepage" not in STACKS["manage"].core and "manage" in STACK_IDS


def test_the_tag_fits_its_update_series_and_the_notes_link_keeps_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "v2.8.0")
    assert not re.fullmatch(update.series, "2.8.0") and not re.fullmatch(update.series, "v2.8")
    assert update.release_notes.replace("{tag}", "v2.8.0") == (
        "https://github.com/gethomepage/homepage/releases/tag/v2.8.0")
    assert update.notes.repo == "gethomepage/homepage"


def test_it_is_the_second_app_allowed_to_read_the_docker_api(manifest):
    assert DOCKER_API_ALLOWED == frozenset({("alloy", "main"), ("homepage", "main")})
    assert DOCKER_API_ENDPOINTS[("homepage", "main")] == ("stats",)  # never json: inspect exposes Config.Env
    main = manifest.containers.main
    assert main.docker_api == "read"
    assert not main.docker_socket and not main.privileged and not main.cap_add  # never the host socket


def test_no_login_of_its_own_and_no_lan_exposure(manifest):
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "domain"))
    assert manifest.auth.default == "sso" and not manifest.own_login


def allowed_hosts(manifest, **over):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "b" * 64}, **over), load_templates("homepage"))
    env = yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["homepage"]["environment"]
    return env["HOMEPAGE_ALLOWED_HOSTS"].split(",")


def test_the_host_check_and_the_probe_share_the_same_allowed_names(manifest):
    host = manifest.health.http.host
    assert host == "homepage:3000"
    assert allowed_hosts(manifest) == ["homepage.example.com", "homepage.example.com:443", host]  # the rendered value
    assert allowed_hosts(manifest, settings=settings(edge={"domain": "example.com", "https_port": 8443})) == [
        "homepage.example.com", "homepage.example.com:8443", host]  # fmt: skip


def test_no_domain_leaves_only_the_probe_host_with_no_stray_separator(manifest):
    assert allowed_hosts(manifest, settings=settings(edge={})) == ["homepage:3000"]  # not ",:443,homepage:3000"


def test_a_lan_host_is_never_allowed(manifest):
    assert not [h for h in allowed_hosts(manifest) if h.split(":")[0] not in ("homepage.example.com", "homepage")]


def test_every_widget_capability_is_an_optional_many_consume(manifest):
    caps = [c.capability for c in manifest.consumes]
    assert caps == ["media-server", "arr:tv", "arr:movies", "arr:music", "indexer-manager",
                    "torrent-client", "usenet-client", "metrics-store"]  # fmt: skip
    assert all((c.need, c.cardinality) == ("optional", "many") for c in manifest.consumes)


def test_it_watches_the_installed_set_and_is_allowlisted_for_it(manifest):
    assert manifest.watches_apps and APP_WATCH_ALLOWED == frozenset({"homepage"})


def test_the_proxy_is_off_every_network_and_only_it_holds_the_host_socket(compose):
    services = compose["services"]
    assert set(services) == {"homepage", "homepage-dockerapi"}
    main, proxy = services["homepage"], services["homepage-dockerapi"]
    assert proxy["network_mode"] == "none" and "networks" not in proxy  # off the StackHull and the cs-observe network
    assert main["networks"] == {"stackhull": {"aliases": ["homepage"]},
                                "cs-observe": {"aliases": ["homepage"]}}  # fmt: skip
    assert proxy["image"] == helper_image("docker-api-proxy") and proxy["read_only"] is True


def test_only_the_proxy_touches_the_host_socket_and_only_read_only(compose):
    main, proxy = compose["services"]["homepage"], compose["services"]["homepage-dockerapi"]
    assert not [v for v in main["volumes"] if "docker.sock" in v["source"] or "docker.sock" in v["target"]]
    run = next(v for v in main["volumes"] if v["target"] == dockerapi.SOCKET_DIR)
    assert run["type"] == "volume" and run["read_only"] is True
    host = [v for v in proxy["volumes"] if v.get("source") == "/var/run/docker.sock"]
    assert len(host) == 1 and host[0]["read_only"] is True


def test_the_proxy_allows_a_container_list_and_stats_and_nothing_a_write_needs(compose):
    command = compose["services"]["homepage-dockerapi"]["command"]
    allow = next(c for c in command if c.startswith("-allowGET="))
    assert not [c for c in command if c.startswith("-allow") and not c.startswith("-allowGET=")]  # one method: GET
    assert "/containers/json" in allow and "/(?:stats)" in allow
    assert not re.search(r"json\|logs|inspect|exec|logs|start|stop|kill|restart|create|attach", allow)
    assert dockerapi.DOCKER_HOST in yaml.safe_dump(compose)  # the main container's only way to the daemon
