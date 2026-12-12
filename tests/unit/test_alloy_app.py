"""The Alloy bundled app (manifest, the one docker_api allowlist entry, its compose, the unlinked config)."""

from __future__ import annotations

import re

import pytest
import yaml
from _render_helpers import ctx

from stackhull.apps import dockerapi
from stackhull.apps.registry import DOCKER_API_ALLOWED, Registry
from stackhull.apps.stacks import STACKS
from stackhull.docker.images import helper_image
from stackhull.links import observe as obs
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates, render_files


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("alloy")


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "b" * 64}), load_templates("alloy"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]


def test_the_manifest_is_in_the_registry_and_in_the_observe_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("alloy", "observe")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("docker.io/grafana/alloy", "v1.22.0", "uid", 12345)
    assert "alloy" in STACKS["observe"].core


def test_the_tag_fits_its_update_series_and_the_notes_link_keeps_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "v1.22.0")
    assert not re.fullmatch(update.series, "1.22.0") and not re.fullmatch(update.series, "v2.0.0")
    assert update.release_notes.replace("{tag}", "v1.22.0") == "https://github.com/grafana/alloy/releases/tag/v1.22.0"
    assert update.notes.repo == "grafana/alloy"


def test_alloy_is_one_of_two_bundled_apps_allowed_to_read_the_docker_api(manifest):
    assert DOCKER_API_ALLOWED == frozenset({("alloy", "main"), ("homepage", "main")})
    main = manifest.containers.main
    assert main.docker_api == "read"
    assert not main.docker_socket and not main.privileged and not main.cap_add  # never the host socket


def test_its_proxy_regex_is_still_byte_identical_after_the_per_app_change():
    """The regex is per app; Alloy's must be exactly what it shipped with first or its golden fixture moves."""
    expected = (
        r"^(?:/v[0-9]+\.[0-9]+)?(?:/_ping|/containers/json|/networks|/containers/[0-9a-f]{64}/(?:json|logs))"
        r"(\?[A-Za-z0-9%=&._~:+,-]*)?$"
    )
    assert dockerapi.ALLOW_GET == expected
    assert dockerapi.endpoints_for("alloy") == ("json", "logs")
    assert dockerapi.allow_get_for(Registry.load().get("alloy")) == expected


def test_it_runs_the_one_file_with_reporting_and_every_other_default_off(manifest):
    assert manifest.containers.main.command == (
        "run", "/etc/alloy/config.alloy", "--server.http.listen-addr=0.0.0.0:12345", "--storage.path=/data",
        "--disable-reporting")  # fmt: skip
    assert not manifest.settings and not manifest.containers.main.env and not manifest.secrets


def test_positions_are_app_data_outside_the_image_directory_and_the_config_is_the_stack_files(manifest):
    mounts = [m.model_dump() for m in manifest.containers.main.mounts]
    assert {"kind": "config", "subpath": "data", "target": "/data", "read_only": False} in mounts
    assert {"kind": "files", "subpath": None, "target": "/etc/alloy"} in mounts
    assert not [m for m in mounts if m["target"].startswith("/var/lib/alloy")]  # 0770 for the image's own uid
    assert manifest.snapshot.exclude == ("data",)  # a restored position would replay or skip lines


def test_it_has_no_login_so_it_is_a_signed_in_domain_page_or_internal_never_a_lan_port(manifest):
    """The domain behind StackHull SSO by default, internal on request, and no `lan` (its UI lists every target)."""
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "domain"))
    assert (manifest.auth.default, manifest.auth_allowed) == ("sso", ("sso",))
    assert not manifest.own_login and manifest.login_check is None


def test_health_is_the_ready_endpoint(manifest):
    probe = manifest.health.probe()
    assert (probe.port, probe.path, probe.expect) == (12345, "/-/ready", (200,))


def test_it_provides_metrics_and_needs_exactly_one_log_store(manifest):
    (prov,) = manifest.provides
    assert (prov.capability, prov.port, prov.path, prov.auth) == ("metrics", 12345, "/metrics", None)
    (cons,) = manifest.consumes
    assert (cons.capability, cons.need, cons.cardinality) == ("log-store", "required", "one")
    assert manifest.auto_update.default


def test_the_compose_has_the_proxy_the_private_socket_and_no_host_socket(compose):
    assert set(compose) == {"alloy", "alloy-dockerapi"}
    main, proxy = compose["alloy"], compose["alloy-dockerapi"]
    assert main["environment"] == {"DOCKER_HOST": dockerapi.DOCKER_HOST}
    assert main["depends_on"] == {"alloy-dockerapi": {"condition": "service_started"}}
    assert main["user"] == "911:911" and "ports" not in main
    assert proxy["image"] == helper_image("docker-api-proxy") and proxy["network_mode"] == "none"
    assert proxy["container_name"] == "cs-alloy-dockerapi"


def test_only_the_proxy_touches_the_host_socket_and_only_read_only(compose):
    main_vols = compose["alloy"]["volumes"]
    assert not [v for v in main_vols if "docker.sock" in v["source"] or "docker.sock" in v["target"]]
    run = next(v for v in main_vols if v["target"] == "/run/cs-dockerapi")
    assert run["type"] == "volume" and run["read_only"] is True  # Alloy reads the socket, the proxy owns it
    host = [v for v in compose["alloy-dockerapi"]["volumes"] if v.get("source") == "/var/run/docker.sock"]
    assert len(host) == 1 and host[0]["read_only"] is True


def test_the_config_is_mounted_read_only_from_the_stack_files(compose):
    cfg = next(v for v in compose["alloy"]["volumes"] if v["target"] == "/etc/alloy")
    assert cfg["read_only"] is True and cfg["source"].endswith("/stacks/alloy/files")


def test_the_proxy_allows_listing_and_logs_and_nothing_a_stop_or_an_exec_needs(compose):
    command = compose["alloy-dockerapi"]["command"]
    allow = next(c for c in command if c.startswith("-allowGET="))
    assert not [c for c in command if c.startswith("-allow") and not c.startswith("-allowGET=")]  # one method: GET
    assert "/containers/json" in allow and "json|logs" in allow
    assert not re.search(r"exec|stop|kill|restart|create|attach|\bPOST\b", allow)


def test_the_installed_config_is_the_unlinked_form_and_has_no_push_url():
    templates = load_templates("alloy")
    assert sorted(templates) == ["config.alloy"]
    rendered = render_files(templates, {"app": {"id": "alloy"}}, lambda n: pytest.fail("no secret"))
    text = rendered["config.alloy"].decode("utf-8")
    assert text == obs.alloy_config(None)  # a link rewrites it; an unlink restores exactly this
    assert "loki.write" not in text and "http://" not in text and "discovery.docker" not in text
    assert all(line.startswith("//") for line in text.splitlines())  # comments only: valid, and it reads nothing
