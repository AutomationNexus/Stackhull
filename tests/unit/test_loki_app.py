"""The Loki bundled app (manifest, rendered config, retention, capabilities, nothing published)."""

from __future__ import annotations

import re

import pytest
import yaml
from _render_helpers import ctx

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACKS
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates, render_files


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("loki")


@pytest.fixture(scope="module")
def config():
    templates = load_templates("loki")
    assert sorted(templates) == ["loki.yml"]
    text = render_files(templates, {"app": {"id": "loki"}}, lambda n: pytest.fail("no secret"))["loki.yml"]
    return yaml.safe_load(text)


def test_the_manifest_is_in_the_registry_and_in_the_observe_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("loki", "observe")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("docker.io/grafana/loki", "3.7.11", "uid", 3100)
    assert "loki" in STACKS["observe"].core


def test_the_tag_fits_its_update_series_and_the_notes_link_adds_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "3.7.11")
    assert not re.fullmatch(update.series, "v3.7.11") and not re.fullmatch(update.series, "4.0.0")
    assert update.release_notes.replace("{version}", "3.7.11") == "https://github.com/grafana/loki/releases/tag/v3.7.11"
    assert update.notes.repo == "grafana/loki"


def test_the_config_file_is_the_only_argument_and_nothing_can_change_it_over_http(manifest):
    assert manifest.containers.main.command == ("-config.file=/etc/loki/loki.yml",)
    assert not manifest.settings and not manifest.containers.main.env and not manifest.secrets


def test_the_store_is_app_data_that_a_snapshot_skips_and_the_config_is_the_stack_files(manifest):
    mounts = [m.model_dump() for m in manifest.containers.main.mounts]
    assert {"kind": "config", "subpath": "data", "target": "/loki", "read_only": False} in mounts
    assert {"kind": "files", "subpath": None, "target": "/etc/loki"} in mounts
    assert manifest.snapshot.exclude == ("data",)  # the chunks hold every line an app printed


def test_it_has_no_login_so_it_is_a_signed_in_domain_page_or_internal(manifest):
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "domain"))
    # auth defaults to sso: on the domain the route sits behind the StackHull sign-in
    assert (manifest.auth.default, manifest.auth_allowed) == ("sso", ("sso",))
    assert not manifest.own_login and manifest.login_check is None


def test_health_is_the_ready_endpoint(manifest):
    probe = manifest.health.probe()
    assert (probe.port, probe.path, probe.expect) == (3100, "/ready", (200,))
    assert manifest.health.timeout == 120  # the ingester waits for the ring to settle after a start


def test_it_provides_a_log_store_and_its_own_metrics_without_a_credential(manifest):
    provides = {p.capability: p for p in manifest.provides}
    assert sorted(provides) == ["log-store", "metrics"]
    assert (provides["log-store"].port, provides["log-store"].path, provides["log-store"].auth) == (3100, "/", None)
    assert (provides["metrics"].port, provides["metrics"].path, provides["metrics"].auth) == (3100, "/metrics", None)
    assert not manifest.consumes


def test_it_asks_for_no_privilege_and_follows_the_update_policy(manifest):
    assert manifest.containers.main.docker_api is None and not manifest.containers.main.docker_socket
    assert manifest.auto_update.default


def test_the_compose_publishes_no_port_and_holds_no_docker_socket(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "a" * 64}), load_templates("loki"))
    text = rendered.compose_yaml.decode("utf-8")
    service = yaml.safe_load(text)["services"]["loki"]
    assert "ports" not in service and "docker.sock" not in text and "privileged" not in service
    assert service["command"] == ["-config.file=/etc/loki/loki.yml"]


def test_retention_is_fourteen_days_and_the_compactor_enforces_it(config):
    assert config["limits_config"]["retention_period"] == "336h"
    compactor = config["compactor"]
    assert compactor["retention_enabled"] is True  # without it the period above deletes nothing
    assert compactor["delete_request_store"] == "filesystem"  # required once retention is enabled
    assert compactor["working_directory"].startswith("/loki/")


def test_the_log_delete_api_is_off_and_retention_does_not_need_it(config):
    """Loki has no login, so a container on the StackHull network must not be able to erase logs through it."""
    assert config["limits_config"]["deletion_mode"] == "disabled"
    compactor = config["compactor"]
    assert compactor["retention_enabled"] is True and config["limits_config"]["retention_period"] == "336h"
    assert compactor["delete_request_store"] == "filesystem"  # still required by Loki's compactor once retention is on


def test_a_delete_request_store_goes_with_retention_and_lives_under_the_data_mount(config):
    """Loki refuses to start with retention on and no delete-request store, even while deletion is disabled.

    The filesystem object client takes its directory from ``common.storage.filesystem.chunks_directory``, so the
    store sits on the /loki data mount and not at the image root: the store may be dropped only together with
    retention, and never while retention is enabled.
    """
    compactor = config["compactor"]
    if compactor["retention_enabled"]:
        assert compactor["delete_request_store"] == "filesystem"
    store = config["common"]["storage"][compactor["delete_request_store"]]
    assert store["chunks_directory"].startswith("/loki/")  # the mounted data directory
    assert config["limits_config"]["deletion_mode"] == "disabled"  # the store exists for retention alone


def test_it_is_one_process_on_the_filesystem_under_the_data_mount(config):
    assert config["auth_enabled"] is False and config["server"] == {"http_listen_port": 3100}
    common = config["common"]
    assert common["replication_factor"] == 1 and common["ring"]["kvstore"]["store"] == "inmemory"
    assert common["path_prefix"] == "/loki"
    assert common["storage"]["filesystem"] == {"chunks_directory": "/loki/chunks", "rules_directory": "/loki/rules"}


def test_the_schema_is_the_current_tsdb_one_and_the_service_name_label_is_off(config):
    (entry,) = config["schema_config"]["configs"]
    assert (entry["store"], entry["object_store"], entry["schema"]) == ("tsdb", "filesystem", "v13")
    assert entry["index"] == {"prefix": "index_", "period": "24h"}
    assert config["limits_config"]["discover_service_name"] == []  # the four labels Alloy sets are all there is


def test_nothing_is_reported_upstream(config):
    assert config["analytics"] == {"reporting_enabled": False}
