"""The Grafana bundled app (manifest, env without secret values, own login, capabilities)."""

from __future__ import annotations

import re

import pytest

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACKS
from stackhull.render.files import load_templates


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("grafana")


def test_the_manifest_is_in_the_registry_and_in_the_observe_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("grafana", "observe")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("docker.io/grafana/grafana", "13.3.2", "uid", 3000)
    assert "grafana" in STACKS["observe"].core


def test_the_tag_fits_its_update_series_and_the_notes_link_adds_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "13.3.2")
    assert not re.fullmatch(update.series, "v13.3.2") and not re.fullmatch(update.series, "14.0.0")
    assert update.release_notes.replace("{version}", "13.3.2") == "https://github.com/grafana/grafana/releases/tag/v13.3.2"
    assert update.notes.repo == "grafana/grafana"


def test_the_env_switches_off_sign_up_telemetry_and_plugin_downloads(manifest):
    env = manifest.containers.main.env
    assert env["GF_SECURITY_ADMIN_USER"] == "admin" and env["GF_SERVER_ROOT_URL"] == "{{ app.url }}"
    assert {k: v for k, v in env.items() if k.startswith(("GF_USERS", "GF_ANALYTICS", "GF_PLUGINS"))} == {
        "GF_USERS_ALLOW_SIGN_UP": "false", "GF_ANALYTICS_REPORTING_ENABLED": "false",
        "GF_ANALYTICS_CHECK_FOR_UPDATES": "false", "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
        "GF_PLUGINS_PREINSTALL_DISABLED": "true"}  # fmt: skip


def test_the_admin_password_is_a_generated_secret_never_an_env_value(manifest):
    assert "GF_SECURITY_ADMIN_PASSWORD" not in manifest.containers.main.env
    (secret,) = manifest.secrets
    assert (secret.name, secret.kind, secret.harvest, secret.env, secret.rotatable) == (
        "admin_password", "password", "preseed", "GF_SECURITY_ADMIN_PASSWORD", False)
    assert not [v for v in manifest.containers.main.env.values() if "secret" in v.lower() or "password" in v.lower()]
    assert not [i for i in manifest.checklist if "password" in i.title.lower()]  # a checklist text never carries it


def test_it_has_its_own_login_that_the_login_switch_can_probe(manifest):
    assert manifest.own_login and manifest.auth.default == "app" and manifest.auth_allowed == ("sso", "app")
    assert (manifest.login_check.path, manifest.login_check.expect) == ("/api/user", (401,))
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "lan", "domain"))  # LAN only as the no-domain fallback


def test_health_is_the_api_health_endpoint(manifest):
    probe = manifest.health.probe()
    assert (probe.port, probe.path, probe.expect) == (3000, "/api/health", (200,))


def test_it_consumes_one_metrics_store_one_log_store_and_one_alert_sink(manifest):
    assert [(c.capability, c.need, c.cardinality) for c in manifest.consumes] == [
        ("metrics-store", "optional", "one"), ("log-store", "optional", "one"), ("alert-sink", "optional", "one")]
    assert not manifest.provides


def test_the_one_manual_step_is_picking_the_contact_point_because_cs_never_provisions_a_policy(manifest):
    (item,) = manifest.checklist
    assert item.id == "alert-policy" and "default contact point" in item.title and "ntfy" in item.title


def test_data_is_app_data_and_the_provisioning_dir_is_the_read_only_stack_files(manifest):
    mounts = [m.model_dump() for m in manifest.containers.main.mounts]
    assert {"kind": "config", "subpath": "data", "target": "/var/lib/grafana", "read_only": False} in mounts
    assert {"kind": "files", "subpath": None, "target": "/etc/grafana/provisioning"} in mounts
    assert manifest.snapshot.sqlite == ("data/grafana.db",)


def test_the_provisioning_dirs_exist_from_the_start_and_it_ships_one_dashboard():
    # the datasources dir holds only a placeholder here: the link hooks write the ``cs-<provider>.yml`` files into it
    assert sorted(load_templates("grafana")) == [
        "dashboards/cs.yml", "dashboards/cs/cs-overview.json", "datasources/README.md"]
