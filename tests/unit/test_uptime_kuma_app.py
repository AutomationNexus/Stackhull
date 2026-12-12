"""The Uptime Kuma bundled app (manifest, pin, compose, the credential its metrics need, its checklist)."""

from __future__ import annotations

import re

import pytest
import yaml
from _render_helpers import ctx

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACKS
from stackhull.links.capabilities import providers_of
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("uptime-kuma")


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "b" * 64}), load_templates("uptime-kuma"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["uptime-kuma"]


def test_the_manifest_is_in_the_registry_and_an_optional_member_of_the_observe_stack(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("uptime-kuma", "observe")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("docker.io/louislam/uptime-kuma", "2.5.13", "uid", 3001)
    assert "uptime-kuma" not in STACKS["observe"].core  # the stack's core is what a one-click install brings
    assert STACKS["observe"].core == ("prometheus", "grafana", "loki", "alloy", "ntfy")


def test_the_tag_fits_its_update_series_which_leaves_the_three_oh_betas_out(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "2.5.13") and re.fullmatch(update.series, "2.10.0")
    assert not re.fullmatch(update.series, "v2.5.12")  # upstream's tags carry no v
    assert not re.fullmatch(update.series, "3.0.0") and not re.fullmatch(update.series, "3.0.0-beta.2")
    assert not re.fullmatch(update.series, "2.5.12-slim")
    assert update.release_notes.replace("{version}", "2.5.13") == "https://github.com/louislam/uptime-kuma/releases/tag/2.5.13"
    assert update.notes.repo == "louislam/uptime-kuma"
    assert manifest.auto_update.default


def test_it_defaults_to_its_own_login_and_a_new_install_renders_the_sso_mode_first(manifest):
    """StackHull claims Kuma's first admin, so its own login is the default; the install starts behind SSO."""
    assert manifest.auth.default == "app" and manifest.own_login
    assert manifest.auth_allowed == ("sso", "app")
    assert manifest.login_policy and manifest.install_auth_mode == "sso"
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "lan", "domain"))


def test_the_login_check_is_a_hook_because_metrics_answers_401_with_or_without_an_admin(manifest):
    # only the socket's needSetup tells an unclaimed Kuma from a claimed one: a declared path cannot
    assert manifest.login_check == "hook"


def test_health_is_the_entry_page_because_the_root_answers_a_redirect(manifest):
    probe = manifest.health.probe()
    assert (probe.container, probe.port, probe.path, probe.expect) == ("main", 3001, "/api/entry-page", (200,))
    assert manifest.health.timeout == 120


def test_its_secrets_are_the_admin_cs_claims_with_and_the_key_only_the_operator_can_make(manifest):
    by = {s.name: s for s in manifest.secrets}
    assert set(by) == {"admin_password", "api_key"}
    admin, key = by["admin_password"], by["api_key"]
    assert (admin.kind, admin.harvest) == ("password", "none")  # post_install makes it and claims the admin
    assert (key.name, key.kind, key.harvest, key.label) == ("api_key", "api_key", "none", "Metrics API key")
    assert all(s.env is None and not s.one_shot for s in by.values())


def test_it_provides_metrics_with_the_key_as_the_password_of_a_basic_login(manifest):
    (metrics,) = manifest.provides
    assert (metrics.capability, metrics.port, metrics.path) == ("metrics", 3001, "/metrics")
    assert (metrics.auth.header, metrics.auth.scheme, metrics.auth.secret) == ("Authorization", "Basic", "api_key")
    assert not manifest.consumes
    assert "uptime-kuma" in [p.id for p in providers_of("metrics", Registry.load().all())]


def test_the_checklist_has_the_key_the_monitors_and_offers_ntfy(manifest):
    # post_install claims the first admin, so the "create the admin" step is gone
    items = list(manifest.checklist)
    assert [i.id for i in items] == ["api-key", "monitors", "ntfy"]
    by = {i.id: i for i in items}
    assert by["api-key"].unless_secret == "api_key"
    # Prometheus's link names the step by the secret's name with a hyphen (``apps/prometheus/hooks.py``)
    assert by["api-key"].id == manifest.provides[0].auth.secret.replace("_", "-")
    assert "Credentials" in by["api-key"].title and "API Keys" in by["api-key"].title
    assert "Installed page" in by["monitors"].title  # a checklist item has a fixed url: it cannot carry each app's own
    assert all(i.url is None for i in items)
    assert "cs-kuma" in by["ntfy"].title and "not StackHull's publish token" in by["ntfy"].title


def test_the_database_is_one_sqlite_file_the_snapshot_copies_online(manifest):
    assert manifest.snapshot.sqlite == ("kuma.db",)
    assert manifest.containers.main.env == {"UPTIME_KUMA_DB_TYPE": "sqlite"}  # skips the first-run database choice


def test_the_compose_runs_as_the_cs_uid_with_the_data_directory_bound_and_no_published_port(compose):
    assert compose["user"] == "911:911" and "ports" not in compose
    assert compose["environment"] == {"UPTIME_KUMA_DB_TYPE": "sqlite"}
    targets = {v["target"]: v for v in compose["volumes"]}
    assert targets["/app/data"]["source"].endswith("/config/UptimeKuma") and not targets["/app/data"]["read_only"]
    assert compose["image"].endswith("@sha256:" + "b" * 64)
    assert "/etc/prometheus" not in targets  # kuma needs nothing of the stack's: the key travels in prometheus's files
