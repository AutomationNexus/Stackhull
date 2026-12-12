"""The Cleanuparr bundled app (manifest, pin, compose, the safety defaults of a tool that removes downloads)."""

from __future__ import annotations

import re

import pytest
import yaml
from _render_helpers import ctx

from stackhull.apps.registry import Registry
from stackhull.apps.stacks import STACKS
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates


@pytest.fixture(scope="module")
def manifest():
    return Registry.load().get("cleanuparr")


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "c" * 64}), load_templates("cleanuparr"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["cleanuparr"]


def test_the_manifest_is_a_downloads_app_on_the_pinned_image(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("cleanuparr", "downloads")
    assert (main.image, main.tag, main.runs_as, main.web_port) == ("ghcr.io/cleanuparr/cleanuparr", "2.11.3", "uid", 11011)
    assert not manifest.provides and manifest.id not in STACKS["downloads"].core  # a one-click install leaves it out


def test_a_cleaner_of_downloads_never_updates_by_itself(manifest):
    assert manifest.auto_update.default is False


def test_the_tag_fits_its_update_series_and_the_release_notes_carry_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "2.11.3") and re.fullmatch(update.series, "3.0.0")
    assert not re.fullmatch(update.series, "v2.11.2") and not re.fullmatch(update.series, "2.11.2-rc.1")  # upstream's tags carry no v
    assert update.release_notes.replace("{version}", "2.11.3") == "https://github.com/Cleanuparr/Cleanuparr/releases/tag/v2.11.3"
    assert update.notes.repo == "Cleanuparr/Cleanuparr"


def test_its_own_login_is_the_default_the_cs_login_is_the_opt_in_and_it_is_never_on_a_lan_port(manifest):
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "domain"))
    assert manifest.auth.default == "app" and manifest.own_login
    assert manifest.auth_allowed == ("sso", "app") and not manifest.auth.bypass_paths
    assert "lan" not in manifest.exposure.allowed


def test_health_is_the_unauthenticated_endpoint_and_the_login_check_proves_the_setup_is_closed(manifest):
    probe = manifest.health.probe()
    assert (probe.container, probe.port, probe.path, probe.expect) == ("main", 11011, "/health", (200,))
    assert manifest.health.timeout == 120
    # a status probe cannot tell a closed setup from an open one, so the hook reads
    # /api/auth/status (setupCompleted) instead
    assert manifest.login_check == "hook"


def test_it_consumes_the_download_client_and_the_arrs_it_has_hooks_for(manifest):
    got = {(c.capability, c.need, c.cardinality) for c in manifest.consumes}
    assert got == {("torrent-client", "optional", "many"), ("usenet-client", "optional", "many"),
                   ("arr:tv", "optional", "many"), ("arr:movies", "optional", "many"),
                   ("arr:music", "optional", "many"), ("arr:adult", "optional", "many")}  # fmt: skip


def test_the_password_is_preseeded_and_the_key_is_read_from_the_file(manifest):
    by = {s.name: s for s in manifest.secrets}
    assert set(by) == {"admin_password", "api_key"}
    assert (by["admin_password"].kind, by["admin_password"].harvest, by["admin_password"].rotatable) == ("password", "preseed", False)
    assert (by["api_key"].kind, by["api_key"].harvest) == ("api_key", "none")  # the hook reads users.db


def test_the_checklist_asks_for_the_account_until_the_key_is_known_and_warns_about_the_rules(manifest):
    by = {i.id: i for i in manifest.checklist}
    assert list(by) == ["api-key", "rules"]
    assert by["api-key"].unless_secret == "api_key" and by["rules"].unless_secret is None
    assert "Dry run" in by["rules"].title


def test_all_three_databases_are_copied_online_and_the_logs_are_not_kept(manifest):
    assert manifest.snapshot.sqlite == ("config/cleanuparr.db", "config/users.db", "config/events.db")
    assert manifest.snapshot.exclude == ("config/logs",)


def test_the_compose_runs_as_the_cs_uid_with_the_config_bound_and_no_published_port(compose):
    assert compose["user"] == "911:911" and "ports" not in compose
    targets = {v["target"]: v for v in compose["volumes"]}
    assert targets["/config"]["source"].endswith("/config/Cleanuparr/config") and not targets["/config"]["read_only"]
    assert compose["image"].endswith("@sha256:" + "c" * 64)
