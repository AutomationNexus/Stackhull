"""The Audiobookshelf bundled app (manifest, pin, the claim, the mobile apps' bypass paths)."""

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
    return Registry.load().get("audiobookshelf")


@pytest.fixture(scope="module")
def compose(manifest):
    rendered = render_app(manifest, ctx(digests={"main": "sha256:" + "d" * 64}), load_templates("audiobookshelf"))
    return yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["audiobookshelf"]


def test_the_manifest_is_a_media_app_on_the_pinned_image(manifest):
    main = manifest.containers.main
    assert (manifest.id, manifest.group) == ("audiobookshelf", "media")
    assert (main.image, main.tag, main.runs_as, main.web_port) == (
        "ghcr.io/advplyr/audiobookshelf", "2.38.0", "uid", 80)  # fmt: skip
    assert not manifest.provides and not manifest.consumes
    assert manifest.id not in STACKS["media"].core  # a one-click install leaves it out


def test_the_tag_fits_its_update_series_and_the_release_notes_carry_the_v(manifest):
    update = manifest.containers.main.update
    assert update.scheme == "semver" and re.fullmatch(update.series, "2.38.0")
    assert not re.fullmatch(update.series, "v2.38.0") and not re.fullmatch(update.series, "2.38.0-rc.1")
    assert update.release_notes.replace("{version}", "2.38.0") == (
        "https://github.com/advplyr/audiobookshelf/releases/tag/v2.38.0")  # fmt: skip
    assert update.notes.repo == "advplyr/audiobookshelf"


def test_its_own_login_is_the_default_and_the_mobile_apps_bypass_only_the_cs_sign_in(manifest):
    assert (manifest.exposure.default, manifest.exposure.allowed) == ("domain", ("internal", "lan", "domain"))
    assert manifest.auth.default == "app" and manifest.own_login
    assert manifest.auth_allowed == ("app", "sso+bypass") and manifest.sso_mode == "sso+bypass"
    # every path the apps use carries its own check in Audiobookshelf (smoke run); nothing else does
    assert set(manifest.auth.bypass_paths) == {"/api", "/login", "/logout", "/auth/refresh", "/status", "/ping",
                                               "/socket.io", "/hls", "/public/session"}
    assert "/" not in manifest.auth.bypass_paths


def test_the_login_policy_claims_the_account_and_starts_behind_the_cs_sign_in(manifest):
    assert manifest.login_policy and manifest.creates_admin
    assert manifest.install_auth_mode == "sso+bypass"  # a first install renders StackHull's sign-in
    # a declarative path cannot tell an unclaimed server from a claimed one (/api/libraries is 401 either way)
    assert manifest.login_check == "hook"


def test_health_is_the_unauthenticated_endpoint(manifest):
    probe = manifest.health.probe()
    assert (probe.container, probe.port, probe.path, probe.expect) == ("main", 80, "/healthcheck", (200,))
    assert manifest.health.timeout == 120


def test_the_password_is_preseeded_and_the_key_is_made_by_the_hook(manifest):
    by = {s.name: s for s in manifest.secrets}
    assert set(by) == {"admin_password", "api_key"}
    assert (by["admin_password"].kind, by["admin_password"].harvest, by["admin_password"].rotatable) == (
        "password", "preseed", False)  # fmt: skip
    assert (by["api_key"].kind, by["api_key"].harvest) == ("api_key", "none")  # shown once: never harvested


def test_the_checklist_asks_for_the_password_only_while_cs_holds_none(manifest):
    assert [(c.id, c.unless_secret) for c in manifest.checklist] == [("admin-password", "admin_password")]
    assert manifest.checklist[0].title.startswith("Audiobookshelf: sign in as admin")


def test_the_two_libraries_join_the_data_tree(manifest):
    assert manifest.media.libraries == ("audiobooks", "podcasts") and not manifest.media.categories


def test_the_snapshot_keeps_the_database_and_drops_the_rebuildable_metadata(manifest):
    assert manifest.snapshot.sqlite == ("config/absdatabase.sqlite",)
    assert manifest.snapshot.exclude == ("metadata/cache", "metadata/streams")


def test_the_compose_runs_as_the_cs_uid_with_the_data_tree_writable(compose):
    assert compose["user"] == "911:911" and "ports" not in compose
    targets = {v["target"]: v for v in compose["volumes"]}
    assert targets["/config"]["source"].endswith("/config/Audiobookshelf/config")
    assert targets["/metadata"]["source"].endswith("/config/Audiobookshelf/metadata")
    assert targets["/homeserver/data"]["read_only"] is False  # a library's folder, downloads and covers go here
    assert compose["image"].endswith("@sha256:" + "d" * 64)
