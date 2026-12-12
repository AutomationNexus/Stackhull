"""Manifest-level behaviour for runs_as, env and health."""

from __future__ import annotations

from pathlib import Path

import pytest

from stackhull.apps.manifest import load_manifest

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def main(app):
    return load_manifest(BUNDLED / app / "app.yml").containers.main


@pytest.mark.parametrize("app", ["adguard", "snappymail", "flaresolverr"])
def test_these_apps_run_as_the_image_default(app):
    assert main(app).runs_as == "image"


def test_wizarr_stays_uid_with_a_writable_home():
    c = main("wizarr")
    assert c.runs_as == "uid" and c.env["HOME"] == "/tmp"


def test_betterdesk_console_reads_the_servers_database():
    assert main("betterdesk").env["DB_PATH"] == "/opt/rustdesk/db_v2.sqlite3"


def test_profilarr_health_passes_before_the_setup_is_claimed():
    h = load_manifest(BUNDLED / "profilarr" / "app.yml").health.http
    assert h.path == "/api/v1/health" and 200 in h.expect and h.port == 6868
