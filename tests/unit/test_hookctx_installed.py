"""The installed-apps view a hook reads (ids, stacks, the address a browser opens)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from _lifecycle_helpers import make_runtime
from _links_helpers import install, reload

from stackhull.lifecycle import records
from stackhull.lifecycle.edge import app_fqdn
from stackhull.lifecycle.hookctx import _installed_views

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


@pytest.fixture
def rt(state_dir, tmp_path):
    root = tmp_path / "apps"
    for app in ("sonarr", "prometheus"):
        shutil.copytree(BUNDLED / app, root / app)
    rt = make_runtime(state_dir, root)
    reload(rt, root)
    yield rt
    rt.db.close()


def test_a_lan_app_gets_an_http_address_on_the_panel_host(rt):
    install(rt, "sonarr")
    (view,) = _installed_views(rt)
    assert (view.id, view.name, view.group, view.exposure) == ("sonarr", "Sonarr", "arr", "lan")
    assert view.url == "http://cs.example.com:8989"
    assert (view.lan_port, view.fqdn) == (8989, "sonarr.example.com")


def test_a_domain_app_gets_its_https_url(rt):
    install(rt, "sonarr")
    records.upsert_app(rt.db, "sonarr", options={}, exposure="domain", auth_mode="sso")
    assert _installed_views(rt)[0].url == "https://sonarr.example.com"


def test_an_internal_app_has_no_address(rt):
    install(rt, "prometheus")
    records.upsert_app(rt.db, "prometheus", options={}, exposure="internal", auth_mode="sso")
    view = _installed_views(rt)[0]
    assert (view.url, view.lan_port) == (None, None)


def test_an_app_that_left_the_catalog_is_left_out(rt):
    install(rt, "sonarr")
    records.upsert_app(rt.db, "removedapp", options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(rt.db, "removedapp", 1)
    assert [v.id for v in _installed_views(rt)] == ["sonarr"]
    assert app_fqdn(rt, rt.registry.get("sonarr")) == "sonarr.example.com"
