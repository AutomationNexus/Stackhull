"""``app.fqdn`` and ``app.url`` in env values and templates."""

from __future__ import annotations

import yaml
from _render_helpers import ROOT, ctx, settings

from stackhull.apps.manifest import load_manifest
from stackhull.render.compose import render_app
from stackhull.render.files import template_context

WG = ROOT / "src/stackhull/apps/wg-easy/app.yml"


def env_of(domain):
    out = render_app(load_manifest(WG), ctx(settings=settings(edge={"domain": domain} if domain else {})), {})
    return yaml.safe_load(out.compose_yaml)["services"]["wg-easy"]["environment"]


def test_wg_host_is_the_apps_fqdn():
    assert env_of("example.com")["INIT_HOST"] == "wg-easy.example.com"  # v15 renamed WG_HOST


def test_empty_without_an_edge_domain():
    assert env_of("")["INIT_HOST"] == ""


def test_template_context_values():
    m = load_manifest(WG)
    app = template_context(m, settings(edge={"domain": "example.com"}), {})["app"]
    assert app["fqdn"] == "wg-easy.example.com" and app["url"] == "https://wg-easy.example.com"
    app = template_context(m, settings(edge={}), {})["app"]
    assert app["fqdn"] == "" and app["url"] == ""


def test_fqdn_follows_the_routes_http_host_override(tmp_path):
    text = WG.read_text(encoding="utf-8").replace("exposure:", "routes: { http: { host: vpn } }\nexposure:", 1)
    path = tmp_path / "app.yml"
    path.write_text(text, encoding="utf-8")
    m = load_manifest(path)
    assert template_context(m, settings(edge={"domain": "example.com"}), {})["app"]["fqdn"] == "vpn.example.com"


def test_route_domain_replaces_edge_domain_for_the_apps_own_host_only():
    """A certificate's base domain names ``app.fqdn``/``app.url``/``app.group_fqdn``, not ``edge.domain``."""
    m = load_manifest(WG)
    got = template_context(m, settings(edge={"domain": "example.com"}), {}, "apps.example.org")
    assert got["app"]["fqdn"] == "wg-easy.apps.example.org" and got["app"]["url"] == "https://wg-easy.apps.example.org"
    assert got["edge"]["domain"] == "example.com"  # the panel's own domain stays
    assert template_context(m, settings(edge={"domain": "example.com"}), {}, None)["app"]["fqdn"] == "wg-easy.example.com"
    assert template_context(m, settings(edge={}), {}, "apps.example.org")["app"]["fqdn"] == "wg-easy.apps.example.org"


def test_render_context_route_domain_reaches_the_env_value():
    out = render_app(load_manifest(WG), ctx(settings=settings(), route_domain="apps.example.org"), {})
    env = yaml.safe_load(out.compose_yaml)["services"]["wg-easy"]["environment"]
    assert env["INIT_HOST"] == "wg-easy.apps.example.org"
