"""Exposure decides which ports the compose render publishes."""

from __future__ import annotations

from dataclasses import replace

import pytest
import yaml
from _render_helpers import ctx, heimdall

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import render_app
from stackhull.render.traefik import AppEdge, render_edge
from _render_helpers import ROOT, settings

TRAEFIK = ROOT / "src/stackhull/apps/traefik/app.yml"


def published(m, **over):
    c = ctx(**over)
    binds = desired_binds(m, c.options, c.exposure, c.settings)
    svc = yaml.safe_load(render_app(m, replace(c, binds=binds), {}).compose_yaml)["services"][m.id]
    return svc.get("ports", [])


def entries(port, target=None, proto="tcp"):
    """The two long-syntax entries (v4 then v6) one bind produces."""
    return [
        {"target": target or port, "published": str(port), "protocol": proto, "host_ip": ip}
        for ip in ("0.0.0.0", "::")
    ]


def test_lan_publishes_the_web_port_under_the_same_number():
    assert published(heimdall(), exposure="lan") == entries(80)


@pytest.mark.parametrize("mode", ["domain", "internal"])
def test_domain_and_internal_publish_no_web_port(mode):
    assert published(heimdall(), exposure=mode) == []


def test_domain_without_edge_domain_publishes_nothing_and_is_pending():
    m = heimdall()
    s = settings(edge={})
    assert published(m, settings=s, exposure="domain") == []
    out = render_edge(s, [AppEdge(m, "domain", "sso")], ("172.30.0.1", 8800))
    assert out.pending == ("heimdall",)
    assert not any(k.endswith("heimdall.yml") for k in out.files)
    with_domain = render_edge(settings(), [AppEdge(m, "domain", "sso")], ("172.30.0.1", 8800))
    assert with_domain.pending == () and "dynamic/heimdall.yml" in with_domain.files


@pytest.mark.parametrize("mode", ["domain", "internal", "lan"])
def test_declared_non_web_ports_publish_in_every_mode(mode):
    m = load_manifest(TRAEFIK)
    got = published(m, exposure=mode)
    assert got == entries(80) + entries(443)


def test_edge_ports_come_from_the_edge_settings_rows():
    m = load_manifest(TRAEFIK)
    got = published(m, settings=settings(edge={"http_port": 8080, "https_port": 8443}))
    assert got == entries(8080, 80) + entries(8443, 443)


def test_every_published_port_names_its_host_ip():
    m = load_manifest(TRAEFIK)
    assert all(p["host_ip"] for p in published(m))
