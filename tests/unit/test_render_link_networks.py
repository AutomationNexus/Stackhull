"""The render attaches the observe apps to ``cs-observe`` and keeps the internal ones off the StackHull network."""

from __future__ import annotations

import pytest
import yaml
from _render_helpers import ROOT, ctx

from stackhull.apps import linknet
from stackhull.apps.manifest import load_manifest
from stackhull.apps.registry import LINK_NETWORK_ALLOWED, SIDECAR_LINK_NETWORK_ALLOWED, Registry
from stackhull.render.compose import RenderError, render_app
from stackhull.render.traefik import AppEdge, render_edge

APPS = ROOT / "src" / "stackhull" / "apps"
OBS = linknet.docker_name("observe")
CS = "stackhull"


def bundled(app_id):
    return load_manifest(APPS / app_id / "app.yml")


def rendered(app_id, exposure="internal", **over):
    m = bundled(app_id)
    out = render_app(m, ctx(exposure=exposure, digests={k: "sha256:" + "0" * 64 for k in m.all_containers},
                            options={}, **over), {})  # fmt: skip
    return yaml.safe_load(out.compose_yaml), out


def main_nets(doc, app_id):
    return doc["services"][app_id]["networks"]


def test_loki_is_on_observe_only_with_its_alias():
    doc, _ = rendered("loki")
    assert main_nets(doc, "loki") == {OBS: {"aliases": ["loki"]}}
    assert CS not in doc["networks"] and doc["networks"][OBS] == {"external": True, "name": OBS}


@pytest.mark.parametrize("app_id", ["prometheus", "alloy"])
def test_an_internal_prometheus_or_alloy_is_on_observe_only(app_id):
    doc, _ = rendered(app_id)
    assert set(main_nets(doc, app_id)) == {OBS}


def test_a_domain_prometheus_is_on_both_and_its_traefik_backend_is_unchanged():
    doc, _ = rendered("prometheus", "domain")
    nets = main_nets(doc, "prometheus")
    assert set(nets) == {CS, OBS} and nets[OBS] == {"aliases": ["prometheus"]}
    out = render_edge(ctx().settings, [AppEdge(bundled("prometheus"), "domain", "sso")], ("172.30.0.1", 8800))
    text = "\n".join(v if isinstance(v, str) else v.decode() for v in out.files.values())
    assert "http://prometheus:9090" in text


@pytest.mark.parametrize("app_id", ["grafana", "ntfy", "uptime-kuma", "traefik"])
def test_the_scrape_targets_and_readers_are_on_both(app_id):
    doc, _ = rendered(app_id, "domain" if app_id == "traefik" else "internal")
    nets = main_nets(doc, app_id)
    assert set(nets) >= {CS, OBS} and nets[OBS]["aliases"] == nets[CS]["aliases"]


def test_a_static_ip_stays_on_the_cs_attachment_only():
    doc, _ = rendered("grafana", addresses={"main": {"v4": "172.30.0.40"}})
    nets = main_nets(doc, "grafana")
    assert nets[CS]["ipv4_address"] == "172.30.0.40" and "ipv4_address" not in nets[OBS]


def test_a_static_ip_for_a_container_off_the_cs_network_is_refused():
    with pytest.raises(RenderError):
        rendered("loki", addresses={"main": {"v4": "172.30.0.41"}})


def test_the_render_hash_of_internal_differs_from_domain():
    _, internal = rendered("prometheus")
    _, domain = rendered("prometheus", "domain")
    assert internal.render_hash != domain.render_hash


def test_isolation_only_the_allowlist_joins_and_loki_never_has_the_cs_network():
    reg = Registry.load()
    for m in reg.all():
        if m.id not in LINK_NETWORK_ALLOWED:
            assert not m.containers.main.link_networks and m.containers.main.on_default_network, m.id
    members = {m.id for m in linknet.members(reg, "observe")}
    # an allowlisted sidecar (the metrics exporters) may join beside the app allowlist
    assert members == set(LINK_NETWORK_ALLOWED) | {app for app, key in SIDECAR_LINK_NETWORK_ALLOWED}
    assert linknet.container_networks(reg.get("loki"), "main", "internal") == {"observe"}


def test_a_container_on_no_network_is_refused():
    m = bundled("loki")
    main = m.containers.main.model_copy(update={"link_networks": ()})  # past validation: the render guard itself
    m = m.model_copy(update={"containers": m.containers.model_copy(update={"main": main})})
    with pytest.raises(RenderError, match="on no network"):
        render_app(m, ctx(exposure="internal", digests={"main": "sha256:" + "0" * 64}, options={}), {})
