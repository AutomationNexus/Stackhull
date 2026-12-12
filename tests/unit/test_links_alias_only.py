"""A link reaches its provider by alias and container port, never through a published host port.

That is why a host port can follow the exposure: closing the ports of an ``internal`` app breaks no link. The pins:
a provider's URL is ``http://<alias>:<port>`` whatever the app publishes, the observability URLs are built from the
same alias, and an ``internal`` app has no browser address, not even while it publishes grandfathered ports.
"""

from __future__ import annotations

import pytest
from _move_helpers import binds, declared, make_world, place
from _render_helpers import settings

from stackhull.apps.registry import Registry
from stackhull.lifecycle import alloc, records, status
from stackhull.lifecycle.hookctx import _installed_views
from stackhull.links import observe
from stackhull.links.capabilities import alias_of, parse_provides, providers_of

BUNDLED = Registry.load()
PROVIDERS = sorted(m.id for m in BUNDLED.all() if m.id != "traefik" and any(e.port for e in parse_provides(m)))


def test_there_are_providers_to_pin():
    assert {"qbittorrent", "sonarr"} <= set(PROVIDERS)  # one that declares host ports, one that does not


@pytest.mark.parametrize("app_id", PROVIDERS)
def test_an_internal_provider_publishes_nothing_and_is_reached_by_its_alias(app_id):
    m = BUNDLED.get(app_id)
    assert alloc.desired_binds(m, {}, "internal", settings()) == []  # nothing on the host
    host_ports = {p.default_host for spec in m.all_containers.values() for p in spec.ports if p.default_host}
    for e in parse_provides(m):
        if not e.port:
            continue
        (info,) = providers_of(e.capability, [m])
        alias = alias_of(m.id, e.container)
        assert (info.alias, info.port, info.url) == (alias, e.port, f"http://{alias}:{e.port}")
        assert alias in (m.id, f"{m.id}-{e.container}") and "." not in alias and ":" not in alias  # a bridge name
        assert e.port not in host_ports - {p.container for spec in m.all_containers.values() for p in spec.ports}


def test_the_observability_urls_are_built_from_the_alias():
    assert observe.alloy_push_url("loki", 3100, None) == f"http://loki:3100{observe.LOKI_PUSH_PATH}"
    assert observe.contact_point_url("ntfy", 80, None).startswith("http://ntfy:80/")
    assert "qbittorrent-exporter:8090" in observe.scrape("qbittorrent", "qbittorrent-exporter:8090", "/metrics")


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    return make_world(life, tmp_path, monkeypatch)


def test_an_internal_app_has_no_address_even_while_it_publishes_grandfathered_ports(world):
    m = place(world, "plex", "internal")
    records.set_publish_legacy(world.db, "plex", 1)
    alloc.allocate_app(world, m, {}, "internal")
    assert binds(world, m) == declared(m) != set()  # the host ports are there
    (view,) = _installed_views(world)
    assert (view.exposure, view.url, view.lan_port) == ("internal", None, None)
    assert status.app_links(world, m, "internal", {}) == {"url": None, "lan_port": None}


def test_a_lan_app_keeps_the_port_a_browser_opens(world):
    m = place(world, "sonarr", "lan")
    (view,) = _installed_views(world)
    assert (view.exposure, view.lan_port) == ("lan", 8989)
    assert status.app_links(world, m, "lan", {})["lan_port"] == 8989
