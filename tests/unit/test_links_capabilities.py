"""``provides`` parsing and provider lookup."""

from __future__ import annotations

from _links_helpers import FIXTURES

from stackhull.apps.manifest import parse_manifest
from stackhull.apps.registry import Registry
from stackhull.links.capabilities import Capability, parse_provides, providers_of


def manifest(app_id, provides="", web_port=8090):
    text = (
        f"id: {app_id}\nname: {app_id.title()}\ngroup: manage\nmanifest_version: 1\n"
        f"containers:\n  main: {{ image: example.com/{app_id}, tag: '1', runs_as: image, web_port: {web_port} }}\n"
        "exposure: { default: lan, allowed: [lan] }\nhealth: { docker: { container: main } }\n"
        f"secrets: [{{ name: api_key, kind: api_key, harvest: preseed }}]\n{provides}"
    )
    return parse_manifest(text, f"{app_id}/app.yml")


def test_a_bare_provides_means_the_web_port_and_the_default_key():
    (entry,) = parse_provides(manifest("bare", "provides: [arr:tv]"))
    assert (entry.capability, entry.port, entry.path) == ("arr:tv", 8090, None)
    assert (entry.auth.header, entry.auth.secret) == ("X-Api-Key", "api_key")


def test_a_full_provides_keeps_its_own_port_path_and_auth():
    text = "provides:\n  - { capability: torrent-client, port: 9000, path: /api, auth: { header: X-Key, secret: api_key } }\n"
    (entry,) = parse_provides(manifest("full", text))
    assert (entry.port, entry.path, entry.auth.header) == (9000, "/api", "X-Key")


def test_the_fixture_provider_declares_a_path_and_a_key():
    m = parse_manifest((FIXTURES / "linkprov" / "app.yml").read_text(encoding="utf-8"), "linkprov/app.yml")
    (entry,) = parse_provides(m)
    assert entry.capability == str(Capability.ARR_TV) and entry.path == "/api/v3/system/status"


def test_providers_are_sorted_by_id_and_exclude_the_consumer():
    a, b, c = (manifest(x, "provides: [arr:tv]") for x in ("zeta", "alpha", "mid"))
    d = manifest("other", "provides: [torrent-client]")
    found = providers_of("arr:tv", [a, b, c, d])
    assert [p.id for p in found] == ["alpha", "mid", "zeta"]
    assert found[0].url == "http://alpha:8090" and found[0].alias == "alpha"
    assert [p.id for p in providers_of("arr:tv", [a, b, c], exclude="mid")] == ["alpha", "zeta"]
    assert providers_of("mail-server", [a, b, c]) == []


def test_the_observe_capabilities_are_part_of_the_vocabulary():
    wire = {c.value for c in Capability}
    assert {"metrics", "metrics-store", "log-store", "alert-sink"} <= wire
    assert Capability("metrics") is Capability.METRICS and Capability("alert-sink") is Capability.ALERT_SINK


def test_tautulli_provides_media_stats_on_its_web_port_with_no_path():
    # as SABnzbd's usenet-client: no path, because Tautulli takes the key as the ``apikey`` query
    # parameter, never a header; the entry still names the api_key secret the consumer reads
    entries = {e.capability: e for e in parse_provides(Registry.load().get("tautulli"))}
    entry = entries[str(Capability.MEDIA_STATS)]
    assert (entry.port, entry.path, entry.auth) == (8181, None, None)  # no auth object: no header, no path


def test_traefik_provides_metrics_on_its_internal_port_with_no_auth():
    (entry,) = parse_provides(Registry.load().get("traefik"))
    assert (entry.capability, entry.port, entry.path, entry.auth) == ("metrics", 8082, "/metrics", None)
