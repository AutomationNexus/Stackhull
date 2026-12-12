"""The ``link_networks`` and ``on_default_network`` manifest fields and their validation."""

from __future__ import annotations

import pytest

from stackhull.apps.manifest import ManifestError, parse_manifest

BASE = """
id: loki
name: Loki
group: observe
manifest_version: 1
containers:
  main:
    image: example.com/loki
    tag: "1"
    runs_as: image
    web_port: 3100
{main}
{sidecars}
exposure: {{ default: internal, allowed: [internal] }}
health: {{ docker: {{ container: main }} }}
{extra}
"""


def parse(main="", sidecars="", extra=""):
    return parse_manifest(BASE.format(main=main, sidecars=sidecars, extra=extra))


def errors(**kw):
    with pytest.raises(ManifestError) as exc:
        parse(**kw)
    return "\n".join(exc.value.errors)


def test_the_defaults_keep_the_cs_network_and_no_link():
    c = parse().containers.main
    assert (c.link_networks, c.on_default_network) == ((), True)


def test_observe_only_parses():
    c = parse(main="    link_networks: [observe]\n    on_default_network: false").containers.main
    assert (c.link_networks, c.on_default_network) == (("observe",), False)


def test_an_unknown_link_network_is_refused():
    assert "unknown link network 'media'" in errors(main="    link_networks: [media]")


def test_a_duplicate_link_network_is_refused():
    assert "duplicate link network" in errors(main="    link_networks: [observe, observe]")


def test_leaving_the_cs_network_needs_a_link_network():
    assert "on_default_network: false needs at least one link_networks entry" in errors(
        main="    on_default_network: false")


@pytest.mark.parametrize("main", ["    network_mode: host\n    link_networks: [observe]",
                                  "    network_mode: host\n    link_networks: [observe]\n    on_default_network: false"])
def test_network_mode_excludes_both(main):
    assert "do not go with network_mode" in errors(main=main)


def test_a_sidecar_never_leaves_the_cs_network():
    sidecars = 'sidecars:\n  cache:\n    image: example.com/cache\n    tag: "1"\n    runs_as: image\n    link_networks: [observe]\n    on_default_network: false'
    assert "on_default_network is for the main container only" in errors(sidecars=sidecars)


def test_a_sidecar_may_join_a_link_network_but_publishes_no_port():
    # parse allows the field; the registry's ``(app, sidecar)`` allowlist decides which pair may use it
    base = 'sidecars:\n  cache:\n    image: example.com/cache\n    tag: "1"\n    runs_as: image\n'
    parsed = parse(sidecars=base + "    link_networks: [observe]")
    assert parsed.sidecars["cache"].link_networks == ("observe",)
    assert parsed.sidecars["cache"].on_default_network is True
    sidecars = base + "    link_networks: [observe]\n    ports: [{ container: 9000, default_host: 9000 }]"
    assert "a sidecar on a link network publishes no port" in errors(sidecars=sidecars)



def test_a_vpn_app_cannot_join_a_link_network():
    assert "capability vpn cannot join a link network" in errors(main="    link_networks: [observe]",
                                                                 extra="capabilities: [vpn]")  # fmt: skip
