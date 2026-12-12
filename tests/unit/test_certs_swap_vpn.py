"""The swap and verify reach a consumer that joined a gluetun's namespace (no bridge address of its own)."""

from __future__ import annotations

import pytest
from _swap_helpers import Ctx, build, first_version

from stackhull.apps.manifest import VpnSharedSpec
from stackhull.certs import swap
from stackhull.lifecycle import records


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch)
    yield rt
    for stub in rt.all_stubs:
        stub.close()


def join(rt, gluetun, ip="127.0.0.1"):
    """Put ``cs-plexlike`` in ``gluetun``'s namespace: off the bridge, ``container:<id>`` as Docker records it."""
    rt.docker.add_container(gluetun, networks=[rt.settings.network.name])
    rt.docker.containers[gluetun].networks[rt.settings.network.name] = {"IPAddress": ip}
    main = rt.docker.containers["cs-plexlike"]
    main.networks.clear()
    main.joins = rt.docker.containers[gluetun].id
    if gluetun == "cs-vpn-gluetun":
        records.upsert_app(rt.db, "vpn", options={"members": ["plexlike"]}, exposure="internal", auth_mode="none")
    m = rt.registry.get("plexlike")
    return m, m.certs.verify_ports[0], f"{m.http_host}.{rt.settings.edge.domain}"


def test_an_own_vpn_consumer_resolves_through_its_sidecar(rt):
    m, port, sni = join(rt, "cs-plexlike-gluetun", "127.0.0.2")
    assert swap._endpoint(rt, m, port) == ("127.0.0.2", port, sni)


def test_a_shared_member_resolves_through_the_shared_gluetun(rt):
    m, port, sni = join(rt, "cs-vpn-gluetun", "127.0.0.3")
    assert swap._endpoint(rt, m, port) == ("127.0.0.3", port, sni)


def test_a_shared_member_is_handshaken_on_the_port_it_moved_to(rt):
    m, port, sni = join(rt, "cs-vpn-gluetun", "127.0.0.3")
    moved = m.model_copy(update={"vpn_shared": VpnSharedSpec(ports={port: 32401}, env={"PORT": "32401"})})
    assert swap._endpoint(rt, moved, port) == ("127.0.0.3", 32401, sni)


def test_verify_all_reports_ok_for_a_member_serving_the_current_leaf(rt):
    first_version(rt)
    join(rt, "cs-vpn-gluetun")
    rows = {r["endpoint"].split(":")[0]: r["state"] for r in swap.verify_all(rt, "default")}
    assert rows["plexlike"] == "ok"


def test_verify_ports_gives_no_failure_for_a_member_serving_the_leaf(rt):
    cs = first_version(rt)
    m, _, _ = join(rt, "cs-plexlike-gluetun")
    ctx = Ctx(rt)
    assert swap._verify_ports(ctx, "default", m, swap.expected_leaf(cs, "default", 1), 1.0) == []
    assert "cert_verify_failed" not in ctx.emitted


def test_a_consumer_with_no_address_and_no_namespace_still_raises(rt):
    rt.docker.containers["cs-plexlike"].networks.clear()
    m = rt.registry.get("plexlike")
    with pytest.raises(swap.SwapError, match="plexlike: cs-plexlike has no address this host can reach"):
        swap._endpoint(rt, m, m.certs.verify_ports[0])


def test_a_bridge_consumer_keeps_its_own_address(rt):
    m = rt.registry.get("plexlike")
    assert swap._endpoint(rt, m, m.certs.verify_ports[0])[:2] == ("127.0.0.1", m.certs.verify_ports[0])
