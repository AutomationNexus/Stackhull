"""The DNS facts (public v4, host v6, suffix math, the nat4 proof)."""

from __future__ import annotations

import ipaddress

import pytest
from _forward_helpers import A6, Host, Scripted, bind, widen, with_domain
from _panel_helpers import install

from stackhull.dns import facts as F
from stackhull.dns import store
from stackhull.net import preflight

V4 = "192.0.2.50"


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


def serve(rt):
    """Traefik bound on 443/tcp, a domain set; return the proof key."""
    with_domain(rt)
    install(rt, "traefik", exposure="domain")
    bind(rt, "traefik", "main", 443)
    return (443, "tcp")


def test_trace_url_comes_from_the_probe_host_constant():
    assert F.trace_url() == f"https://{preflight.TUNNEL_PROBE_HOSTS[0]}/cdn-cgi/trace"


def test_parse_trace_good_garbage_and_private():
    assert F.parse_trace(f"fl=1\nip={V4}\nts=1\n") == V4
    assert F.parse_trace("ip=not-an-address\n") is None
    assert F.parse_trace("nothing here") is None
    assert F.parse_trace("ip=192.168.1.5\n") is None  # private
    assert F.parse_trace(f"ip={A6}\n") is None  # v6 is not a v4


def test_public_v4_is_cached_and_a_failure_returns_it_stale(bundled):
    got = F.public_v4(bundled, lambda url: f"ip={V4}\n")
    assert got.fresh and got.value == V4
    assert store.get_state(bundled.db, "public_v4") == V4

    def boom(url):
        raise OSError("down")

    again = F.public_v4(bundled, boom)
    assert again.value == V4 and again.stale and not again.fresh
    assert F.public_v4(bundled, lambda url: "ip=garbage").stale  # garbage counts as a failure


def test_public_v4_with_no_cache_and_a_failure_is_unknown(bundled):
    got = F.public_v4(bundled, lambda url: "")
    assert got.value is None and got.stale


def test_host_v6_skips_ula_link_local_temporary_and_deprecated(bundled):
    rows = [{"addr_info": [
        {"local": "fd00::5", "scope": "global"},
        {"local": "fe80::1", "scope": "link"},
        {"local": "2001:db8::99", "scope": "global", "temporary": True},
        {"local": "2001:db8::98", "scope": "global", "deprecated": True},
        {"local": A6, "scope": "global"},
    ]}]
    bundled.host = type("H", (), {"ip_json": lambda self, *a: rows})()
    assert F.host_v6(bundled) == ipaddress.IPv6Address(A6)


def test_host_v6_none_when_off_or_absent(bundled):
    bundled.host = Host(v6=[A6])
    assert F.host_v6(bundled) is not None
    bundled.store.update("network", {"v6_mode": "off"}, actor="operator")
    assert F.host_v6(bundled) is None
    bundled.store.update("network", {"v6_mode": "nat66"}, actor="operator")
    bundled.host = Host(v6=[])
    assert F.host_v6(bundled) is None


def test_prefix_and_suffix():
    addr = ipaddress.IPv6Address("2001:db8:1:2:aaaa:bbbb:cccc:dddd")
    pre = F.prefix64(addr)
    assert str(pre) == "2001:db8:1:2::/64"
    assert str(F.from_suffix(pre, "::1")) == "2001:db8:1:2::1"
    assert str(F.from_suffix(addr, "::10")) == "2001:db8:1:2::10"


def test_one_inconclusive_run_is_unknown_never_no(bundled):
    key = serve(bundled)
    v4 = F.Fact(V4)
    out = F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[None]))
    assert out == {key: "unknown"}


def test_ok_is_stored_and_stays_valid_after_a_later_miss(bundled):
    key = serve(bundled)
    v4 = F.Fact(V4)
    assert F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[True])) == {key: "ok"}
    assert store.get_state(bundled.db, "nat4:443/tcp").startswith("ok|")
    assert F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[None])) == {key: "ok"}


def test_three_counted_misses_read_no_and_a_success_resets(bundled, monkeypatch):
    key = serve(bundled)
    v4 = F.Fact(V4)
    monkeypatch.setattr(F, "FAIL_GAP_S", 0)
    seen = [F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[None]))[key] for _ in range(3)]
    assert seen == ["unknown", "unknown", "no"]
    assert F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[True])) == {key: "ok"}
    assert store.get_state(bundled.db, "nat4_fails:443/tcp") == "0"


def test_misses_inside_the_gap_do_not_count(bundled):
    key = serve(bundled)
    v4 = F.Fact(V4)
    for _ in range(5):
        out = F.nat4_proof(bundled, [key], v4, Scripted(bundled, inside=[None]))
    assert out == {key: "unknown"}


def test_stale_or_unknown_v4_makes_every_port_unknown(bundled):
    key = serve(bundled)
    s = Scripted(bundled, inside=[True])
    assert F.nat4_proof(bundled, [key], F.Fact(V4, stale=True), s) == {key: "unknown"}
    assert F.nat4_proof(bundled, [key], F.Fact(None, stale=True), s) == {key: "unknown"}
    assert s.inside_calls == []


def test_a_port_with_no_target_is_unknown(bundled):
    serve(bundled)
    assert F.nat4_proof(bundled, [(9999, "tcp")], F.Fact(V4), Scripted(bundled)) == {(9999, "tcp"): "unknown"}


def test_an_expired_ok_is_not_kept(bundled, monkeypatch):
    key = serve(bundled)
    store.set_state(bundled.db, "nat4:443/tcp", "ok|2020-01-01T00:00:00+00:00")
    assert F.nat4_proof(bundled, [key], F.Fact(V4), Scripted(bundled, inside=[None])) == {key: "unknown"}


def test_host_v6_skips_docker_bridges_and_the_cs_network(bundled):
    rows = [
        {"ifname": "docker0", "addr_info": [{"local": "2001:db8:9::1", "scope": "global"}]},
        {"ifname": "br-abc", "addr_info": [{"local": "2001:db8:8::1", "scope": "global"}]},
        {"ifname": "eth0", "addr_info": [{"local": "2001:db8:5::1", "scope": "global"},
                                         {"local": "2001:db8:7::65", "scope": "global"}]},
    ]
    bundled.store.update("network", {"v6_subnet": "2001:db8:5::/64", "v6_gateway": "2001:db8:5::1"}, actor="operator")
    bundled.host = type("H", (), {"ip_json": lambda self, *a: rows})()
    assert F.host_v6(bundled) == ipaddress.IPv6Address("2001:db8:7::65")


def test_a_probe_error_never_counts_toward_no(bundled, monkeypatch):
    key = serve(bundled)
    monkeypatch.setattr(F, "FAIL_GAP_S", 0)

    class Boom(Scripted):
        def inside(self, *a, **kw):
            raise RuntimeError("prober bug")

    for _ in range(5):
        out = F.nat4_proof(bundled, [key], F.Fact(V4), Boom(bundled))
    assert out == {key: "unknown"}
    assert store.get_state(bundled.db, "nat4_fails:443/tcp") in (None, "0")
