"""A VPN endpoint's address family matches the tunnel, and a hostname may pin IPv6."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_render_vpn import services, tunnel
from test_vpn_endpoint_host import HOST, IPV4, KEY, TUNNEL, answer, check, group, put, recent, stored

from stackhull.apps import vpn
from stackhull.lifecycle import redeploy
from stackhull.render.compose import RenderError

IPV6 = "2001:db8:77::10"
DUAL = ["10.64.0.2/32", "2001:db8:64::2/128"]
REFUSED = "an IPv6 endpoint needs an IPv6 tunnel address"
CUSTOM = {k: v for k, v in TUNNEL.items() if k not in vpn.SECRET_FIELDS}
SET = frozenset({"wireguard_private_key"})


@pytest.fixture
def rt(bundled):
    return bundled  # the shared tunnel holds the endpoint: no app has to be installed


@pytest.fixture
def both(monkeypatch):
    """The resolver seam answers an A and an AAAA record for every name (hairpin NAT: both exist)."""
    fake, seen = answer(IPV4, IPV6)
    monkeypatch.setattr(vpn, "_getaddrinfo", fake)
    return seen


def only(monkeypatch, *addresses):
    fake, seen = answer(*addresses)
    monkeypatch.setattr(vpn, "_getaddrinfo", fake)
    return seen


# -- the resolver ------------------------------------------------------------------------------


@pytest.mark.parametrize(("family", "picked"), [("auto", IPV4), ("ipv4", IPV4), ("ipv6", IPV6)])
def test_each_family_picks_its_own_record(both, family, picked):
    assert vpn.resolve_endpoint(HOST, family) == picked


def test_the_default_family_is_auto_so_existing_callers_keep_ipv4_first(both):
    assert vpn.resolve_endpoint(HOST) == IPV4
    assert vpn.VpnOptions().endpoint_family == "auto"


@pytest.mark.parametrize(("family", "records"), [("ipv6", (IPV4,)), ("ipv4", (IPV6,))])
def test_a_family_with_no_record_does_not_resolve(monkeypatch, family, records):
    only(monkeypatch, *records)
    assert vpn.resolve_endpoint(HOST, family) is None


def test_auto_still_falls_back_to_ipv6_when_there_is_no_a_record(monkeypatch):
    only(monkeypatch, IPV6)
    assert vpn.resolve_endpoint(HOST, "auto") == IPV6


# -- save-time refusal -------------------------------------------------------------------------


def test_a_v6_endpoint_ip_with_v4_only_addresses_is_refused(rt, both):
    errs = check(rt, {"vpn": {**TUNNEL, "endpoint_ip": IPV6}})
    assert errs["vpn.wireguard_addresses"] == [REFUSED]
    assert stored(rt) is None  # nothing was stored


def test_a_resolved_v6_endpoint_with_v4_only_addresses_is_refused(rt, both):
    errs = check(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST, "endpoint_family": "ipv6"}})
    assert errs["vpn.wireguard_addresses"] == [REFUSED]
    assert both == [HOST]


def test_a_v6_endpoint_with_dual_stack_addresses_is_accepted_and_keeps_ipv6(rt, both):
    put(rt, {"vpn": {**TUNNEL, "wireguard_addresses": DUAL, "endpoint_host": HOST, "endpoint_family": "ipv6"}})
    saved = group(rt)
    assert saved["endpoint_ip"] == IPV6 and saved["endpoint_family"] == "ipv6"
    g = services(tunnel(saved, secrets=SET))[vpn.SHARED_SERVICE]
    assert "sysctls" not in g
    assert g["environment"]["WIREGUARD_ENDPOINT_IP"] == IPV6


def test_a_v4_endpoint_with_v4_only_addresses_is_unchanged(rt, both):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    assert group(rt)["endpoint_ip"] == IPV4 and "endpoint_family" not in group(rt)


def test_family_ipv6_without_an_aaaa_record_is_the_does_not_resolve_422(rt, monkeypatch):
    only(monkeypatch, IPV4)
    errs = check(rt, {"vpn": {**TUNNEL, "wireguard_addresses": DUAL, "endpoint_host": HOST, "endpoint_family": "ipv6"}})
    assert errs["vpn.endpoint_host"] == [f"{HOST} does not resolve"]


def test_changing_only_the_family_re_resolves_the_stored_host(rt, both):
    put(rt, {"vpn": {**TUNNEL, "wireguard_addresses": DUAL, "endpoint_host": HOST}})
    assert group(rt)["endpoint_ip"] == IPV4
    put(rt, {"vpn": {"endpoint_family": "ipv6"}})
    assert group(rt)["endpoint_ip"] == IPV6 and group(rt)["endpoint_host"] == HOST
    put(rt, {"vpn": {"endpoint_family": None}})  # back to the default
    assert group(rt)["endpoint_ip"] == IPV4 and "endpoint_family" not in group(rt)


def test_an_unknown_family_is_a_field_error_and_nothing_is_resolved(rt, both):
    errs = check(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST, "endpoint_family": "ipv5"}})
    assert "vpn.endpoint_family" in errs and both == []


def test_a_named_provider_refuses_a_family(rt, both):
    body = {"provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"],
            "wireguard_private_key": KEY, "endpoint_family": "ipv6"}  # fmt: skip
    errs = check(rt, {"vpn": body})
    assert errs["vpn.endpoint_family"] == ["applies to a custom provider only"] and both == []


def test_the_api_answers_422_on_the_wireguard_addresses_field(papi, monkeypatch):
    only(monkeypatch, IPV4, IPV6)
    body = {**TUNNEL, "endpoint_host": HOST, "endpoint_family": "ipv6"}
    r = papi.client().put("/api/vpn", json=body)
    assert r.status_code == 422, r.text
    got = {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}
    assert got == {"vpn.wireguard_addresses": REFUSED}
    assert KEY not in r.text and IPV6 not in r.text  # neither the key nor the resolved address is echoed


# -- render and redeploy -----------------------------------------------------------------------


def test_the_render_names_a_stored_bad_group_instead_of_a_bare_compose_failure():
    with pytest.raises(RenderError, match=f"vpn.wireguard_addresses: {REFUSED}"):
        tunnel({**CUSTOM, "endpoint_ip": IPV6}, secrets=SET)


def test_a_dual_stack_tunnel_with_a_v6_endpoint_renders_no_sysctl():
    g = services(tunnel({**CUSTOM, "wireguard_addresses": DUAL, "endpoint_ip": IPV6}, secrets=SET))
    assert "sysctls" not in g[vpn.SHARED_SERVICE]


def test_a_redeploy_re_resolves_with_the_stored_family(rt, both, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "wireguard_addresses": DUAL, "endpoint_host": HOST, "endpoint_family": "ipv6"}})
    only(monkeypatch, "198.51.100.7", "2001:db8:77::20")  # the server moved
    redeploy._repin_endpoint(SimpleNamespace(runtime=rt, log=lambda line: None), stored(rt))
    assert group(rt)["endpoint_ip"] == "2001:db8:77::20"
    assert recent(rt)[0].detail == {"host": HOST, "from": IPV6, "to": "2001:db8:77::20"}


def test_a_redeploy_keeps_the_stored_ip_when_the_family_has_no_record(rt, both, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "wireguard_addresses": DUAL, "endpoint_host": HOST, "endpoint_family": "ipv6"}})
    only(monkeypatch, IPV4)  # the AAAA record went away: a DNS miss for this family
    lines: list[str] = []
    app = redeploy._repin_endpoint(SimpleNamespace(runtime=rt, log=lines.append), stored(rt))
    assert app.options["vpn"]["endpoint_ip"] == IPV6 and group(rt)["endpoint_ip"] == IPV6
    assert recent(rt) == [] and len(lines) == 1 and "did not resolve" in lines[0]


# -- an IPv6-only tunnel is refused (gluetun's health check needs IPv4) ---------------------------------

V6_ONLY = ["2001:db8:64::2/128"]


@pytest.mark.parametrize("endpoint", [IPV4, IPV6])
def test_an_ipv6_only_tunnel_is_refused_whatever_the_endpoint(rt, both, endpoint):
    errs = check(rt, {"vpn": {**TUNNEL, "endpoint_ip": endpoint, "wireguard_addresses": V6_ONLY}})
    assert errs["vpn.wireguard_addresses"] == [vpn.IPV6_ONLY]
    assert "IPv6-only" in vpn.IPV6_ONLY and "IPv4" in vpn.IPV6_ONLY
    assert stored(rt) is None  # nothing was stored


def test_an_ipv6_only_tunnel_is_refused_for_a_provider_too():
    o = vpn.VpnOptions.model_validate({"enabled": True, "provider": "mullvad", "type": "wireguard",
                                       "wireguard_addresses": V6_ONLY})  # fmt: skip
    assert ("vpn.wireguard_addresses", vpn.IPV6_ONLY) in vpn.tunnel_problems(o, lambda f: True)


@pytest.mark.parametrize("addresses", [["10.64.0.2/32"], DUAL])
def test_ipv4_only_and_dual_stack_tunnels_are_accepted(rt, both, addresses):
    assert check(rt, {"vpn": {**TUNNEL, "endpoint_ip": IPV4, "wireguard_addresses": addresses}}) == {}


def test_an_openvpn_tunnel_has_no_address_rule():
    o = vpn.VpnOptions.model_validate({"type": "openvpn", "provider": "mullvad"})
    assert not vpn.ipv6_only(o)


def test_the_api_answers_422_on_an_ipv6_only_tunnel(papi, monkeypatch):
    only(monkeypatch, IPV4)
    r = papi.client().put("/api/vpn", json={**TUNNEL, "endpoint_ip": IPV4, "wireguard_addresses": V6_ONLY})
    assert r.status_code == 422, r.text
    got = {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}
    assert got == {"vpn.wireguard_addresses": vpn.IPV6_ONLY}
    assert KEY not in r.text and "2001:db8:64::2" not in r.text
