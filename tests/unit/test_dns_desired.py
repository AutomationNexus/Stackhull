"""The desired record set and the family rule."""

from __future__ import annotations

import ipaddress

import pytest
from _forward_helpers import A6, Host, bind, widen, with_domain
from _panel_helpers import install

from stackhull.dns import desired, store
from stackhull.dns import facts as F
from stackhull.dns.families import families_for
from stackhull.lifecycle import external_routes, switch_state
from stackhull.net import forward

V4, Z = "192.0.2.50", "example.com"
PANEL = f"cs.{Z}"
OK, NO, UNK = {(443, "tcp"): "ok"}, {(443, "tcp"): "no"}, {(443, "tcp"): "unknown"}


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    with_domain(bundled)
    install(bundled, "traefik", exposure="domain")
    bind(bundled, "traefik", "main", 443)
    bundled.host = Host(v6=[A6])
    return bundled


def facts(v4=V4, v6=A6, nat4=None, stale=False):
    return F.Facts(F.Fact(v4, stale), ipaddress.IPv6Address(v6) if v6 else None, nat4 if nat4 is not None else OK)


def by(res, name):
    return sorted((r.type, r.content) for r in res.records if r.name == name)


def test_the_traefik_dashboard_name_only_while_on(rt):
    """``traefik.<zone>`` is wanted while the dashboard is on, and only then."""
    assert by(desired.desired_records(rt, facts()), f"traefik.{Z}") == []
    rt.store.update("edge", {"traefik_dashboard": True}, actor="operator")
    res = desired.desired_records(rt, facts())
    assert by(res, f"traefik.{Z}") == [("A", V4), ("AAAA", A6)]
    assert {r.source for r in res.records if r.name == f"traefik.{Z}"} == {"dashboard"}


def test_v6_only_without_proof(rt):
    res = desired.desired_records(rt, facts(nat4=NO))
    assert by(res, PANEL) == [("AAAA", A6)]
    assert PANEL in res.v6_only and PANEL not in res.unknown_a


def test_proof_ok_gives_a_and_aaaa(rt):
    res = desired.desired_records(rt, facts())
    assert by(res, PANEL) == [("A", V4), ("AAAA", A6)]
    assert not res.v6_only and not res.unknown_a


def test_inconclusive_proof_is_unknown_a(rt):
    res = desired.desired_records(rt, facts(nat4=UNK))
    assert by(res, PANEL) == [("AAAA", A6)]
    assert PANEL in res.unknown_a


def test_v6_mode_off_gives_no_aaaa(rt):
    rt.store.update("network", {"v6_mode": "off"}, actor="operator")
    res = desired.collect(rt, lambda url: f"ip={V4}\n", prober=type(
        "P", (forward.Prober,), {"inside": lambda self, *a: True})(rt, rt.host))
    assert by(res, PANEL) == [("A", V4)]


def test_collect_end_to_end_with_a_proven_nat(rt):
    prober = type("P", (forward.Prober,), {"inside": lambda self, *a: True})(rt, rt.host)
    res = desired.collect(rt, lambda url: f"ip={V4}\n", prober)
    assert by(res, PANEL) == [("A", V4), ("AAAA", A6)]


def test_failed_fetch_uses_the_cache_and_a_becomes_unknown(rt):
    F.public_v4(rt, lambda url: f"ip={V4}\n")

    def boom(url):
        raise OSError("down")

    res = desired.collect(rt, boom, prober=type("P", (forward.Prober,), {"inside": lambda self, *a: True})(rt, rt.host))
    assert by(res, PANEL) == [("AAAA", A6)] and PANEL in res.unknown_a


def test_no_domain_is_an_empty_set(rt):
    rt.store.update("edge", {"domain": None}, actor="operator")
    res = desired.desired_records(rt, facts())
    assert res.records == [] and not res.unknown_a


def test_families_rule_directly():
    f = facts(nat4={(25, "tcp"): "ok", (465, "tcp"): "ok", (993, "tcp"): "unknown"})
    assert families_for([(25, "tcp"), (465, "tcp"), (993, "tcp")], f)["A"] is None
    assert families_for([(25, "tcp"), (465, "tcp")], f)["A"] is True
    assert families_for([], f)["A"] is None
    assert families_for([(443, "tcp")], facts(stale=True, nat4={(443, "tcp"): "no"}))["A"] is None
    assert families_for([(443, "tcp")], facts(v6=None))["AAAA"] is False


def test_manual_host_rows_follow_the_prefix(rt):
    row = store.add_manual(rt.db, name="nas", kind="host", v6_suffix="::1")
    a = desired.desired_records(rt, facts(v6="2001:db8:1:2::10"))
    b = desired.desired_records(rt, facts(v6="2001:db8:9:9::10"))
    assert by(a, f"nas.{Z}") == [("AAAA", "2001:db8:1:2::1")]
    assert by(b, f"nas.{Z}") == [("AAAA", "2001:db8:9:9::1")]
    assert [r.source for r in a.records if r.name == f"nas.{Z}"] == [f"manual:{row.id}"]
    assert [r.owner for r in a.records if r.name == f"nas.{Z}"] == ["manual"]


def test_manual_v4_modes(rt):
    store.add_manual(rt.db, name="n", kind="host", v6_suffix="::2", v4_mode="nat")
    store.add_manual(rt.db, name="f", kind="host", v4_mode="fixed", v4_fixed="198.51.100.4")
    store.add_manual(rt.db, name="x", kind="host", v6_suffix="::3", v4_mode="none")
    res = desired.desired_records(rt, facts(nat4=UNK))  # nat is not proof-gated
    assert ("A", V4) in by(res, f"n.{Z}") and ("A", "198.51.100.4") in by(res, f"f.{Z}")
    assert [t for t, _ in by(res, f"x.{Z}")] == ["AAAA"]


def test_manual_other_kinds_apex_and_disabled(rt):
    store.add_manual(rt.db, name="@", kind="mx", value="mail.example.com", priority=10)
    store.add_manual(rt.db, name="@", kind="txt", value="hello")
    store.add_manual(rt.db, name="www", kind="cname", value="Cs.Example.Com.")
    off = store.add_manual(rt.db, name="off", kind="txt", value="x")
    store.update_manual(rt.db, off.id, enabled=False)
    res = desired.desired_records(rt, facts())
    assert by(res, Z) == [("MX", "mail.example.com"), ("TXT", "hello")]
    assert [r.priority for r in res.records if r.type == "MX"] == [10]
    assert by(res, f"www.{Z}") == [("CNAME", "cs.example.com")]
    assert by(res, f"off.{Z}") == []


def test_wildcard_only_with_adguard_853(rt):
    assert by(desired.desired_records(rt, facts()), f"*.{Z}") == []
    install(rt, "adguard", exposure="domain")
    assert by(desired.desired_records(rt, facts()), f"*.{Z}") == []  # installed, 853 not bound
    bind(rt, "adguard", "main", 853)
    res = desired.desired_records(rt, facts(nat4={(443, "tcp"): "ok", (853, "tcp"): "ok"}))
    assert by(res, f"*.{Z}") == [("A", V4), ("AAAA", A6)]
    assert {r.source for r in res.records if r.name == f"*.{Z}"} == {"wildcard"}
    # the nested wildcard the DoT/DoQ client names need, under the same proof
    assert by(res, f"*.adguard.{Z}") == [("A", V4), ("AAAA", A6)]
    assert {r.source for r in res.records if r.name == f"*.adguard.{Z}"} == {"wildcard"}
    res = desired.desired_records(rt, facts(nat4={(443, "tcp"): "ok"}))
    assert f"*.{Z}" in res.unknown_a and by(res, f"*.{Z}") == [("AAAA", A6)]
    assert f"*.adguard.{Z}" in res.unknown_a and by(res, f"*.adguard.{Z}") == [("AAAA", A6)]


def test_the_nested_client_record_only_for_domain_exposure(rt):
    # the nested wildcard mirrors the certificate's domain-only gate; the flat one is older and blind to it
    install(rt, "adguard", exposure="lan")
    bind(rt, "adguard", "main", 853)
    res = desired.desired_records(rt, facts(nat4={(443, "tcp"): "ok", (853, "tcp"): "ok"}))
    assert by(res, f"*.{Z}") == [("A", V4), ("AAAA", A6)]
    assert by(res, f"*.adguard.{Z}") == []


def test_internal_apps_are_excluded_and_vpn_members_keep_their_name(rt, monkeypatch):
    install(rt, "sftpgo", exposure="internal")
    install(rt, "heimdall", exposure="domain")
    res = desired.desired_records(rt, facts())
    assert by(res, f"sftpgo.{Z}") == [] and by(res, f"heimdall.{Z}") != []
    before = by(res, f"heimdall.{Z}")
    monkeypatch.setattr(forward, "_on_vpn", lambda rt_, app: app == "heimdall")
    res = desired.desired_records(rt, facts())
    assert by(res, f"heimdall.{Z}") == before  # Traefik serves a shared-VPN member on the host


def test_external_routes_are_included(rt):
    external_routes.create_route(rt, "nas", "http://192.168.1.10:8080", trigger=False)
    external_routes.create_route(rt, "off", "http://192.168.1.11:8080", enabled=False, trigger=False)
    res = desired.desired_records(rt, facts())
    assert ("AAAA", A6) in by(res, f"nas.{Z}") and by(res, f"off.{Z}") == []
    assert {r.source for r in res.records if r.name == f"nas.{Z}"} == {"route:nas"}


def test_manual_wins_over_an_app_host(rt):
    install(rt, "heimdall", exposure="domain")
    store.add_manual(rt.db, name="heimdall", kind="host", v6_suffix="::7")
    res = desired.desired_records(rt, facts())
    assert by(res, f"heimdall.{Z}") == [("AAAA", "2001:db8::7")]
    assert any("manual" in n for n in res.notes)


def test_stalwart_aliases_are_excluded_and_mail_needs_the_mail_ports(rt):
    install(rt, "stalwart", exposure="domain")
    for port in (25, 465, 993):
        bind(rt, "traefik", "main", port)
    res = desired.desired_records(rt, facts(nat4={**OK, (25, "tcp"): "ok", (465, "tcp"): "ok", (993, "tcp"): "unknown"}))
    for alias in ("autodiscover", "autoconfig", "mta-sts"):  # a CNAME to mail, never an A/AAAA
        assert by(res, f"{alias}.{Z}") == [("CNAME", f"mail.{Z}")]
        assert f"{alias}.{Z}" not in res.unknown_a
    spf = ("TXT", "v=spf1 a -all")  # the SPF of the mail host
    assert by(res, f"mail.{Z}") == [("AAAA", A6), spf] and f"mail.{Z}" in res.unknown_a
    assert PANEL not in res.unknown_a
    res = desired.desired_records(rt, facts(nat4={**OK, (25, "tcp"): "ok", (465, "tcp"): "ok", (993, "tcp"): "ok"}))
    assert by(res, f"mail.{Z}") == [("A", V4), ("AAAA", A6), spf]


def test_manual_srv_and_caa_carry_structured_data(rt):
    store.add_manual(rt.db, name="_sip._tcp", kind="srv", value="5 5060 sip.example.com", priority=20)
    store.add_manual(rt.db, name="@", kind="caa", value='0 issue "letsencrypt.org"')
    res = desired.desired_records(rt, facts())
    [srv] = [r for r in res.records if r.type == "SRV"]
    assert (srv.name, srv.priority, srv.data) == (f"_sip._tcp.{Z}", 20, {"priority": 20, "weight": 5, "port": 5060,
                                                                         "target": "sip.example.com"})  # fmt: skip
    [caa] = [r for r in res.records if r.type == "CAA" and r.source.startswith("manual:")]
    assert caa.data == {"flags": 0, "tag": "issue", "value": "letsencrypt.org"} and caa.priority is None


def test_group_name_is_emitted_for_an_installed_desk_app(rt):
    install(rt, "betterdesk", exposure="domain")
    res = desired.desired_records(rt, facts())
    assert by(res, f"desk.{Z}") == [("A", V4), ("AAAA", A6)]
    assert {r.source for r in res.records if r.name == f"desk.{Z}"} == {"group:remote-desktop"}
    assert {r.source for r in res.records if r.name == f"betterdesk.{Z}"} == {"app:betterdesk"}


def test_internal_exposure_emits_no_group_name(rt):
    install(rt, "betterdesk", exposure="internal")
    res = desired.desired_records(rt, facts())
    assert by(res, f"desk.{Z}") == [] and by(res, f"betterdesk.{Z}") == []


def test_alias_is_emitted_under_the_group_source(rt):
    install(rt, "betterdesk", exposure="domain")
    switch_state.add_alias(rt.db, "remote-desktop", "olddesk", "rustdesk")
    res = desired.desired_records(rt, facts())
    assert {r.source for r in res.records if r.name == f"olddesk.{Z}"} == {"group:remote-desktop"}


def test_a_name_moving_from_app_to_group_source_is_an_update_never_delete_and_create(rt):
    from stackhull.dns.cloudflare import from_json
    from stackhull.dns.model import Record, comment_for
    from stackhull.dns.plan import build_plan

    install(rt, "betterdesk", exposure="domain")
    want = desired.desired_records(rt, facts())
    name = f"desk.{Z}"
    live = []
    for i, r in enumerate(x for x in want.records if x.name == name):
        old = Record(r.type, name, r.content, source="app:betterdesk")
        live.append(from_json({"id": f"r{i}", "type": r.type, "name": name, "content": r.content, "ttl": r.ttl,
                               "comment": comment_for(old), "priority": None}))
    assert live
    items = [i for i in build_plan(want, live, zone=Z).items if i.record.name == name]
    assert items and {i.action for i in items} == {"update"}
