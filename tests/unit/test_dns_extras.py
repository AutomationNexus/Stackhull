"""The CAA set, the DNSSEC status read and the SMTP TLSA pins in the desired set and the plan.

Only documentation addresses (192.0.2.0/24, 2001:db8::/32), example.com and synthetic keys.
"""

from __future__ import annotations

import ipaddress

import pytest
from _dns_helpers import Zone, go, setup, tag
from _forward_helpers import A6, Host, bind, widen, with_domain
from _panel_helpers import install

from stackhull.certs import lego
from stackhull.dns import desired, extras, store
from stackhull.dns import facts as F
from stackhull.dns.cloudflare import TOKEN_SECRET, LiveRecord
from stackhull.dns.model import Record, comment_for
from stackhull.dns.plan import build_plan

V4, Z = "192.0.2.50", "example.com"
OK = {(443, "tcp"): "ok", (25, "tcp"): "ok", (465, "tcp"): "ok", (993, "tcp"): "ok"}
CAA = [
    ("CAA", Z, '0 issue "letsencrypt.org"', {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}),
    ("CAA", Z, '0 issuewild "letsencrypt.org"', {"flags": 0, "tag": "issuewild", "value": "letsencrypt.org"}),
    ("CAA", Z, f'0 iodef "mailto:postmaster@{Z}"', {"flags": 0, "tag": "iodef", "value": f"mailto:postmaster@{Z}"}),
]


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    with_domain(bundled)
    install(bundled, "traefik", exposure="domain")
    for port in (443, 25, 465, 993):
        bind(bundled, "traefik", "main", port)
    bundled.host = Host(v6=[A6])
    bundled.store.update("certs", {"challenge": "http01"}, actor="operator")
    return bundled


def facts():
    return F.Facts(F.Fact(V4, False), ipaddress.IPv6Address(A6), OK)


def caa_set(res):
    return sorted((r.type, r.name, r.content, r.data) for r in res.records if r.source == "caa")


def live(i, rec):
    return LiveRecord(record=rec, id=i, comment=comment_for(rec))


# -- CAA -------------------------------------------------------------------------------------------------------


def test_caa_for_lets_encrypt_production_and_staging(rt):
    assert lego.acme_server(rt) == "letsencrypt-staging"  # staging is the default
    assert caa_set(desired.desired_records(rt, facts())) == sorted(CAA)
    rt.store.update("certs", {"staging": False}, actor="operator")
    assert lego.acme_server(rt) == "letsencrypt"
    assert caa_set(desired.desired_records(rt, facts())) == sorted(CAA)


def test_caa_off_emits_none(rt):
    rt.store.update("dns", {"caa": False}, actor="operator")
    assert caa_set(desired.desired_records(rt, facts())) == []


def test_no_caa_without_a_cs_issuer(rt):
    rt.store.update("certs", {"challenge": None}, actor="operator")
    assert lego.acme_server(rt) is None
    res = desired.desired_records(rt, facts())
    assert caa_set(res) == [] and any(n.startswith("caa:") for n in res.notes)


def test_no_caa_for_a_non_lets_encrypt_acme_server(rt, monkeypatch):
    monkeypatch.setattr(lego, "acme_server", lambda rt: "https://acme.example.net/directory")
    res = desired.desired_records(rt, facts())
    assert caa_set(res) == [] and any(n.startswith("caa:") for n in res.notes)


def test_caa_iodef_uses_the_report_address(rt):
    rt.store.update("dns", {"report_address": f"reports@{Z}"}, actor="operator")
    [iodef] = [r for r in desired.desired_records(rt, facts()).records if r.source == "caa" and r.data["tag"] == "iodef"]
    assert iodef.content == f'0 iodef "mailto:reports@{Z}"' and iodef.data["value"] == f"mailto:reports@{Z}"


def test_caa_is_one_plan_group_and_idempotent(rt):
    res = desired.desired_records(rt, facts())
    p = build_plan(res, [], zone=Z)
    assert sorted(i.action for i in p.items if i.record.type == "CAA") == ["create"] * 3
    lives = [live(f"c{n}", r) for n, r in enumerate(r for r in res.records if r.type == "CAA")]
    assert not [i for i in build_plan(res, lives, zone=Z).items if i.record.type == "CAA"]


def test_a_manual_caa_at_the_apex_wins(rt):
    store.add_manual(rt.db, name="@", kind="caa", value='0 issue "ca.example.net"')
    res = desired.desired_records(rt, facts())
    assert not [r for r in res.records if r.source == "caa"]
    assert any("manual CAA" in n for n in res.notes)


# -- the DNSSEC status -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["active", "pending", "disabled", "pending-disabled", "error"])
def test_the_dnssec_status_is_read_and_stored(bundled, status):
    rt = setup(bundled)
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    zone.dnssec = status
    go(rt, zone)
    assert store.get_state(rt.db, "dnssec") == status
    assert ("GET", "/client/v4/zones/z1/dnssec", None) in zone.calls


@pytest.mark.parametrize("status", [None, "weird-new-status"])
def test_a_failed_or_odd_dnssec_read_is_unknown(bundled, status):
    rt = setup(bundled)
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    zone.dnssec = status
    res = go(rt, zone)
    assert store.get_state(rt.db, "dnssec") == "unknown" and res.reason != "error"


def test_dnssec_known():
    assert extras.dnssec_known("active") == "active"
    assert extras.dnssec_known(None) == extras.dnssec_known("") == extras.dnssec_known("x") == "unknown"


def test_caa_lands_in_the_zone_with_the_owner_comment(bundled):
    rt = setup(bundled)
    rt.store.update("certs", {"challenge": "http01"}, actor="operator")
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    go(rt, zone)
    caa = sorted((r["data"]["tag"], r.get("comment")) for r in zone.records.values() if r["type"] == "CAA")
    assert caa == [(t, tag("caa")) for t in ("iodef", "issue", "issuewild")]  # the CF data form, no content
    first = len(zone.writes())
    go(rt, zone)
    assert len(zone.writes()) == first  # idempotent against what CF stored


def test_spki_sha256_matches_the_der_hash():
    import hashlib

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert extras.spki_sha256(key) == hashlib.sha256(der).hexdigest()
    assert Record  # used by the TLSA tests below


# -- TLSA ------------------------------------------------------------------------------------------------------

CUR, NXT, NEW = "aa" * 32, "bb" * 32, "cc" * 32
TL = f"_25._tcp.mail.{Z}"


@pytest.fixture
def mail_rt(rt, monkeypatch):
    from stackhull.certs import tlsa_keys

    install(rt, "stalwart", exposure="domain")
    rt.store.update("dns", {"tlsa": True}, actor="operator")
    keys = {"cur": CUR, "nxt": NXT}
    monkeypatch.setattr(tlsa_keys, "mail_cert", lambda rt_, **kw: "default")
    monkeypatch.setattr(tlsa_keys, "current_spki", lambda rt_, n: keys["cur"])
    monkeypatch.setattr(tlsa_keys, "next_spki", lambda rt_, n: keys["nxt"])
    monkeypatch.setattr(tlsa_keys, "protected_pins", lambda rt_, n: {keys["cur"], keys["nxt"]})
    rt.keys = keys
    return rt


def tlsa_set(res):
    return sorted((r.name, r.content, r.source, tuple(sorted(r.data.items()))) for r in res.records if r.type == "TLSA")


def pin(hexd, source):
    return extras.tlsa_record(Z, hexd, source, 300)


def test_tlsa_current_and_next_with_dnssec_active(mail_rt):
    res = desired.desired_records(mail_rt, facts(), None, "active")
    data = lambda h: (("certificate", h), ("matching_type", 1), ("selector", 1), ("usage", 3))  # noqa: E731
    assert tlsa_set(res) == [(TL, f"3 1 1 {CUR}", "tlsa:current", data(CUR)), (TL, f"3 1 1 {NXT}", "tlsa:next", data(NXT))]
    assert "tlsa:" not in res.keep_sources


@pytest.mark.parametrize("status", ["disabled", "pending", "pending-disabled", "error"])
def test_no_tlsa_unless_dnssec_is_active(mail_rt, status):
    res = desired.desired_records(mail_rt, facts(), None, status)
    assert tlsa_set(res) == [] and "tlsa:" not in res.keep_sources


def test_no_tlsa_with_the_setting_off(mail_rt):
    mail_rt.store.update("dns", {"tlsa": False}, actor="operator")
    assert tlsa_set(desired.desired_records(mail_rt, facts(), None, "active")) == []


def test_no_tlsa_without_stalwart(rt):
    rt.store.update("dns", {"tlsa": True}, actor="operator")
    assert tlsa_set(desired.desired_records(rt, facts(), None, "active")) == []


@pytest.mark.parametrize("status", [None, "unknown"])
def test_dnssec_unknown_keeps_the_existing_tlsa(mail_rt, status):
    res = desired.desired_records(mail_rt, facts(), None, status)
    assert tlsa_set(res) == [] and "tlsa:" in res.keep_sources
    p = build_plan(res, [live("t1", pin(CUR, "tlsa:current")), live("t2", pin(NXT, "tlsa:next"))], zone=Z)
    assert not [i for i in p.items if i.record.type == "TLSA"]  # neither deleted nor touched


def test_no_served_key_yet_keeps_the_existing_tlsa(mail_rt):
    mail_rt.keys["cur"] = None
    res = desired.desired_records(mail_rt, facts(), None, "active")
    assert tlsa_set(res) == [] and "tlsa:" in res.keep_sources


def test_the_tlsa_plan_creates_both_then_is_idempotent(mail_rt):
    res = desired.desired_records(mail_rt, facts(), None, "active")
    p = build_plan(res, [], zone=Z)
    assert sorted((i.cls, i.action, i.record.source) for i in p.items if i.record.type == "TLSA") == [
        ("auto", "create", "tlsa:current"), ("auto", "create", "tlsa:next")]
    lives = [live("t1", pin(CUR, "tlsa:current")), live("t2", pin(NXT, "tlsa:next"))]
    assert not [i for i in build_plan(res, lives, zone=Z).items if i.record.type == "TLSA"]


def test_a_rollover_never_rewrites_a_pin_in_place(mail_rt):
    mail_rt.keys.update(cur=NXT, nxt=NEW)  # the next key went live: it is current now, a fresh next exists
    res = desired.desired_records(mail_rt, facts(), None, "active")
    lives = [live("t1", pin(CUR, "tlsa:current")), live("t2", pin(NXT, "tlsa:next"))]
    got = sorted((i.cls, i.action, i.record.content.split()[-1], i.live_id) for i in build_plan(res, lives, zone=Z).items
                 if i.record.type == "TLSA")  # fmt: skip
    assert got == [("auto", "create", NEW, None), ("auto", "update", NXT, "t2"),  # the comment only
                   ("review", "delete", CUR, "t1")]  # fmt: skip


def test_live_tlsa_data_is_normalised():
    from stackhull.dns.cloudflare import from_json

    lv = from_json({"id": "t1", "type": "TLSA", "name": TL, "content": "3  1 1 " + CUR.upper(), "ttl": 300,
                    "data": {"usage": 3, "selector": 1, "matching_type": 1, "certificate": CUR.upper()},
                    "comment": tag("tlsa:current")})  # fmt: skip
    assert lv.record.content == f"3 1 1 {CUR}" and lv.record.data["certificate"] == CUR
    assert extras.pin_of(lv.record) == CUR


def _queue_tlsa_delete(rt, zone, hexd):
    import json

    from stackhull.dns import reconcile
    from stackhull.dns.cloudflare import from_json
    from stackhull.dns.plan import record_dict

    zone.add("t1", "TLSA", TL, f"3 1 1 {hexd}", tag("tlsa:current"),
             data={"usage": 3, "selector": 1, "matching_type": 1, "certificate": hexd})  # fmt: skip
    lv = from_json(dict(zone.records["t1"]))
    body = {"item": "x1", "record": record_dict(lv.record), "live": reconcile._live_dict(lv)}
    assert store.queue_pending(rt.db, action="delete", record_json=json.dumps(body), reason="old", live_id="t1")


@pytest.mark.parametrize(("status", "hexd", "kept"), [("unknown", "dd" * 32, True), ("active", CUR, True),
                                                     ("active", "dd" * 32, False)])  # fmt: skip
def test_an_approved_tlsa_delete_is_refused_while_unknown_or_served(mail_rt, status, hexd, kept):
    from _dns_helpers import client

    from stackhull.dns import reconcile

    rt = mail_rt
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    _queue_tlsa_delete(rt, zone, hexd)
    store.set_state(rt.db, "dnssec", status)
    lines = []
    res = reconcile.apply_pending(rt, ["x1"], client=client(zone), log_line=lines.append)
    assert ("t1" in zone.records) is kept
    assert (res.applied, res.skipped) == ((0, 1) if kept else (1, 0))
    assert not kept or any("refused" in ln for ln in lines)


def test_the_dns_run_publishes_both_pins_and_records_them_live(mail_rt, monkeypatch):
    from stackhull.certs import tlsa_keys

    monkeypatch.setattr(tlsa_keys, "ensure_next", lambda rt_, n: None)
    rt = mail_rt
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    zone.dnssec = "active"
    rt.store.update("dns", {"write_cap": 50}, actor="operator")  # the whole mail set lands in one run
    go(rt, zone)
    got = sorted((r["data"]["certificate"], r["comment"]) for r in zone.records.values() if r["type"] == "TLSA")
    assert got == [(CUR, tag("tlsa:current")), (NXT, tag("tlsa:next"))]
    assert set(tlsa_keys.live_pins(rt)) == {CUR, NXT}  # the re-list after the write saw both


@pytest.mark.parametrize("failing", ["served key", "cert lookup"])
def test_an_approved_tlsa_delete_is_refused_when_a_lookup_fails(mail_rt, monkeypatch, failing):
    from _dns_helpers import client

    from stackhull.certs import tlsa_keys
    from stackhull.dns import reconcile

    rt = mail_rt
    if failing == "served key":
        def broken(rt_, n):
            raise tlsa_keys.TlsaKeyError("the served key of certificate default (v1) is not readable")

        monkeypatch.setattr(tlsa_keys, "protected_pins", broken)
    else:
        def lookup(rt_, *, strict=False):
            if strict:  # Stalwart is installed here: a failed lookup must not read as "not a consumer"
                raise tlsa_keys.TlsaKeyError("the certificate Stalwart uses could not be looked up (RenderError)")
            return None

        monkeypatch.setattr(tlsa_keys, "mail_cert", lookup)
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    _queue_tlsa_delete(rt, zone, CUR)
    store.set_state(rt.db, "dnssec", "active")
    lines = []
    res = reconcile.apply_pending(rt, ["x1"], client=client(zone), log_line=lines.append)
    assert "t1" in zone.records and (res.applied, res.skipped) == (0, 1)
    assert any("refused" in ln and "kept" in ln for ln in lines)
