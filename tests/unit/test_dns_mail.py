"""The mail record set, the DKIM read and its keep marker in the plan.

Only documentation addresses (192.0.2.0/24, 2001:db8::/32), example.com and synthetic DKIM values.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json

import pytest
from _dns_helpers import Zone, client, setup, tag
from _forward_helpers import A6, Host, bind, widen, with_domain
from _panel_helpers import install

from stackhull.dns import desired, mail, reconcile, store
from stackhull.dns import facts as F
from stackhull.dns.cloudflare import TOKEN_SECRET, from_json
from stackhull.dns.model import Record, comment_for
from stackhull.dns.plan import LISTED, REVIEW, build_plan, record_dict
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import HookResult
from stackhull.links import mail_policy

V4, Z = "192.0.2.50", "example.com"
MX = f"mail.{Z}"
OK = {(443, "tcp"): "ok", (25, "tcp"): "ok", (465, "tcp"): "ok", (993, "tcp"): "ok"}
K1 = "v=DKIM1; k=rsa; h=sha256; p=c3ludGhldGljLWtleS1vbmU"
K2 = "v=DKIM1; k=ed25519; h=sha256; p=c3ludGhldGljLWtleS10d28"
POLICY = f"version: STSv1\nmode: testing\nmx: {MX}\nmax_age: 604800\n"  # testing is the default mode
STS_ID = hashlib.sha256(POLICY.encode()).hexdigest()[:16]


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
    return bundled


@pytest.fixture
def mail_rt(rt):
    install(rt, "stalwart", exposure="domain")
    return rt


def facts(v4=V4, v6=A6, nat4=None):
    return F.Facts(F.Fact(v4, False), ipaddress.IPv6Address(v6) if v6 else None, OK if nat4 is None else nat4)


def ok(*pairs):
    return mail.DkimRead("ok", list(pairs))


def mail_set(res):
    return sorted((r.type, r.name, r.content, r.source, r.priority) for r in res.records if r.source.startswith("mail"))


def expected(report=f"postmaster@{Z}", dkim=(("s1", K1),)):
    out = [
        ("MX", Z, MX, "mail", 10),
        ("TXT", Z, "v=spf1 mx -all", "mail", None),
        ("TXT", MX, "v=spf1 a -all", "mail", None),
        ("TXT", f"_dmarc.{Z}", f"v=DMARC1; p=reject; rua=mailto:{report}; adkim=s; aspf=s", "mail", None),
        ("TXT", f"_smtp._tls.{Z}", f"v=TLSRPTv1; rua=mailto:{report}", "mail", None),
        ("TXT", f"_mta-sts.{Z}", f"v=STSv1; id={STS_ID}", "mail", None),
        ("SRV", f"_submissions._tcp.{Z}", f"1 465 {MX}", "mail:srv", 0),
        ("SRV", f"_imaps._tcp.{Z}", f"1 993 {MX}", "mail:srv", 0),
        ("SRV", f"_jmap._tcp.{Z}", f"1 443 {MX}", "mail:srv", 0),
        *(("CNAME", f"{a}.{Z}", MX, "mail:cname", None) for a in ("autoconfig", "autodiscover", "mta-sts")),
        *(("TXT", f"{s}._domainkey.{Z}", v, f"mail:dkim:{s}", None) for s, v in dkim),
    ]
    return sorted(out)


def live(i, r, owner_source=None):
    src = owner_source or r.source
    return from_json({"id": i, "type": r.type, "name": r.name, "content": r.content, "ttl": r.ttl,
                      "priority": r.priority, "data": r.data, "comment": comment_for(Record(r.type, r.name, r.content,
                                                                                            source=src))})  # fmt: skip


def test_the_full_mail_set_for_a_zone(mail_rt):
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    assert mail_set(res) == expected()
    srv = next(r for r in res.records if r.name == f"_imaps._tcp.{Z}")
    assert srv.data == {"priority": 0, "weight": 1, "port": 993, "target": MX}
    assert not res.keep_sources
    assert sorted((r.type, r.content) for r in res.records if r.name == MX and r.type in ("A", "AAAA")) == [
        ("A", V4), ("AAAA", A6)]  # the mail host's own address is still owned by the DNS records


def test_generation_one_adds_the_autodiscover_srv_and_generation_zero_does_not(mail_rt):
    from stackhull.apps.generations import set_generation

    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    assert mail_set(res) == expected()  # generation 0: the golden set is unchanged
    set_generation(mail_rt.db, "stalwart", 1)
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    want = sorted([*expected(), ("SRV", f"_autodiscover._tcp.{Z}", f"1 443 {MX}", "mail:srv", 0)])
    assert mail_set(res) == want
    srv = next(r for r in res.records if r.name == f"_autodiscover._tcp.{Z}")
    assert srv.data == {"priority": 0, "weight": 1, "port": 443, "target": MX}


def test_the_report_address_comes_from_settings(mail_rt):
    mail_rt.store.update("dns", {"report_address": f"reports@{Z}"}, actor="operator")
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    assert mail_set(res) == expected(report=f"reports@{Z}")


def test_the_mta_sts_id_changes_with_the_policy(mail_rt):
    before = mail.mta_sts_id(Z)
    assert before == STS_ID and mail_policy.mta_sts_policy(Z) == POLICY
    enforce = mail.mta_sts_id(Z, "enforce")
    assert enforce != before and "mode: enforce" in mail_policy.mta_sts_policy(Z, "enforce")
    assert mail_policy.mta_sts_keys(Z, "enforce")["session.mta-sts.mode"] == "enforce"  # what the hook writes
    assert mail_policy.mta_sts_keys(Z, "bogus")["session.mta-sts.mode"] == "testing"
    assert mail.mta_sts_id(f"other.{Z}") != before
    mail_rt.store.update("dns", {"mta_sts_mode": "enforce"}, actor="operator")
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    assert by_name(res, f"_mta-sts.{Z}") == [f"v=STSv1; id={enforce}"]  # a mode change rolls the id


def by_name(res, name):
    return [r.content for r in res.records if r.name == name]


def test_no_mail_set_without_an_address_for_mail_and_the_live_set_is_kept(mail_rt):
    res = desired.desired_records(mail_rt, facts(v6=None, nat4={**OK, (25, "tcp"): "unknown"}), ok(("s1", K1)))
    assert mail_set(res) == [] and "mail" in res.keep_sources
    assert any("no address" in n for n in res.notes)
    full = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    lives = [live(f"m{i}", r) for i, r in enumerate(r for r in full.records if r.source.startswith("mail"))]
    p = build_plan(res, lives, zone=Z)
    assert not [i for i in p.items if i.record.source.startswith("mail")]  # nothing deleted, nothing listed


def test_a_bad_report_address_falls_back_with_a_note(mail_rt):
    mail_rt.store.update("dns", {"report_address": f"a,b@{Z}"}, actor="operator")
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1)))
    assert mail_set(res) == expected()
    assert any("report address" in n for n in res.notes)


@pytest.mark.parametrize("content", ["; x", "", "   "])
def test_txt_tag_never_raises(content):
    assert desired._txt_tag(content) == ""


def test_a_long_chunked_dkim_is_idempotent(mail_rt):
    long_key = "v=DKIM1; k=rsa; h=sha256; p=" + "QUJD" * 100  # about 430 chars, synthetic
    res = desired.desired_records(mail_rt, facts(), ok(("s1", long_key)))
    chunks = " ".join(f'"{long_key[i:i + 255]}"' for i in range(0, len(long_key), 255))  # as Cloudflare returns it
    lv = from_json({"id": "d1", "type": "TXT", "name": f"s1._domainkey.{Z}", "content": chunks, "ttl": 300,
                    "comment": tag("mail:dkim:s1")})  # fmt: skip
    assert chunks.count('" "') == 1 and all(len(c) <= 255 for c in chunks.strip('"').split('" "'))
    p = build_plan(res, [lv], zone=Z)
    assert not [i for i in p.items if i.record.source == "mail:dkim:s1"]

def test_no_mail_set_without_stalwart(rt):
    res = desired.desired_records(rt, facts(), ok(("s1", K1)))
    assert mail_set(res) == [] and not res.keep_sources


def test_every_comment_fits_the_limit(mail_rt):
    long_sel = "s" * (mail.MAX_SOURCE - len(mail.DKIM_SOURCE))
    res = desired.desired_records(mail_rt, facts(), ok(("s1", K1), (long_sel, K2)))
    assert res.records and all(len(comment_for(r)) <= 100 for r in res.records)


def test_dkim_unknown_keeps_the_live_dkim(mail_rt):
    res = desired.desired_records(mail_rt, facts(), None)
    assert res.keep_sources == {"mail:dkim:"} and not [r for r in res.records if r.source.startswith("mail:dkim:")]
    assert mail_set(res) == expected(dkim=())
    rec = Record("TXT", f"s1._domainkey.{Z}", K1, source="mail:dkim:s1")
    p = build_plan(res, [live("d1", rec)], zone=Z)
    assert not [i for i in p.items if i.record.source.startswith("mail:dkim:")]
    p = build_plan(desired.desired_records(mail_rt, facts(), mail.unknown("http 500")), [], zone=Z)
    assert not [i for i in p.items if i.record.source.startswith("mail:dkim:")]


def test_dkim_ok_creates_the_txt(mail_rt):
    p = build_plan(desired.desired_records(mail_rt, facts(), ok(("s1", K1))), [], zone=Z)
    dk = [(i.cls, i.action, i.record.name) for i in p.items if i.record.source.startswith("mail:dkim:")]
    assert dk == [("auto", "create", f"s1._domainkey.{Z}")]


def test_a_vanished_selector_is_listed_never_reviewed(mail_rt):
    old = Record("TXT", f"s1._domainkey.{Z}", K1, source="mail:dkim:s1")
    kept = Record("TXT", f"s2._domainkey.{Z}", K2, source="mail:dkim:s2")
    res = desired.desired_records(mail_rt, facts(), ok(("s2", K2)))
    p = build_plan(res, [live("d1", old), live("d2", kept)], zone=Z)
    dk = [(i.cls, i.action, i.record.name, i.reason) for i in p.items if i.record.source.startswith("mail:dkim:")]
    gone = "DKIM selector s1.<zone> is no longer served by Stalwart; remove it by hand after confirming"
    assert dk == [(LISTED, "delete", f"s1._domainkey.{Z}", gone)]  # listed only, never queued for review
    assert not [i for i in p.items if i.cls == REVIEW and i.record.source.startswith("mail:dkim:")]


def test_a_queued_dkim_delete_is_refused_at_apply(bundled):
    rt = setup(bundled)
    rt.secrets.set(TOKEN_SECRET, "synthetic-token-0123456789", kind="token")
    zone = Zone()
    zone.add("d1", "TXT", f"s1._domainkey.{Z}", K1, tag("mail:dkim:s1"))
    rec = Record("TXT", f"s1._domainkey.{Z}", K1, source="mail:dkim:s1")
    lv = from_json(dict(zone.records["d1"]))
    body = {"item": "x1", "record": record_dict(rec), "live": reconcile._live_dict(lv)}
    assert store.queue_pending(rt.db, action="delete", record_json=json.dumps(body), reason="old", live_id="d1")
    lines = []
    res = reconcile.apply_pending(rt, ["x1"], client=client(zone), log_line=lines.append)
    assert (res.applied, res.skipped) == (0, 1) and "d1" in zone.records and not zone.writes()
    assert any("refused" in ln and "remove it by hand" in ln for ln in lines)


def test_parse_dkim_takes_only_the_zone_domainkey_txt():
    data = [
        {"type": "MX", "name": f"{Z}.", "content": f"10 {MX}."},
        {"type": "TXT", "name": f"s1._domainkey.{Z}.", "content": K1},
        {"type": "TXT", "name": f"s9._domainkey.other.{Z}.", "content": K2},
        {"type": "TXT", "name": f"_dmarc.{Z}.", "content": "v=DMARC1; p=reject"},
    ]
    assert mail.parse_dkim(data, f"other.{Z}") == ok(("s9", K2))
    assert mail.parse_dkim(data, Z) == ok(("s1", K1))


@pytest.mark.parametrize("data", [
    None, {"data": []}, [], ["x"], [{"type": "TXT", "name": 1, "content": K1}],
    [{"type": "TXT", "name": f"s1._domainkey.{Z}.", "content": "not a key"}],
    [{"type": "TXT", "name": f"bad sel._domainkey.{Z}.", "content": K1}],
    [{"type": "TXT", "name": f"s1._domainkey.{Z}.", "content": K1 + '"'}],
])  # fmt: skip
def test_parse_dkim_is_unknown_on_anything_odd(data):
    assert mail.parse_dkim(data, Z).status == "unknown"


def test_read_dkim_goes_through_the_hook(mail_rt, monkeypatch):
    seen = []

    def fake(jctx, app, phase, *args, **kw):
        seen.append((app, phase, args))
        return HookResult(True, "ok", value={"data": [{"type": "TXT", "name": f"s1._domainkey.{Z}.", "content": K1}]})

    monkeypatch.setattr(hookctx, "run_phase", fake)
    assert mail.read_dkim(mail_rt) == ok(("s1", K1)) and seen == [("stalwart", "dkim_records", (Z,))]
    assert desired.read_dkim(mail_rt) == ok(("s1", K1))
    monkeypatch.setattr(hookctx, "run_phase", lambda *a, **kw: HookResult(True, "ok", value={"reason": "http 401"}))
    assert mail.read_dkim(mail_rt) == mail.unknown("http 401")
    monkeypatch.setattr(hookctx, "run_phase", lambda *a, **kw: HookResult(False, "failed", "boom"))
    assert mail.read_dkim(mail_rt).status == "unknown"


def test_read_dkim_without_stalwart_is_unknown_and_makes_no_call(rt, monkeypatch):
    monkeypatch.setattr(hookctx, "run_phase", lambda *a, **kw: pytest.fail("no hook call"))
    assert mail.read_dkim(rt) == mail.unknown("not installed")
    assert desired.read_dkim(rt) is None


def test_one_alias_list():
    assert desired.MAIL_ALIASES is mail.MAIL_ALIASES


# -- generation 1 reads the domain zone file ------------------------------------------------------------


def zone_file(*lines):
    return "\n".join([f"{Z}. 3600 IN MX 10 mail.{Z}.", "; a comment", *lines, ""])


def test_zonefile_two_selectors():
    text = zone_file(f's1._domainkey.{Z}. 3600 IN TXT "{K1}"', f's2._domainkey.{Z}. 3600 IN TXT "{K2}"')
    assert mail.parse_dkim_zonefile(text, Z) == ok(("s1", K1), ("s2", K2))


def test_zonefile_joins_split_strings_and_takes_a_ttl_less_line():
    half = len(K1) // 2
    text = zone_file(f's1._domainkey.{Z}. IN TXT "{K1[:half]}" "{K1[half:]}"', f"s2._domainkey.{Z}. TXT {K2}")
    assert mail.parse_dkim_zonefile(text, Z) == ok(("s1", K1), ("s2", K2))


def test_zonefile_without_a_selector_is_unknown():
    assert mail.parse_dkim_zonefile(zone_file(), Z) == mail.unknown("no dkim key for the zone")
    assert mail.parse_dkim_zonefile("", Z).status == "unknown"
    other = zone_file(f's9._domainkey.other.example.org. 3600 IN TXT "{K1}"')
    assert mail.parse_dkim_zonefile(other, Z).status == "unknown"


def test_zonefile_reads_a_parenthesised_multi_line_record():
    # the shape a 1.x zone file uses for a long RSA key: the value wrapped in ( ... ) over several lines
    long = "v=DKIM1; k=rsa; h=sha256; p=" + "A" * 200
    text = zone_file(
        f'202405e._domainkey.{Z}. IN TXT "{K2}"',
        f"202405r._domainkey.{Z}. IN TXT (",
        '  "v=DKIM1; k=rsa; h=sha256; "',
        f'  "p={"A" * 200}" )',
    )
    assert mail.parse_dkim_zonefile(text, Z) == ok(("202405e", K2), ("202405r", long))


def test_zonefile_record_left_open_is_unknown():
    text = zone_file(f'202405r._domainkey.{Z}. IN TXT (', f'  "{K1}"')
    assert mail.parse_dkim_zonefile(text, Z) == mail.unknown("unterminated record")


def test_zonefile_parentheses_inside_a_value_do_not_merge_records():
    # an unmatched '(' between the quotes of one value must not decide where the next record starts
    text = zone_file(
        f'_dmarc.{Z}. IN TXT "v=DMARC1; p=none (relaxed"',
        f's1._domainkey.{Z}. IN TXT "{K1}"',
    )
    assert mail.parse_dkim_zonefile(text, Z) == ok(("s1", K1))


def test_zonefile_comment_inside_a_wrapped_record_keeps_the_key_whole():
    # a ')' in a comment line inside the parentheses must not close the record early
    text = zone_file(
        f"202405r._domainkey.{Z}. IN TXT (",
        '  "v=DKIM1; k=rsa; h=sha256; "  ; note: ) is written here, in a comment only',
        f'  "p={"A" * 60}"',
        ")",
    )
    assert mail.parse_dkim_zonefile(text, Z) == ok(("202405r", "v=DKIM1; k=rsa; h=sha256; p=" + "A" * 60))


def test_zonefile_comment_glued_to_a_closing_quote_keeps_the_key_whole():
    # a ';' right after a closing quote starts a comment too, so the ')' inside it never closes the record
    text = zone_file(
        f"202405r._domainkey.{Z}. IN TXT (",
        '  "v=DKIM1; k=rsa; h=sha256; "; note ) here',
        f'  "p={"A" * 40}"',
        ")",
    )
    assert mail.parse_dkim_zonefile(text, Z) == ok(("202405r", "v=DKIM1; k=rsa; h=sha256; p=" + "A" * 40))


def test_zonefile_reads_a_record_whose_parenthesis_opens_on_the_next_line():
    text = zone_file(
        f"202405r._domainkey.{Z}. IN TXT",
        "(",
        f'  "{K1}"',
        ")",
    )
    assert mail.parse_dkim_zonefile(text, Z) == ok(("202405r", K1))


@pytest.mark.parametrize("line", [
    f"s1._domainkey.{Z}. 3600 IN A 192.0.2.1",
    f"s1._domainkey.{Z}.",
    f's1._domainkey.{Z}. 3600 IN TXT "not a key"',
    f's1._domainkey.{Z}. 3600 IN TXT "{K1}"\n s1._domainkey.{Z}. 3600 IN TXT "{K1}"',
])  # fmt: skip
def test_zonefile_malformed_dkim_line_is_unknown(line):
    assert mail.parse_dkim_zonefile(zone_file(line), Z).status == "unknown"


def test_zonefile_non_text_is_unknown():
    assert mail.parse_dkim_zonefile(None, Z) == mail.unknown("unexpected shape")


def test_read_dkim_picks_the_reader_by_generation(mail_rt, monkeypatch):
    from stackhull.apps.generations import set_generation

    text = zone_file(f's1._domainkey.{Z}. 3600 IN TXT "{K1}"')
    rest = {"data": [{"type": "TXT", "name": f"s1._domainkey.{Z}.", "content": K1}]}
    reply = {}
    monkeypatch.setattr(hookctx, "run_phase", lambda *a, **kw: HookResult(True, "ok", value=reply["v"]))
    reply["v"] = rest
    assert mail.read_dkim(mail_rt) == ok(("s1", K1))  # generation 0: the REST records
    reply["v"] = {"zone_file": text}
    assert mail.read_dkim(mail_rt).status == "unknown"  # a generation-0 host never reads a zone file
    set_generation(mail_rt.db, "stalwart", 1)
    assert mail.read_dkim(mail_rt) == ok(("s1", K1))
    reply["v"] = rest
    assert mail.read_dkim(mail_rt).status == "unknown"
    reply["v"] = {"reason": "http 401"}
    assert mail.read_dkim(mail_rt) == mail.unknown("http 401")


def test_mta_sts_jmap_mirrors_the_toml_keys():
    for mode in ("testing", "enforce", None, "bogus"):
        keys, fields = mail_policy.mta_sts_keys(Z, mode), mail_policy.mta_sts_jmap(Z, mode)
        assert fields == {"mode": keys["session.mta-sts.mode"], "mxHosts": keys["session.mta-sts.mx"],
                          "maxAge": 7 * 86400 * 1000}  # fmt: skip
