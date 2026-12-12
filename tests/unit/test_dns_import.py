"""Zone import / adoption against the in-memory Cloudflare zone (GETs only, nothing written)."""

from __future__ import annotations

import pytest
from _dns_helpers import PANEL, TOKEN, V4, Z, Zone, client, go, proven, setup, tag
from _forward_helpers import A6, widen

from stackhull.dns import importer, reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    return setup(bundled, mode="review")  # import needs review (off makes no Cloudflare call)


def imp(rt, zone, **kw):
    return importer.import_zone(rt, client=client(zone), prober=proven(rt), fetch=lambda url: f"ip={V4}\n", **kw)


def test_import_while_off_refuses_before_any_cloudflare_call(rt):
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    zone = Zone()
    with pytest.raises(reconcile.DnsUnavailable, match="dns is off"):
        imp(rt, zone)
    assert zone.calls == []


def by_name(res):
    return {s["name"]: s for s in res.suggestions}


def test_an_exact_foreign_copy_is_queued_as_an_adopt_and_nothing_is_written(rt):
    zone = Zone()
    zone.add("f1", "A", PANEL, V4)
    zone.add("f2", "AAAA", PANEL, A6)
    res = imp(rt, zone)
    assert zone.writes() == []
    assert res.queued == 2 and sorted(i["record"]["type"] for i in res.adopt) == ["A", "AAAA"]
    assert {p.action for p in store.list_pending(rt.db)} == {"adopt"}
    assert res.suggestions == []  # a desired name is never suggested as a manual row
    assert res.counts == {"owner": {"foreign": 2}, "type": {"A": 1, "AAAA": 1}}


def test_a_foreign_copy_with_other_content_is_not_an_import_adopt(rt):
    zone = Zone()
    zone.add("f1", "A", PANEL, "198.51.100.9")
    res = imp(rt, zone)
    assert res.adopt == [] and res.queued == 0 and store.list_pending(rt.db) == []


def test_apex_in_the_64_plus_the_public_v4_suggests_a_nat_host_row(rt):
    zone = Zone()
    zone.add("a1", "AAAA", Z, "2001:db8::1")
    zone.add("a2", "A", Z, V4)
    res = imp(rt, zone)
    row = by_name(res)["@"]
    assert (row["kind"], row["v6_suffix"], row["v4_mode"], row["v4_fixed"], row["note"]) == ("host", "::1", "nat",
                                                                                              None, None)  # fmt: skip
    assert sorted(row["live_ids"]) == ["a1", "a2"] and zone.writes() == []
    assert importer.suggestions(rt) == res.suggestions  # stored in dns_state


def test_an_aaaa_outside_the_64_gets_no_suffix_and_a_note(rt):
    zone = Zone()
    zone.add("o1", "AAAA", f"nas.{Z}", "2001:db8:1::5")
    zone.add("o2", "A", f"nas.{Z}", "198.51.100.7")
    zone.add("o3", "AAAA", f"far.{Z}", "2001:db8:2::5")  # alone: no valid host row at all
    res = imp(rt, zone)
    nas = by_name(res)["nas"]
    assert (nas["v6_suffix"], nas["v4_mode"], nas["v4_fixed"]) == (None, "fixed", "198.51.100.7")
    assert nas["note"] == importer.OUTSIDE_64
    assert "far" not in by_name(res)
    assert any(n.startswith("far host: listed only") and importer.OUTSIDE_64 in n for n in res.notes)


def test_value_kinds_srv_and_caa_come_from_data_and_ids_are_stable(rt):
    zone = Zone()
    zone.add("t1", "TXT", Z, "google-site-verification=abc")
    zone.add("m1", "MX", Z, f"mail.{Z}", priority=10)
    zone.add("s1", "SRV", f"_sip._tcp.{Z}", f"5 5060 sip.{Z}",
             data={"priority": 20, "weight": 5, "port": 5060, "target": f"sip.{Z}"})  # fmt: skip
    zone.add("c1", "CAA", Z, '0 issue "letsencrypt.org"', data={"flags": 0, "tag": "issue", "value": "letsencrypt.org"})
    zone.add("w1", "CNAME", f"*.{Z}", PANEL)  # a wildcard is not a manual-row name: listed only
    zone.add("l1", "TLSA", f"_25._tcp.mail.{Z}", "3 1 1 ab")  # TLSA: listed, never suggested
    res = imp(rt, zone)
    got = {(s["name"], s["kind"]): (s["value"], s["priority"]) for s in res.suggestions}
    assert got == {("@", "txt"): ("google-site-verification=abc", None), ("@", "mx"): (f"mail.{Z}", 10),
                   ("_sip._tcp", "srv"): (f"5 5060 sip.{Z}", 20), ("@", "caa"): ('0 issue "letsencrypt.org"', None)}  # fmt: skip
    assert any(n.startswith("* cname: listed only") for n in res.notes)
    assert {r["type"] for r in res.records} >= {"TLSA", "CNAME"} and len(res.records) == 6
    again = imp(rt, zone)
    assert [s["id"] for s in again.suggestions] == [s["id"] for s in res.suggestions]
    assert zone.writes() == []


def test_accept_makes_manual_rows_and_the_next_run_adopts_in_review_never_auto(rt):
    zone = Zone()
    zone.add("p1", "A", PANEL, V4, tag("panel"))
    zone.add("p2", "AAAA", PANEL, A6, tag("panel"))
    zone.add("a1", "AAAA", Z, "2001:db8::1")
    zone.add("a2", "A", Z, V4)
    zone.add("t1", "TXT", Z, "v=spf1 -all")
    res = imp(rt, zone)
    ids = [s["id"] for s in res.suggestions]
    made = importer.accept_suggestions(rt, [*ids, "no-such-id"])
    assert sorted((m.name, m.kind) for m in made) == [("@", "host"), ("@", "txt")]
    assert importer.suggestions(rt) == []
    rt.store.update("dns", {"mode": "auto"}, actor="operator")
    run = go(rt, zone)
    assert zone.writes() == [] and run.applied == 0  # adopts are review items even in auto
    pend = store.list_pending(rt.db)
    assert sorted(p.action for p in pend) == ["adopt", "adopt", "adopt"]
    assert sorted(p.live_id for p in pend) == ["a1", "a2", "t1"]


def test_import_needs_a_token_and_a_domain_and_writes_nothing(rt):
    with pytest.raises(reconcile.DnsUnavailable, match="no token"):
        importer.import_zone(rt)
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    rt.store.update("edge", {"domain": None}, actor="operator")
    with pytest.raises(reconcile.DnsUnavailable, match="no domain"):
        importer.import_zone(rt)


def test_import_logs_counts_only(rt, caplog):
    zone = Zone()
    zone.add("a1", "AAAA", Z, "2001:db8::1")
    zone.add("a2", "A", Z, V4)
    with caplog.at_level("DEBUG"):
        imp(rt, zone)
    for secret in (TOKEN, Z, V4, "2001:db8"):
        assert secret not in caplog.text, secret
    state = store.get_state(rt.db, reconcile.LAST_RUN) or ""
    assert V4 not in state
