"""The pure DNS plan and the guard rails (no call, no database)."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest

from stackhull.dns import guard
from stackhull.dns import facts as F
from stackhull.dns.cloudflare import from_json
from stackhull.dns.desired import DesiredSet
from stackhull.dns.model import MAX_SOURCE, Record, comment_for, parse_comment
from stackhull.dns.plan import RESTAMP_NOTE, REVIEW, build_plan, item_id, mask, restamp_drift

Z = "example.com"
PANEL = f"cs.{Z}"
V4, V4B = "192.0.2.50", "192.0.2.51"
A6 = "2001:db8::10"


def want(type_, name, content, source="panel", owner="cs", ttl=300, **kw):
    return Record(type_, name, content, ttl, owner=owner, source=source, **kw)


def live(i, type_, name, content, source=None, ttl=300, priority=None):
    comment = comment_for(Record(type_, name, content, source=source)) if source else None
    return from_json({"id": i, "type": type_, "name": name, "content": content, "ttl": ttl, "comment": comment,
                      "priority": priority})


def plan(records, lives, unknown=(), v6_only=()):
    return build_plan(DesiredSet(list(records), set(unknown), set(v6_only)), list(lives), zone=Z)


def acts(p):
    return sorted((i.cls, i.action, i.record.type, i.record.content) for i in p.items)


def test_create_when_absent_is_auto():
    p = plan([want("A", PANEL, V4), want("AAAA", PANEL, A6)], [])
    assert acts(p) == [("auto", "create", "A", V4), ("auto", "create", "AAAA", A6)]


def test_one_to_one_content_change_is_one_update_keeping_the_id():
    p = plan([want("A", PANEL, V4B)], [live("r1", "A", PANEL, V4, "panel")])
    [i] = p.items
    assert (i.cls, i.action, i.live_id, i.record.content) == ("auto", "update", "r1", V4B)


def test_matching_record_is_a_no_op():
    assert plan([want("AAAA", PANEL, A6)], [live("r1", "AAAA", PANEL, "2001:0db8::0010", "panel")]).items == []


def test_ttl_only_difference_is_an_update():
    [i] = plan([want("A", PANEL, V4, ttl=600)], [live("r1", "A", PANEL, V4, "panel")]).items
    assert (i.action, i.cls, i.live_id) == ("update", "auto", "r1") and "ttl" in i.reason


def test_comment_only_difference_is_an_update():
    lv = from_json({"id": "r1", "type": "A", "name": PANEL, "content": V4, "ttl": 300,
                    "comment": " managed by Stackhull [panel] "})
    [i] = plan([want("A", PANEL, V4)], [lv]).items
    assert i.action == "update" and "comment" in i.reason


def test_multi_value_group_creates_missing_and_deletes_surplus_in_review():
    mx = [want("MX", Z, "mx1.example.com", "manual:1", "manual", priority=10),
          want("MX", Z, "mx2.example.com", "manual:1", "manual", priority=20)]
    lives = [live("m1", "MX", Z, "mx1.example.com", "manual:1", priority=10),
             live("m3", "MX", Z, "mx3.example.com", "manual:1", priority=30)]
    assert acts(plan(mx, lives)) == [("auto", "create", "MX", "mx2.example.com"),
                                     ("review", "delete", "MX", "mx3.example.com")]


def test_cs_record_no_longer_wanted_is_a_review_delete():
    p = plan([], [live("r9", "A", f"old.{Z}", V4, "app:gone")])
    assert acts(p) == [("review", "delete", "A", V4)] and p.items[0].live_id == "r9"


def test_foreign_same_type_conflict_queues_adopt_and_creates_nothing():
    p = plan([want("A", PANEL, V4)], [live("f1", "A", PANEL, "198.51.100.9")])
    [i] = p.items
    assert (i.cls, i.action, i.live_id, i.record.content) == ("review", "adopt", "f1", V4)
    assert "A" in i.reason and "cs.<zone>" in i.reason and Z not in i.reason.replace("<zone>", "")


def test_srv_matches_on_data_when_cloudflare_returns_its_four_field_content():
    name = f"_sip._tcp.{Z}"
    data = {"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com"}
    w = want("SRV", name, "5 5060 sip.example.com", "manual:4", "manual", priority=10, data=data)
    have = from_json({"id": "s1", "type": "SRV", "name": name, "ttl": 300, "comment": comment_for(w),
                      "content": "10 5 5060 sip.example.com", "data": data})  # fmt: skip
    assert have.record.content == "10 5 5060 sip.example.com"
    assert plan([w], [have]).items == []


def test_a_record_matches_when_only_one_side_has_usable_data():
    content = '0 issue "ca.example.net"'
    data = {"flags": 0, "tag": "issue", "value": "ca.example.net"}
    w = want("CAA", Z, content, "manual:1", "manual", data=data)
    no_data = from_json({"id": "c1", "type": "CAA", "name": Z, "ttl": 300, "content": content,
                         "comment": comment_for(w)})  # fmt: skip
    bad_data = from_json({"id": "c2", "type": "CAA", "name": Z, "ttl": 300, "content": content,
                          "comment": comment_for(w), "data": ["bad"]})  # fmt: skip
    assert no_data.record.data is None and bad_data.record.data == ["bad"]
    assert plan([w], [no_data]).items == []
    assert plan([w], [bad_data]).items == []


def test_an_srv_without_data_does_not_match_its_desired_shape():
    name = f"_sip._tcp.{Z}"
    data = {"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com"}
    w = want("SRV", name, "5 5060 sip.example.com", "manual:4", "manual", priority=10, data=data)
    have = from_json({"id": "s1", "type": "SRV", "name": name, "ttl": 300,
                      "content": "10 5 5060 sip.example.com", "comment": comment_for(w)})  # fmt: skip
    assert have.record.data is None
    assert [i.action for i in plan([w], [have]).items] == ["update"]


def test_an_adopt_of_a_proxied_foreign_record_says_it_keeps_proxying():
    lv = from_json({"id": "f1", "type": "A", "name": PANEL, "content": "198.51.100.9", "ttl": 300,
                    "comment": None, "proxied": True})  # fmt: skip
    [i] = plan([want("A", PANEL, V4)], [lv]).items
    assert (i.action, i.live.record.proxied) == ("adopt", True)
    assert "proxied" in i.reason
    assert i.as_dict()["proxied"] is True


def test_foreign_conflict_rules_per_type():
    for type_, content in (("AAAA", A6), ("MX", "mx.example.com"), ("CAA", '0 issue "ca.example.net"'),
                           ("SRV", "1 1 5060 sip.example.com"), ("TLSA", "3 1 1 abcd")):
        p = plan([want(type_, PANEL, content)], [live("f1", type_, PANEL, "other")])
        assert [i.action for i in p.items] == ["adopt"], type_


def test_cname_exclusivity_both_ways():
    p = plan([want("CNAME", f"www.{Z}", PANEL, "manual:2", "manual")], [live("f1", "TXT", f"www.{Z}", "hello")])
    assert [(i.action, i.live_id) for i in p.items] == [("adopt", "f1")]
    p = plan([want("AAAA", PANEL, A6)], [live("f2", "CNAME", PANEL, "elsewhere.example.net")])
    assert [(i.action, i.cls) for i in p.items] == [("adopt", "review")]


def test_txt_conflicts_only_on_the_same_policy_prefix():
    spf = want("TXT", Z, "v=spf1 mx -all", "manual:3", "manual")
    p = plan([spf], [live("f1", "TXT", Z, "google-site-verification=abc")])
    assert acts(p) == [("auto", "create", "TXT", "v=spf1 mx -all"), ("listed", "foreign", "TXT",
                                                                      "google-site-verification=abc")]
    p = plan([spf], [live("f2", "TXT", Z, '"v=spf1 include:mail.example.net ~all"')])
    assert [i.action for i in p.items] == ["adopt"]
    dmarc = want("TXT", f"_dmarc.{Z}", "v=DMARC1; p=none", "manual:4", "manual")
    assert [i.action for i in plan([dmarc], [live("f3", "TXT", f"_dmarc.{Z}", "v=spf1 -all")]).items] == [
        "create", "foreign"]


def test_unconflicting_foreign_is_only_listed():
    p = plan([want("A", PANEL, V4)], [live("f1", "A", f"other.{Z}", V4B)])
    assert acts(p) == [("auto", "create", "A", V4), ("listed", "foreign", "A", V4B)]


def test_second_desired_value_waits_when_the_only_foreign_is_paired():
    p = plan([want("A", PANEL, V4), want("A", PANEL, V4B)], [live("f1", "A", PANEL, "198.51.100.9")])
    assert sorted((i.action, i.cls) for i in p.items) == [("adopt", "review"), ("blocked", "listed")]


def test_unknown_a_keeps_the_live_a():
    p = plan([want("AAAA", PANEL, A6)], [live("r1", "A", PANEL, V4, "panel"), live("r2", "AAAA", PANEL, A6, "panel")],
             unknown=[PANEL])
    assert p.items == [] and p.kept == 1


def test_a_false_deletes_the_cs_a_in_review():
    p = plan([want("AAAA", PANEL, A6)], [live("r1", "A", PANEL, V4, "panel")], v6_only=[PANEL])
    [i] = [i for i in p.items if i.record.type == "A"]
    assert (i.cls, i.action, i.live_id) == ("review", "delete", "r1") and "v6 only" in i.reason


def test_manual_records_are_cs_managed_by_source():
    p = plan([want("AAAA", f"nas.{Z}", "2001:db8::1", "manual:7", "manual")],
             [live("r1", "AAAA", f"nas.{Z}", "2001:db8::1", "manual:7")])
    assert p.items == []


def test_item_ids_are_stable_across_replans():
    a = plan([want("A", PANEL, V4)], [live("f1", "A", PANEL, "198.51.100.9")])
    b = plan([want("A", PANEL, V4)], [live("f1", "A", PANEL, "198.51.100.9"), live("x", "TXT", Z, "hello")])
    lv = live("f1", "A", PANEL, "198.51.100.9")
    assert a.items[0].id == b.items[0].id == item_id("adopt", want("A", PANEL, V4), lv)
    assert item_id("create", want("A", PANEL, V4)) != item_id("adopt", want("A", PANEL, V4), lv)


def test_an_item_id_never_moves_to_a_changed_live_record():
    a = plan([want("A", PANEL, V4)], [live("f1", "A", PANEL, "198.51.100.9")])
    b = plan([want("A", PANEL, V4)], [live("f1", "A", PANEL, "198.51.100.10")])
    c = plan([want("A", PANEL, V4)], [live("f2", "A", PANEL, "198.51.100.9")])
    assert len({a.items[0].id, b.items[0].id, c.items[0].id}) == 3


def test_a_manual_a_is_not_held_by_an_unknown_cs_proof():
    p = plan([want("A", PANEL, V4B, "manual:3", "manual")], [live("r1", "A", PANEL, V4, "panel")],
             unknown=[PANEL])
    assert acts(p) == [("auto", "create", "A", V4B)] and p.kept == 1  # the unproven StackHull A is only kept
    assert plan([], [live("r1", "A", PANEL, V4, "panel")], unknown=[PANEL]).items == []


def test_every_source_comment_for_writes_parses_back_as_ours():
    longest = "route:" + "x" * (MAX_SOURCE - len("route:"))
    assert parse_comment(comment_for(want("A", PANEL, V4, longest))) == longest
    with pytest.raises(ValueError):
        comment_for(want("A", PANEL, V4, longest + "x"))
    with pytest.raises(ValueError):
        comment_for(want("A", PANEL, V4, "has space"))


def test_mask_never_shows_the_zone():
    assert mask(PANEL, Z) == "cs.<zone>" and mask(Z, Z) == "<zone>" and mask(f"*.{Z}", Z) == "*.<zone>"


# -- guard ---------------------------------------------------------------------------------------------------


def facts(v4=V4, stale=False, v6=A6):
    return F.Facts(F.Fact(v4, stale), ipaddress.IPv6Address(v6) if v6 else None, {})


def dns(mode="auto", cap=20):
    return SimpleNamespace(mode=mode, write_cap=cap)


def classes(p):
    return sorted((i.cls, i.record.type) for i in p.items)


def test_guard_stale_v4_holds_a_and_unknown_v6_holds_aaaa():
    p = plan([want("A", PANEL, V4), want("AAAA", PANEL, A6)], [])
    assert classes(guard.apply(p, settings=dns(), facts=facts(stale=True))) == [("auto", "AAAA"), ("review", "A")]
    assert classes(guard.apply(p, settings=dns(), facts=facts(v6=None))) == [("auto", "A"), ("review", "AAAA")]


def test_guard_write_cap_holds_the_whole_run():
    p = plan([want("A", f"h{n}.{Z}", V4, f"app:h{n}") for n in range(3)], [])
    out = guard.apply(p, settings=dns(cap=2), facts=facts())
    assert {i.cls for i in out.items} == {"review"} and all("over write cap" in i.reason for i in out.items)
    assert {i.cls for i in guard.apply(p, settings=dns(cap=3), facts=facts()).items} == {"auto"}


def test_guard_review_mode_holds_everything():
    p = plan([want("A", PANEL, V4)], [])
    assert [i.cls for i in guard.apply(p, settings=dns("review"), facts=facts()).items] == ["review"]


def test_guard_family_rail_lets_a_prefix_move_through_and_holds_an_odd_one():
    lives = [live(f"r{n}", "AAAA", f"h{n}.{Z}", f"2001:db8:1::{n + 1}", f"manual:{n}") for n in range(3)]
    moved = [want("AAAA", f"h{n}.{Z}", f"2001:db8:2::{n + 1}", f"manual:{n}", "manual") for n in range(3)]
    p = plan(moved, lives)
    out = guard.apply(p, settings=dns(), facts=facts(v6="2001:db8:2::10"))
    assert [i.cls for i in out.items] == ["auto"] * 3
    odd = [want("AAAA", f"h{n}.{Z}", f"2001:db8:1::{n + 50}", f"manual:{n}", "manual") for n in range(3)]
    out = guard.apply(plan(odd, lives), settings=dns(), facts=facts(v6="2001:db8:1::10"))
    assert [i.cls for i in out.items] == ["review"] * 3 and "more than half" in out.items[0].reason


def test_guard_family_rail_explains_a_moves_by_the_fresh_v4():
    lives = [live("r1", "A", PANEL, V4B, "panel")]
    p = plan([want("A", PANEL, V4)], lives)
    assert [i.cls for i in guard.apply(p, settings=dns(), facts=facts()).items] == ["auto"]
    p = plan([want("A", PANEL, "198.51.100.4", "manual:1", "manual")], [live("r1", "A", PANEL, V4B, "manual:1")])
    assert [i.cls for i in guard.apply(p, settings=dns(), facts=facts()).items] == ["review"]


def test_keep_sources_mail_freezes_the_mail_family_but_not_a_lookalike_source():
    fam = [live("m1", "MX", Z, "mx.example.com", "mail"), live("m2", "TXT", f"s._domainkey.{Z}", "v=DKIM1", "mail:dkim:s"),
           live("m3", "SRV", f"_imaps._tcp.{Z}", "0 1 993 mail.example.com", "mail:srv")]
    other = live("x1", "TXT", f"x.{Z}", "hello", "mailbox")
    p = build_plan(DesiredSet([], keep_sources={"mail"}), fam + [other], zone=Z)
    assert [(i.action, i.live_id) for i in p.items] == [("delete", "x1")]
    p2 = build_plan(DesiredSet([], keep_sources={"mail:dkim:"}), [fam[0], fam[1]], zone=Z)
    assert [i.live_id for i in p2.items] == ["m1"]


# an external route taken over by an app (``--take-over-route``), and its undo, re-tag the live records
HOST = f"ccflare.{Z}"


@pytest.mark.parametrize(("old", "new"), [("route:ccflare", "app:better-ccflare"),
                                          ("app:better-ccflare", "route:ccflare")])  # fmt: skip
def test_a_host_moving_between_a_route_and_an_app_is_a_comment_update_in_place(old, new):
    p = plan([want("A", HOST, V4, new), want("AAAA", HOST, A6, new)],
             [live("r4", "A", HOST, V4, old), live("r6", "AAAA", HOST, A6, old)])
    assert sorted((i.cls, i.action, i.live_id, i.record.source) for i in p.items) == [
        ("auto", "update", "r4", new), ("auto", "update", "r6", new)]
    assert all("comment" in i.reason for i in p.items)


def test_a_route_taken_over_with_a_new_address_is_one_update():
    [i] = plan([want("A", HOST, V4B, "app:better-ccflare")], [live("r4", "A", HOST, V4, "route:ccflare")]).items
    assert (i.cls, i.action, i.live_id, i.record.content, i.record.source) == (
        "auto", "update", "r4", V4B, "app:better-ccflare")


def test_a_route_no_one_wants_any_more_is_still_a_delete_in_review():
    [i] = plan([], [live("r4", "A", HOST, V4, "route:ccflare")]).items
    assert (i.cls, i.action, i.live_id) == ("review", "delete", "r4")


def noted(i, type_, name, content, note, ttl=300, **extra):
    return from_json({"id": i, "type": type_, "name": name, "content": content, "ttl": ttl, "comment": note, **extra})


def test_an_exact_copy_under_a_previous_owners_note_is_a_flagged_adopt_still_in_review():
    lv = noted("f1", "A", PANEL, V4, "managed by Formerapp [panel]", proxied=True)
    [i] = plan([want("A", PANEL, V4)], [lv]).items
    assert (i.cls, i.action, i.live_id, i.restamp) == (REVIEW, "adopt", "f1", True)
    assert i.reason.startswith(f"{RESTAMP_NOTE} (Formerapp): ") and "cs.<zone>" in i.reason


@pytest.mark.parametrize("lv", [
    noted("f1", "A", PANEL, "198.51.100.9", "managed by Formerapp [panel]"),  # other content
    noted("f1", "A", PANEL, V4, "managed by Formerapp [panel]", ttl=600),  # other TTL
    noted("f1", "A", PANEL, V4, "managed by Formerapp [app:other]"),  # the note names another source
    noted("f1", "A", PANEL, V4, "hand-made"),  # no owner note at all
    noted("f1", "A", PANEL, V4, None),
])
def test_a_differing_or_unnoted_foreign_record_stays_a_plain_adopt(lv):
    [i] = plan([want("A", PANEL, V4)], [lv]).items
    assert (i.cls, i.action, i.restamp) == (REVIEW, "adopt", False)
    assert RESTAMP_NOTE not in i.reason


def test_a_previous_owner_mx_with_another_priority_is_not_flagged():
    w = want("MX", Z, "mx1.example.com", "manual:1", "manual", priority=10)
    lv = noted("m1", "MX", Z, "mx1.example.com", "managed by Formerapp [manual:1]", priority=20)
    assert restamp_drift(w, lv) is not None
    same_prio = noted("m1", "MX", Z, "mx1.example.com", "managed by Formerapp [manual:1]", priority=10)
    assert restamp_drift(w, same_prio) is None


def test_an_srv_under_a_previous_owners_note_matches_on_its_data():
    name = f"_sip._tcp.{Z}"
    data = {"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.com"}
    w = want("SRV", name, "5 5060 sip.example.com", "manual:4", "manual", priority=10, data=data)
    lv = noted("s1", "SRV", name, "10 5 5060 sip.example.com", "managed by Formerapp [manual:4]", data=data)
    [i] = plan([w], [lv]).items
    assert (i.action, i.restamp) == ("adopt", True)
