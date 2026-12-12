"""Restoring a DNS backup puts the StackHull-tagged records back and never touches a foreign one."""

from __future__ import annotations

import json

import pytest
from _dns_helpers import PANEL, V4, Z, Zone, client, setup, tag
from _forward_helpers import A6, widen

from stackhull.dns import reconcile, restore, store
from stackhull.dns.cloudflare import LiveRecord, from_json
from stackhull.dns.model import Record


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    return setup(bundled, mode="auto")


def snapshot(rt, zone):
    """A backup of the zone as it is now (the same payload a reconcile takes)."""
    return reconcile._backup(rt, client(zone).list_records("z1"), reason="pre-apply")


def base():
    zone = Zone()
    zone.add("c1", "A", PANEL, V4, tag("panel"))
    zone.add("c2", "AAAA", PANEL, A6, tag("panel"))
    zone.add("f1", "TXT", Z, "google-site-verification=abc")
    return zone


def actions(rt):
    return [r["action"] for r in rt.db.connection().execute("SELECT action FROM activity WHERE action LIKE 'dns.%'")]


def test_restore_recreates_resets_and_deletes_cs_records_after_a_pre_restore_backup(rt):
    zone = base()
    bid = snapshot(rt, zone)
    zone.records.pop("c1")  # gone: re-created
    zone.records["c2"]["content"] = "2001:db8::99"  # edited: reset
    zone.add("c3", "A", f"old.{Z}", V4, tag("app:gone"))  # not in the backup: deleted
    zone.records["f1"]["content"] = "google-site-verification=new"  # foreign: untouched
    zone.add("f2", "A", f"nas.{Z}", "198.51.100.7")  # foreign, new: untouched
    seen = []
    zone.on_write = lambda: seen.append([b.reason for b in store.list_backups(rt.db)])
    res = restore.restore(rt, bid, client=client(zone))
    assert (res.status, res.applied, res.failed, res.skipped) == ("ok", 3, 0, 0)
    assert seen[0][0] == "pre-restore" and res.backup_id == store.list_backups(rt.db)[0].id
    assert [m for m, _, _ in zone.writes()] == ["DELETE", "PATCH", "POST"]
    assert "c3" not in zone.records and zone.records["c2"]["content"] == A6
    made = [r for r in zone.records.values() if r["id"].startswith("n")]
    assert [(r["type"], r["name"], r["content"], r["comment"]) for r in made] == [("A", PANEL, V4, tag("panel"))]
    assert zone.records["f1"]["content"] == "google-site-verification=new" and "f2" in zone.records
    assert all(not path.endswith(("/f1", "/f2")) for _, path, _ in zone.writes())
    assert actions(rt)[-1] == restore.RESTORED


def test_a_restore_keeps_the_last_plans_counts(rt):
    store.set_state(rt.db, reconcile.ZONE_ID, "z1")
    store.set_state(rt.db, reconcile.ZONE_KEY, reconcile._zone_key(Z))
    store.set_state(rt.db, reconcile.LAST_PLAN, json.dumps({"class": {"review": 3}, "type": {}, "kept": 0}))
    zone = base()
    bid = snapshot(rt, zone)
    zone.records.pop("c1")
    res = restore.restore(rt, bid, client=client(zone))
    last = json.loads(store.get_state(rt.db, reconcile.LAST_RUN))
    assert res.applied == 1 and last["plan"]["class"]["review"] == 3


def test_a_foreign_record_where_a_backup_record_was_is_skipped(rt):
    zone = base()
    zone.add("c4", "CNAME", f"www.{Z}", PANEL, tag("manual:www"))
    bid = snapshot(rt, zone)
    zone.records.pop("c4")
    zone.add("f3", "A", f"www.{Z}", "198.51.100.8")  # someone else's record took the name
    res = restore.restore(rt, bid, client=client(zone))
    assert (res.status, res.applied, res.skipped) == ("ok", 0, 1)
    assert zone.writes() == [] and zone.records["f3"]["content"] == "198.51.100.8"


def test_an_identical_zone_restores_nothing_and_takes_no_backup(rt):
    zone = base()
    bid = snapshot(rt, zone)
    res = restore.restore(rt, bid, client=client(zone))
    assert (res.status, res.applied, res.backup_id) == ("ok", 0, None)
    assert zone.writes() == [] and len(store.list_backups(rt.db)) == 1


def test_over_the_write_cap_is_refused_unless_forced(rt):
    rt.store.update("dns", {"write_cap": 1}, actor="operator")
    zone = base()
    bid = snapshot(rt, zone)
    zone.records.pop("c1")
    zone.records.pop("c2")
    res = restore.restore(rt, bid, client=client(zone))
    assert res.status == "refused" and "over the write cap of 1" in res.reason and "force" in res.reason
    assert zone.writes() == [] and len(store.list_backups(rt.db)) == 1  # no pre-restore backup either
    res = restore.restore(rt, bid, client=client(zone), force=True)
    assert (res.status, res.applied) == ("ok", 2) and len(store.list_backups(rt.db)) == 2


def test_missing_backup_off_mode_and_a_busy_lock(rt, monkeypatch):
    zone = base()
    assert restore.restore(rt, 999, client=client(zone)).reason == "no such backup"
    bid = snapshot(rt, zone)
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    zone.calls.clear()
    res = restore.restore(rt, bid, client=client(zone))
    assert (res.status, res.reason) == ("skipped", "dns is off") and zone.calls == []
    rt.store.update("dns", {"mode": "review"}, actor="operator")
    monkeypatch.setattr(reconcile, "LOCK_WAIT_S", 0.01)
    assert reconcile._LOCK.acquire(timeout=1)
    try:
        res = restore.restore(rt, bid, client=client(zone))
    finally:
        reconcile._LOCK.release()
    assert res.status == "skipped" and "in progress" in res.reason


def test_one_failed_write_does_not_stop_the_rest(rt):
    zone = base()
    zone.add("c5", "A", f"app.{Z}", V4, tag("app:web"))
    bid = snapshot(rt, zone)
    zone.records.pop("c1")
    zone.records.pop("c5")
    zone.fail.add(("POST", PANEL))
    res = restore.restore(rt, bid, client=client(zone))
    assert (res.status, res.applied, res.failed) == ("partial", 1, 1)
    assert any(r["name"] == f"app.{Z}" for r in zone.records.values())


def test_plan_restore_matches_a_recreated_record_by_identity_not_by_id():
    zone = base()
    live = client(zone).list_records("z1")
    payload = [reconcile._live_dict(lv) for lv in live]
    zone.records["n9"] = {**zone.records.pop("c1"), "id": "n9"}  # deleted and re-created by hand
    writes, skipped = restore.plan_restore(payload, client(zone).list_records("z1"), Z)
    assert writes == [] and skipped == []


def test_a_restore_keeps_dkim_and_the_tlsa_pins_an_approval_could_not_delete(rt):
    # a restore applies the apply path's delete refusals; refused deletes are skipped, with a reason
    zone = base()
    bid = snapshot(rt, zone)
    zone.add("d1", "TXT", f"s1._domainkey.{Z}", "v=DKIM1; k=rsa; p=c3ludGhldGlj", tag("mail:dkim:s1"))
    hexd = "dd" * 32
    zone.add("t1", "TLSA", f"_25._tcp.mail.{Z}", f"3 1 1 {hexd}", tag("tlsa:current"),
             data={"usage": 3, "selector": 1, "matching_type": 1, "certificate": hexd})  # fmt: skip
    zone.add("c3", "A", f"old.{Z}", V4, tag("app:gone"))
    lines = []
    res = restore.restore(rt, bid, client=client(zone), log_line=lines.append)  # DNSSEC status unknown
    assert (res.status, res.applied, res.skipped) == ("ok", 1, 2)
    assert "d1" in zone.records and "t1" in zone.records and "c3" not in zone.records
    assert any("delete refused" in ln and "DNSSEC status is unknown" in ln for ln in lines)
    assert sum("delete refused" in ln for ln in lines) == 2
    store.set_state(rt.db, "dnssec", "disabled")  # TLSA off: deleting every pin together is honoured
    res = restore.restore(rt, bid, client=client(zone), log_line=lines.append)
    assert (res.applied, res.skipped) == (1, 1) and "t1" not in zone.records and "d1" in zone.records


def _pin(zone, rid, hexd, source="tlsa:current"):
    zone.add(rid, "TLSA", f"_25._tcp.mail.{Z}", f"3 1 1 {hexd}", tag(source),
             data={"usage": 3, "selector": 1, "matching_type": 1, "certificate": hexd})  # fmt: skip


def test_a_pre_rollover_backup_never_patches_its_old_pin_over_the_live_one(rt):
    # TLSA sources are always tlsa:current/next, so an identity match would PATCH ``aa`` over ``bb``
    zone = base()
    _pin(zone, "t1", "aa" * 32)
    bid = snapshot(rt, zone)
    zone.records.pop("t1")
    _pin(zone, "t2", "bb" * 32)  # the rollover replaced the pin (a new id) ...
    payload = json.loads(store.get_backup(rt.db, bid).payload)
    writes, _ = restore.plan_restore(payload, client(zone).list_records("z1"), Z)
    assert [a for a, r, _ in writes if r.type == "TLSA"] == ["delete", "create"]  # ... never an update
    lines = []
    res = restore.restore(rt, bid, client=client(zone), log_line=lines.append)  # DNSSEC status unknown
    assert all(m != "PATCH" for m, _, _ in zone.writes()) and res.skipped == 1
    assert zone.records["t2"]["data"]["certificate"] == "bb" * 32  # the live pin stands
    assert any("delete refused" in ln and "DNSSEC status is unknown" in ln for ln in lines)


def test_a_rolled_pin_under_the_same_id_is_not_patched_either(rt):
    zone = base()
    _pin(zone, "t1", "aa" * 32)
    bid = snapshot(rt, zone)
    zone.records.pop("t1")
    _pin(zone, "t1", "bb" * 32)  # Cloudflare kept the id
    res = restore.restore(rt, bid, client=client(zone))
    assert all(m != "PATCH" for m, _, _ in zone.writes()) and res.skipped == 1
    assert zone.records["t1"]["data"]["certificate"] == "bb" * 32


@pytest.mark.parametrize("owner", ["cs", "hull"])
def test_a_backup_row_with_either_owner_value_is_restored(owner):
    live = [from_json({"id": "c1", "type": "A", "name": PANEL, "content": V4, "ttl": 300,
                       "comment": "managed by StackHull [panel]"})]
    row = {"id": "c9", "type": "A", "name": PANEL, "content": "192.0.2.77", "ttl": 300, "priority": None,
           "data": None, "source": "panel", "owner": owner}
    writes, skipped = restore.plan_restore([row], live, Z)
    assert [(w[0], w[1].content, w[2]) for w in writes] == [("update", "192.0.2.77", "c1")] and skipped == []


def test_a_backup_row_of_another_owner_is_not_restored_and_a_foreign_live_record_is_kept():
    live = [from_json({"id": "f1", "type": "A", "name": PANEL, "content": V4, "ttl": 300, "comment": "managed by Other [panel]"})]
    row = {"id": "c9", "type": "A", "name": PANEL, "content": V4, "ttl": 300, "priority": None, "data": None,
           "source": "panel", "owner": "foreign"}
    assert restore.plan_restore([row], live, Z) == ([], [])


def test_a_live_record_marked_with_the_new_owner_value_is_deleted_when_the_backup_lacks_it():
    live = [LiveRecord(Record("A", PANEL, V4, source="panel", owner="hull"), "c1", None)]
    writes, _ = restore.plan_restore([], live, Z)
    assert [(w[0], w[2]) for w in writes] == [("delete", "c1")]
