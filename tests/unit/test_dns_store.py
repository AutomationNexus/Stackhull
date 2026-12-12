"""Migration 1960, the DNS store helpers and the ``dns`` settings group."""

from __future__ import annotations

import sqlite3

import pytest
from pydantic import ValidationError

from stackhull.core.db import Database, load_migrations
from stackhull.core.settings import GROUPS, DnsSettings, SettingsStore
from stackhull.dns import store


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def test_migration_applies_on_the_existing_chain_and_fresh(db):
    ids = [m[0] for m in load_migrations()]
    assert 1960 in ids and ids.index(1960) > ids.index(1920)
    tables = {r[0] for r in db.connection().execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"dns_manual", "dns_backups", "dns_state", "dns_pending"} <= tables
    assert db.migrate() == []  # idempotent


def test_migration_applies_after_everything_before_it(tmp_path):
    d = Database(tmp_path / "x.db")
    old = [m for m in load_migrations() if m[0] < 1960]
    d.migrate(old)
    assert d.migrate() == [1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    d.close()


def test_manual_crud_and_defaults(db):
    row = store.add_manual(db, name="Plex", kind="host", v6_suffix="::1")
    assert (row.name, row.v4_mode, row.enabled) == ("plex", "none", True)
    row = store.update_manual(db, row.id, v4_mode="fixed", v4_fixed="192.0.2.7")
    assert row.v4_fixed == "192.0.2.7"
    assert [r.id for r in store.list_manual(db)] == [row.id]
    assert store.remove_manual(db, row.id) and not store.remove_manual(db, row.id)


def test_manual_apex_and_txt(db):
    store.add_manual(db, name="@", kind="txt", value="v=spf1 -all")
    with pytest.raises(store.DnsStoreError):
        store.add_manual(db, name="@", kind="txt", value="v=spf1 -all")


def test_host_duplicates_refused_despite_null_value(db):
    store.add_manual(db, name="a", kind="host", v6_suffix="::1")
    with pytest.raises(store.DnsDuplicate):
        store.add_manual(db, name="a", kind="host", v6_suffix="::2")


_RAW = (
    "INSERT INTO dns_manual(name, kind, v6_suffix, created_at, updated_at) "
    "VALUES (?, 'host', ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
)


def test_unique_index_refuses_a_null_value_duplicate_the_check_missed(db):
    # the index, not only _clash, holds when two writers race past the check
    conn = db.connection()
    conn.execute(_RAW, ("a", "::1"))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(_RAW, ("a", "::2"))


def test_migration_2010_keeps_the_oldest_of_existing_duplicates(tmp_path):
    d = Database(tmp_path / "x.db")
    d.migrate([m for m in load_migrations() if m[0] < 2010])
    conn = d.connection()
    for name, suffix in (("a", "::1"), ("a", "::2"), ("b", "::3"), ("a", "::4")):
        conn.execute(_RAW, (name, suffix))
    conn.execute(
        "INSERT INTO dns_manual(name, kind, value, created_at, updated_at) "
        "VALUES ('@', 'txt', 'v=spf1 -all', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )
    assert d.migrate() == [2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    rows = [tuple(r) for r in conn.execute("SELECT name, kind, v6_suffix, value FROM dns_manual ORDER BY id")]
    assert rows == [("a", "host", "::1", None), ("b", "host", "::3", None), ("@", "txt", None, "v=spf1 -all")]
    d.close()


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "a b", "kind": "host", "v6_suffix": "::1"},
        {"name": "a.example.com.", "kind": "host", "v6_suffix": "::1"},
        {"name": "a", "kind": "bogus", "v6_suffix": "::1"},
        {"name": "a", "kind": "host", "v6_suffix": "nonsense"},
        {"name": "a", "kind": "host", "v6_suffix": "2001:db8::1"},
        {"name": "a", "kind": "host", "v4_mode": "fixed"},
        {"name": "a", "kind": "host", "v4_mode": "fixed", "v4_fixed": "999.1.1.1"},
        {"name": "a", "kind": "host", "v6_suffix": "::1", "v4_fixed": "192.0.2.1"},
        {"name": "a", "kind": "host"},
        {"name": "a", "kind": "cname"},
        {"name": "a", "kind": "mx", "value": "mail.example.com"},
    ],
)
def test_manual_validation(db, bad):
    with pytest.raises(store.DnsStoreError):
        store.add_manual(db, **bad)


def test_backups_prune_to_20_newest(db):
    ids = [store.add_backup(db, reason=f"r{i}", record_count=i, payload="[]") for i in range(25)]
    listed = store.list_backups(db)
    assert len(listed) == 20 and listed[0].id == ids[-1] and listed[-1].id == ids[5]
    assert store.get_backup(db, ids[-1]).payload == "[]"
    assert store.get_backup(db, ids[0]) is None


def test_state_round_trip(db):
    assert store.get_state(db, "zone_id") is None
    store.set_state(db, "zone_id", "z1")
    store.set_state(db, "zone_id", "z2")
    assert store.get_state(db, "zone_id") == "z2"


def test_pending_is_unique_per_action_and_record(db):
    assert store.queue_pending(db, action="delete", record_json='{"a":1}', reason="foreign", live_id="9")
    assert not store.queue_pending(db, action="delete", record_json='{"a":1}', reason="again")
    assert store.queue_pending(db, action="adopt", record_json='{"a":1}', reason="x")
    with pytest.raises(store.DnsStoreError):
        store.queue_pending(db, action="nuke", record_json="{}", reason="x")
    items = store.list_pending(db)
    assert len(items) == 2
    assert store.drop_pending(db, items[0].id) and len(store.list_pending(db)) == 1


def test_the_retired_foreign_update_action_cannot_be_queued(db):
    with pytest.raises(store.DnsStoreError):
        store.queue_pending(db, action="update_foreign", record_json="{}", reason="x")
    assert store.list_pending(db) == []


def test_dns_settings_defaults_and_validation(db):
    s = DnsSettings()
    assert (s.mode, s.ttl, s.report_address, s.caa, s.tlsa, s.lan_rewrites, s.write_cap, s.mta_sts_mode) == (
        "off", 300, None, True, False, False, 20, "testing",
    )
    assert GROUPS["dns"] is DnsSettings
    for bad in ({"mode": "on"}, {"ttl": 59}, {"ttl": 86401}, {"write_cap": 0}, {"write_cap": 201},
                {"report_address": "nope"}, {"mta_sts_mode": "none"}, {"extra": 1}):
        with pytest.raises(ValidationError):
            DnsSettings(**bad)


def test_dns_settings_persist_through_the_store(db):
    ss = SettingsStore(db)
    assert ss.load().dns.mode == "off"
    ss.update("dns", {"mode": "review", "report_address": "ops@example.com"}, actor="operator")
    assert ss.get("dns").mode == "review"


# -- structured SRV / CAA ------------------------------------------------------------------


def test_srv_rows_are_validated_and_normalized(db):
    row = store.add_manual(db, name="_sip._tcp", kind="srv", value="5  5060  SIP.example.com.", priority=20)
    assert (row.value, row.priority) == ("5 5060 sip.example.com", 20)
    assert store.structured("srv", row.value, 20) == ("5 5060 sip.example.com",
                                                      {"priority": 20, "weight": 5, "port": 5060,
                                                       "target": "sip.example.com"})  # fmt: skip
    for kw, field in ((dict(name="_sip._tcp", value="5 5060 sip.example.com"), "priority"),
                      (dict(name="sip", value="5 5060 sip.example.com", priority=1), "name"),
                      (dict(name="_sip._tcp", value="5 99999 sip.example.com", priority=1), "value"),
                      (dict(name="_sip._tcp", value="5 5060", priority=1), "value")):  # fmt: skip
        with pytest.raises(store.DnsStoreError) as exc:
            store.add_manual(db, kind="srv", **kw)
        assert exc.value.field == field, kw


def test_caa_rows_are_validated_and_normalized(db):
    row = store.add_manual(db, name="@", kind="caa", value='0  ISSUE  "letsencrypt.org"')
    assert row.value == '0 issue "letsencrypt.org"'
    assert store.structured("caa", row.value, None)[1] == {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}
    for bad in ("0 issue", '256 issue "x.org"', '0 nonsense "x.org"'):
        with pytest.raises(store.DnsStoreError) as exc:
            store.add_manual(db, name="@", kind="caa", value=bad)
        assert exc.value.field == "value", bad
