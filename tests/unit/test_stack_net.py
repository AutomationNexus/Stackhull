"""The stack-network ledger (migration 2110), its allocation and view."""

from __future__ import annotations

import ipaddress
import logging
import sqlite3
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import QuietHost

from stackhull.apps.stacks import STACK_IDS
from stackhull.core.db import Database, load_migrations
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import stack_net
from stackhull.net import ipam

COLUMNS = {
    "stack_networks": ["stack", "network", "v4_subnet", "v4_gateway", "v6_subnet", "v6_gateway", "created_at"],
    "net_segmentation": ["app_id", "stack", "network", "status", "attempts", "last_error", "updated_at"],
    "net_segment_state": ["key", "value", "updated_at"],
}


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def make_rt(db, state_dir, mode="nat66", docker=None, host=None):
    return SimpleNamespace(db=db, paths=state_dir, docker=docker or FakeDocker(), host=host or QuietHost(),
                           settings=SimpleNamespace(network=SimpleNamespace(v6_mode=mode)))  # fmt: skip


def test_migration_creates_the_documented_columns(db):
    for table, cols in COLUMNS.items():
        got = [r["name"] for r in db.connection().execute(f"PRAGMA table_info({table})")]  # noqa: S608
        assert got == cols


def test_migration_applies_on_a_pre_2110_database(state_dir):
    old = Database(state_dir.db)
    old.migrate([m for m in load_migrations() if m[0] < 2110])
    assert old.migrate() == [2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    tables = {r[0] for r in old.connection().execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert set(COLUMNS) <= tables
    assert old.migrate() == []
    old.close()


def test_allocate_all_creates_one_row_per_stack_plus_custom_and_is_idempotent(db, state_dir):
    rt = make_rt(db, state_dir)
    assert stack_net.allocate_all(rt) == {"created": len(STACK_IDS) + 1, "v6_missing": 0}
    got = stack_net.rows(db.connection())
    assert {r["stack"] for r in got} == {*STACK_IDS, "custom"}
    assert all(r["network"] == f"cs-{r['stack']}" for r in got)
    for r in got:
        v4, v6 = ipaddress.ip_network(r["v4_subnet"]), ipaddress.ip_network(r["v6_subnet"])
        assert v4.prefixlen == 24 and v6.prefixlen == 80
        assert r["v4_gateway"] == str(v4[1]) and r["v6_gateway"] == str(v6[1])
    before = stack_net.rows(db.connection())
    assert stack_net.allocate_all(rt) == {"created": 0, "v6_missing": 0}
    assert stack_net.rows(db.connection()) == before


@pytest.mark.parametrize("mode", ["nat66", "ula"])
def test_v6_is_a_random_80_under_nat66_and_ula(db, state_dir, mode):
    stack_net.allocate_all(make_rt(db, state_dir, mode))
    subs = [ipaddress.ip_network(r["v6_subnet"]) for r in stack_net.rows(db.connection())]
    assert len(set(subs)) == len(subs) and all(s.prefixlen == 80 for s in subs)
    if mode == "ula":
        assert all(s.subnet_of(ipam.ULA_ROOT) for s in subs)


def test_v6_is_null_when_off(db, state_dir):
    assert stack_net.allocate_all(make_rt(db, state_dir, "off"))["v6_missing"] == 0
    assert all(r["v6_subnet"] is None and r["v6_gateway"] is None for r in stack_net.rows(db.connection()))


def test_routed_stores_null_and_logs_instead_of_raising(db, state_dir, caplog):
    with caplog.at_level(logging.WARNING):
        out = stack_net.allocate_all(make_rt(db, state_dir, "routed"))
    assert out == {"created": len(STACK_IDS) + 1, "v6_missing": len(STACK_IDS) + 1}
    assert all(r["v6_subnet"] is None for r in stack_net.rows(db.connection()))
    assert any("routed" in rec.getMessage() for rec in caplog.records)


def test_picked_subnets_avoid_each_other_docker_and_stored_rows(db, state_dir):
    docker = FakeDocker()
    docker.add_network("busy", subnets=["10.89.0.0/24", "10.89.1.0/24"])
    rt = make_rt(db, state_dir, docker=docker)
    db.connection().execute(
        "INSERT INTO stack_networks VALUES ('arr','cs-arr','10.89.2.0/24','10.89.2.1',NULL,NULL,'x')")
    stack_net.allocate_all(rt)
    v4 = [ipaddress.ip_network(r["v4_subnet"]) for r in stack_net.rows(db.connection())]
    assert len(set(v4)) == len(v4)
    assert stack_net.get(db, "arr")["v4_subnet"] == "10.89.2.0/24"  # the stored row is kept as it was
    for n in v4:
        assert str(n) not in ("10.89.0.0/24", "10.89.1.0/24")
    assert sum(n.overlaps(ipaddress.ip_network("10.89.2.0/24")) for n in v4) == 1  # nobody else took the stored one


def test_a_removed_stack_row_is_kept(db, state_dir):
    rt = make_rt(db, state_dir)
    db.connection().execute(
        "INSERT INTO stack_networks VALUES ('gone','cs-gone','10.89.9.0/24','10.89.9.1',NULL,NULL,'x')")
    stack_net.allocate_all(rt)
    assert stack_net.get(db, "gone") is not None
    assert stack_net.get_by_name(db, "cs-gone")["stack"] == "gone"
    assert stack_net.get(db, "nope") is None and stack_net.get_by_name(db, "cs-nope") is None


def test_view_round_trips_through_address_space(db, state_dir):
    stack_net.allocate_all(make_rt(db, state_dir))
    row = stack_net.get(db, "arr")
    v = stack_net.view(row)
    assert v.v6_mode == "on" and v.name == "cs-arr"
    lower = str(next(ipaddress.ip_network(row["v4_subnet"]).subnets(prefixlen_diff=1)))
    inspect = {"IPAM": {"Config": [{"Subnet": row["v4_subnet"], "IPRange": lower}]}}
    space = ipam.address_space(v, "v4", (), inspect)
    assert str(space.subnet) == row["v4_subnet"] and str(space.gateway) == row["v4_gateway"]
    assert str(space.ip_range) == lower
    assert str(ipam.address_space(v, "v6").subnet) == row["v6_subnet"]


def test_view_without_v6_is_off(db, state_dir):
    stack_net.allocate_all(make_rt(db, state_dir, "off"))
    v = stack_net.view(stack_net.get(db, "arr"))
    assert v.v6_mode == "off" and v.v6_subnet is None and v.v6_gateway is None
    assert ipam.address_space(v, "v6") is None and ipam.address_space(v, "v4") is not None


def test_phase_and_app_state_round_trip(db):
    assert stack_net.phase(db) == "pending"
    stack_net.set_phase(db, "running")
    stack_net.set_phase(db, "partial")
    assert stack_net.phase(db) == "partial"
    assert stack_net.app_state(db, "web") is None
    stack_net.set_app_state(db, "web", "manage", "cs-manage", "pending")
    assert stack_net.app_state(db, "web")["attempts"] == 0
    stack_net.set_app_state(db, "web", "manage", "cs-manage", "failed", error="did not come up", attempt=True)
    stack_net.set_app_state(db, "web", "manage", "cs-manage", "segmented", attempt=True)
    got = stack_net.app_state(db, "web")
    assert (got["status"], got["attempts"], got["last_error"]) == ("segmented", 2, None)
    assert [r["app_id"] for r in stack_net.app_states(db)] == ["web"]


def test_network_name_is_unique(db):
    c = db.connection()
    c.execute("INSERT INTO stack_networks VALUES ('a','cs-a','10.89.0.0/24','10.89.0.1',NULL,NULL,'x')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO stack_networks VALUES ('b','cs-a','10.89.1.0/24','10.89.1.1',NULL,NULL,'x')")
