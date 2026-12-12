"""WP-320: one IPAM allocator over every stored subnet and Docker (audit NET-5, NET-10)."""

from __future__ import annotations

import ipaddress
import threading
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import QuietHost

from stackhull.apps import stacknet
from stackhull.core import activity
from stackhull.core.db import Database
from stackhull.core.settings import NetworkSettings
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import alloc, link_net, stack_net
from stackhull.net import ipam
from test_vpn_toggle_sidecars import APP, SHARED

FIRST = "10.89.0.0/24"  # the first candidate of the pool: a fresh host gets it


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def make_rt(db, state_dir, mode="nat66", docker=None, host=None, **net):
    network = NetworkSettings(v6_mode=mode, **net) if net else SimpleNamespace(v6_mode=mode)
    return SimpleNamespace(db=db, paths=state_dir, docker=docker or FakeDocker(), host=host or QuietHost(),
                           settings=SimpleNamespace(network=network))  # fmt: skip


def stack_row(db, stack, v4, v6=None):
    db.connection().execute(
        "INSERT INTO stack_networks VALUES (?,?,?,?,?,?,'x')",
        (stack, stacknet.name(stack), v4, str(ipaddress.ip_network(v4)[1]), v6, None))  # fmt: skip


def actions(db, action):
    return [r for r in activity.list_recent(db, 50) if r.action == action]


# -- 1. the link network picks clear of a stored stack subnet

def test_a_link_network_pick_avoids_a_stored_stack_subnet(db, state_dir):
    stack_row(db, "media", FIRST)
    assert link_net._pick_subnet(make_rt(db, state_dir)) != FIRST


# -- 2. the sidecar network picks clear of a stored stack subnet, inside the transaction that stores it

@pytest.fixture
def vrt(life, tmp_path):
    (tmp_path / "apps" / "p").mkdir(parents=True)
    (tmp_path / "apps" / "p" / "app.yml").write_text(APP, encoding="utf-8")
    (tmp_path / "apps" / "p2").mkdir(parents=True)
    (tmp_path / "apps" / "p2" / "app.yml").write_text(
        APP.replace("id: p\n", "id: p2\n").replace("web_port: 28000", "web_port: 28001"), encoding="utf-8")
    return life.build()


def test_a_sidecar_pick_avoids_a_stored_stack_subnet(vrt):
    stack_row(vrt.db, "media", FIRST)
    got = alloc._pick_vpn_subnets(vrt, vrt.registry.get("p"), {"vpn": SHARED})
    assert got["v4"] != FIRST


def test_the_sidecar_pick_is_made_inside_the_transaction_that_stores_it(vrt):
    seen = []
    subnets = vrt.docker.network_subnets
    vrt.docker.network_subnets = lambda: seen.append(vrt.db.connection().in_transaction) or subnets()
    alloc.allocate_app(vrt, vrt.registry.get("p"), {"vpn": SHARED}, "lan")
    assert seen and all(seen)


# -- 3. two jobs allocating at once get different, non-overlapping subnets

def test_two_concurrent_allocations_never_pick_the_same_subnet(vrt):
    gate = threading.Barrier(2, timeout=1.0)
    subnets = vrt.docker.network_subnets

    def slow():  # both jobs reach the read together unless the first one holds the write lock
        try:
            gate.wait()
        except threading.BrokenBarrierError:
            pass
        return subnets()

    vrt.docker.network_subnets = slow
    errors = []

    def run(app_id):
        try:
            alloc.allocate_app(vrt, vrt.registry.get(app_id), {"vpn": SHARED}, "lan")
        except Exception as exc:  # reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(a,)) for a in ("p", "p2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    a, b = (ipaddress.ip_network(alloc.vpn_subnets(vrt.db, x)[0]) for x in ("p", "p2"))
    assert a != b and not a.overlaps(b)


def test_allocate_from_two_connections_never_overlaps(db, state_dir):
    """The allocator alone: each job stores its row in the transaction it allocated in."""
    gate = threading.Barrier(2, timeout=1.0)
    docker = FakeDocker()
    subnets = docker.network_subnets

    def slow():
        try:
            gate.wait()
        except threading.BrokenBarrierError:
            pass
        return subnets()

    docker.network_subnets = slow
    rt = make_rt(db, state_dir, docker=docker)

    def run(stack):
        with rt.db.transaction() as conn:
            got = ipam.allocate(rt, "stack", stack)
            conn.execute("INSERT INTO stack_networks VALUES (?,?,?,?,NULL,NULL,'x')",
                         (stack, stacknet.name(stack), str(got.v4), str(got.v4[1])))  # fmt: skip

    threads = [threading.Thread(target=run, args=(s,)) for s in ("arr", "media")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    rows = stack_net.rows(db.connection())
    assert len(rows) == 2 and rows[0]["v4_subnet"] != rows[1]["v4_subnet"]


# -- 4. a stored pick that overlaps another stored subnet

def test_a_stale_pick_with_no_docker_network_is_picked_again(db, state_dir):
    stack_row(db, "arr", FIRST)
    stack_row(db, "media", FIRST)
    rt = make_rt(db, state_dir)
    stack_net.allocate_all(rt)
    v4 = [r["v4_subnet"] for r in stack_net.rows(db.connection())]
    assert len(v4) == len(set(v4)) == len(stack_net.stack_ids())
    moved = actions(db, "net.ipam.repicked")
    assert len(moved) == 1 and moved[0].target in ("stack arr", "stack media")
    assert FIRST in moved[0].detail["old"] and FIRST not in moved[0].detail["new"]


def test_the_same_pick_with_a_live_docker_network_is_not_moved(db, state_dir):
    docker = FakeDocker()
    for s in ("arr", "media"):
        stack_row(db, s, FIRST)
        docker.add_network(stacknet.name(s), subnets=[FIRST])
    before = stack_net.rows(db.connection())
    stack_net.allocate_all(make_rt(db, state_dir, docker=docker))
    after = {r["stack"]: r for r in stack_net.rows(db.connection())}
    assert after["arr"] == before[0] and after["media"] == before[1]
    assert not actions(db, "net.ipam.repicked")


def test_a_stored_static_address_keeps_a_pick_in_place(db, state_dir):
    stack_row(db, "arr", FIRST)
    stack_row(db, "media", FIRST)
    db.connection().execute(
        "INSERT INTO addresses(app_id, container, network, family, address, created_at) VALUES "
        "('sonarr','main','cs-arr','v4','10.89.0.9','x')")
    stack_net.allocate_all(make_rt(db, state_dir))
    assert stack_net.get(db, "arr")["v4_subnet"] == FIRST  # a static address lives there: never moved
