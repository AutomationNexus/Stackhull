import ipaddress

import pytest

from stackhull.core.settings import NetworkSettings
from stackhull.net import ipam
from stackhull.net.ipam import (
    ULA_WARNING,
    Taken,
    gateway_for,
    pick_v4_subnet,
    pick_v6_subnet,
    pool_for,
    taken_from_host,
    validate_v4_subnet,
    validate_v6_subnet,
)

N = ipaddress.ip_network


class FakeHost:
    def __init__(self, routes4=(), routes6=(), addrs=()):
        self.rows = {
            ("-4", "route", "show", "table", "all"): [{"dst": d} for d in routes4],
            ("-6", "route", "show", "table", "all"): [{"dst": d} for d in routes6],
            ("addr", "show"): [
                {"addr_info": [{"local": a.split("/")[0], "prefixlen": int(a.split("/")[1])}]}
                for a in addrs
            ],
        }

    def ip_json(self, *args):
        return self.rows.get(args)


def test_v4_pick_is_first_candidate_and_skips_clashes():
    assert pick_v4_subnet() == N("10.89.0.0/24")
    host = FakeHost(routes4=["default", "10.89.0.0/24", "10.89.1.5"], addrs=["10.89.2.1/23"])
    taken = taken_from_host(host, docker_subnets=["10.89.4.0/24"])
    assert pick_v4_subnet(taken) == N("10.89.5.0/24")  # route, bare host route, iface, docker


def test_v4_pick_skips_each_source_alone():
    for taken in (
        taken_from_host(FakeHost(routes4=["10.89.0.0/16"])),
        taken_from_host(FakeHost(addrs=["10.89.0.9/24"])),
        taken_from_host(FakeHost(), docker_subnets=["10.89.0.0/24"]),
    ):
        assert pick_v4_subnet(taken) != N("10.89.0.0/24")


@pytest.mark.parametrize(
    "bad",
    ["8.0.0.0/24", "10.1.0.0/15", "10.1.2.0/29", "2001:db8::/64", "10.1.2.5/24", "nonsense"],
)
def test_operator_v4_rejected(bad):
    with pytest.raises(ValueError):
        validate_v4_subnet(bad)


def test_operator_v4_accepted_and_overlap_rejected():
    assert validate_v4_subnet("172.20.0.0/16") == N("172.20.0.0/16")
    assert validate_v4_subnet("192.168.50.0/28") == N("192.168.50.0/28")
    taken = Taken(docker=(N("172.20.0.0/24"),))
    with pytest.raises(ValueError, match="overlaps"):
        validate_v4_subnet("172.20.0.0/16", taken)


def test_nat66_pick():
    a, b = pick_v6_subnet("nat66"), pick_v6_subnet("nat66")
    assert a.prefixlen == 80 and a.subnet_of(N("2001:db8::/32"))
    assert a != b


def test_pick_retries_past_a_clash():
    draws = iter([1, 2])
    first = pick_v6_subnet("nat66", bits=lambda n: 1)
    taken = Taken(docker=(first,))
    assert pick_v6_subnet("nat66", taken, bits=lambda n: next(draws)) != first


def test_ula_pick_and_warning():
    p = pick_v6_subnet("ula")
    assert p.prefixlen == 80 and p.subnet_of(N("fd00::/8"))
    assert p.supernet(new_prefix=48).network_address == p.network_address  # first /80 of the /48
    assert ULA_WARNING == (
        "containers will prefer IPv4 for dual-stack destinations (RFC 6724); "
        "this cannot be overridden on musl-based images"
    )


def test_off_and_routed_have_no_pick():
    assert pick_v6_subnet("off") is None
    with pytest.raises(ValueError):
        pick_v6_subnet("routed")
    with pytest.raises(ValueError):
        pick_v6_subnet("bogus")


def test_routed_rules():
    with pytest.raises(ValueError):
        validate_v6_subnet("routed", None)
    with pytest.raises(ValueError):
        validate_v6_subnet("routed", "2001:db8:1:2::/64")
    with pytest.raises(ValueError):
        validate_v6_subnet("routed", "fd00:1:2:3::/64")
    with pytest.raises(ValueError, match="between"):
        validate_v6_subnet("routed", "3fff:0:0:1::/96")
    assert validate_v6_subnet("routed", "3fff:0:0:1::/64") == N("3fff:0:0:1::/64")
    host = taken_from_host(FakeHost(addrs=["3fff:0:0:1::5/64"]))
    with pytest.raises(ValueError, match="host interface"):
        validate_v6_subnet("routed", "3fff:0:0:1::/64", host)


def test_nat66_and_ula_operator_values():
    assert validate_v6_subnet("nat66", "2001:db8:1:2:3::/80")
    with pytest.raises(ValueError):
        validate_v6_subnet("nat66", "fd00:1:2:3::/64")
    with pytest.raises(ValueError):
        validate_v6_subnet("nat66", "2001:db8:1::/48")
    assert validate_v6_subnet("ula", "fd12:3456:789a::/48")
    with pytest.raises(ValueError):
        validate_v6_subnet("ula", "2001:db8:1:2::/64")
    with pytest.raises(ValueError, match="overlaps"):
        validate_v6_subnet("ula", "fd12:3456:789a::/48", Taken(docker=(N("fd12:3456:789a::/80"),)))


def test_off_rejects_v6_subnet():
    assert validate_v6_subnet("off", None) is None
    with pytest.raises(ValueError, match="off"):
        validate_v6_subnet("off", "2001:db8:1:2:3::/80")


def test_gateways():
    assert str(gateway_for(N("10.89.0.0/24"))) == "10.89.0.1"
    assert str(gateway_for(N("2001:db8:1:2:3::/80"))) == "2001:db8:1:2:3::1"


def test_unreadable_host_output_is_tolerated():
    class Broken:
        def ip_json(self, *a):
            return [{"dst": "garbage"}, {"nodst": 1}] if "route" in a else None

    assert taken_from_host(Broken()) == ipam.Taken()


# -- one persisted ULA /48 and a deterministic pool pick

POOL = N("fd12:3456:789a::/48")


def test_a_pool_pick_walks_the_pool_in_order():
    first = pick_v6_subnet("ula", pool=POOL)
    second = pick_v6_subnet("ula", Taken(docker=(first,)), pool=POOL)
    blocked = Taken(docker=(first, second))
    third = pick_v6_subnet("ula", blocked, pool=POOL)
    assert [first, second, third] == [N("fd12:3456:789a::/80"), N("fd12:3456:789a:0:1::/80"),
                                      N("fd12:3456:789a:0:2::/80")]  # i << 48


def test_without_a_pool_the_two_calls_stay_random():  # the existing random-pick tests are untouched
    assert pick_v6_subnet("nat66") != pick_v6_subnet("nat66")


def test_network_settings_ula_pool_is_exactly_one_ula_48():
    got = NetworkSettings(ula_pool="fd12:3456:789a::/48")
    assert str(got.ula_pool) == "fd12:3456:789a::/48"
    for bad in ("fd12:3456:789a::/64", "fd12:3456:789a::/47", "2001:db8::/48"):
        with pytest.raises(ValueError):
            NetworkSettings(ula_pool=bad)


def _network_row(rt):
    row = rt.db.connection().execute("SELECT value_json FROM settings WHERE key = 'network'").fetchone()
    return row[0] if row else None


def test_pool_for_sources(cli):
    rt = cli.build()
    assert pool_for(rt, "off") is None and pool_for(rt, "routed") is None
    assert pool_for(rt, "nat66") == N("2001:db8::/48")

    rt.store.update("network", {"ula_pool": "fd12:3456:789a::/48"}, actor="operator")
    assert pool_for(rt, "ula") == POOL


def test_pool_for_derives_the_core_s_48(cli):
    rt = cli.build()
    rt.store.update("network", {"v4_subnet": "10.20.1.0/24", "v6_mode": "ula",
                                "v6_subnet": "fd12:3456:789a::/80"}, actor="operator")  # fmt: skip
    assert pool_for(rt, "ula") == POOL


def test_pool_for_picks_and_persists_one_ula_48_once(cli):
    rt = cli.build()
    assert pool_for(rt, "ula", persist=False, bits=lambda n: 1) == N("fd00:0:1::/48")
    assert _network_row(rt) is None  # persist=False writes nothing
    assert pool_for(rt, "ula", persist=True, bits=lambda n: 1) == N("fd00:0:1::/48")
    assert rt.store.get("network").ula_pool == N("fd00:0:1::/48")
    assert pool_for(rt, "ula", persist=True, bits=lambda n: 2) == N("fd00:0:1::/48")  # kept, not re-picked


def test_allocate_ula_carves_from_one_persisted_pool(cli):
    rt = cli.build()
    first = ipam.allocate(rt, "stack", "media", v6_mode="ula")
    pool = rt.store.get("network").ula_pool
    assert pool is not None and first.v6 is not None and first.v6.subnet_of(pool)
    rt.db.connection().execute("INSERT INTO stack_networks VALUES (?,?,?,?,?,?,'x')",
                               ("media", "cs-media", str(first.v4), "10.89.0.1", str(first.v6), "fd00::1"))
    rt.db.connection().commit()
    second = ipam.allocate(rt, "stack", "other", v6_mode="ula")
    assert second.v6 is not None and second.v6.subnet_of(pool) and second.v6 != first.v6
    assert rt.store.get("network").ula_pool == pool  # the same /48
    from stackhull.core import activity

    rows = [r for r in activity.list_recent(rt.db, 50) if r.action == "settings.update" and r.target == "network"]
    assert len(rows) == 1  # one write, ever (the first pick)


def test_plan_setup_writes_no_ula_pool(cli):
    from stackhull.core.setup import SetupValues, plan_setup

    rt = cli.build()
    assert _network_row(rt) is None
    plan = plan_setup(rt, SetupValues(v6_mode="ula"))
    assert plan.candidate.network.v6_mode == "ula" and plan.candidate.network.v6_subnet is not None
    assert _network_row(rt) is None and rt.store.get("network").ula_pool is None


# -- the walk covers every /64 of the pool

def test_a_wide_taken_net_over_the_first_64_does_not_exhaust_the_pool():
    nat = N("2001:db8::/64")  # a nat66 core given as a /64 at the start of the fixed pool
    got = pick_v6_subnet("nat66", Taken(docker=(nat,)), pool=N("2001:db8::/48"))
    assert got == N("2001:db8:0:1::/80")


def test_a_48_ula_core_gets_a_fresh_pool_and_the_pick_succeeds(cli):
    rt = cli.build()
    rt.store.update("network", {"v4_subnet": "10.20.1.0/24", "v6_mode": "ula",
                                "v6_subnet": "fd12:3456:789a::/48"}, actor="operator")  # fmt: skip
    pool = pool_for(rt, "ula", bits=lambda n: 7)
    assert pool == N("fd00:0:7::/48") and not pool.overlaps(N("fd12:3456:789a::/48"))
    assert pick_v6_subnet("ula", Taken(docker=(N("fd12:3456:789a::/48"),)), pool=pool).subnet_of(pool)


def test_an_excluded_first_64_moves_the_pick_to_the_next_64():
    got = pick_v6_subnet("ula", Taken(avoid=(N("fd12:3456:789a::/64"),)), pool=POOL)
    assert got == N("fd12:3456:789a:1::/80")


def test_a_core_covering_all_of_fd00_8_fails_fast_instead_of_hanging(cli):
    rt = cli.build()
    rt.store.update("network", {"v4_subnet": "10.20.1.0/24", "v6_mode": "ula", "v6_subnet": "fd00::/8"},
                    actor="operator")  # fmt: skip
    with pytest.raises(RuntimeError, match="network.ula_pool"):
        pool_for(rt, "ula", persist=False, bits=lambda n: 1)
