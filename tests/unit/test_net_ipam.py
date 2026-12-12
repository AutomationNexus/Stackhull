"""Static address validation and allocation."""

import ipaddress as ip

import pytest

from stackhull.net.ipam import AddressSpace, allocate_address, validate_static_address

V4 = ip.ip_network("172.30.0.0/24")
V6 = ip.ip_network("2001:db8:30::/64")


def space4(**kw):
    return AddressSpace(V4, ip.ip_address("172.30.0.1"), **kw)


def space6(**kw):
    return AddressSpace(V6, ip.ip_address("2001:db8:30::1"), **kw)


def test_rejections_have_distinct_messages():
    cases = [
        (space4(), "v4", "10.0.0.5"),
        (space4(), "v4", "172.30.0.1"),
        (space4(), "v4", "172.30.0.0"),
        (space4(), "v4", "172.30.0.255"),
        (space6(), "v6", "2001:db8:30::"),
        (space4(), "v4", "2001:db8:30::5"),
        (space4(), "v4", "nonsense"),
    ]
    msgs = [validate_static_address(s, fam, addr) for s, fam, addr in cases]
    assert all(len(m) == 1 for m in msgs)
    assert len({m[0].split(" ", 1)[1] for m in msgs}) == len(msgs)
    assert "outside the subnet" in msgs[0][0] and "gateway" in msgs[1][0]
    assert "network address" in msgs[2][0] and "broadcast" in msgs[3][0]
    assert "network address" in msgs[4][0]


def test_valid_addresses_pass_and_v6_has_no_broadcast():
    assert validate_static_address(space6(), "v6", "2001:db8:30::ffff:ffff:ffff:ffff") == []
    assert validate_static_address(space4(), "v4", "172.30.0.77") == []


def test_family_without_subnet_is_rejected():
    assert "no v6 subnet" in validate_static_address(space4(), "v6", "2001:db8:30::5")[0]


def test_allocated_and_live_addresses_name_the_holder():
    s = space4(
        allocated={ip.ip_address("172.30.0.9"): "web/main"},
        live={ip.ip_address("172.30.0.10"): "cs-other"},
    )
    assert "web/main" in validate_static_address(s, "v4", "172.30.0.9")[0]
    assert "cs-other" in validate_static_address(s, "v4", "172.30.0.10")[0]
    # the holder itself may keep its own address
    assert validate_static_address(s, "v4", "172.30.0.9", owner="web/main") == []


def test_v6_spellings_are_the_same_address():
    s = space6(allocated={ip.ip_address("2001:db8:30::a"): "web/main"})
    assert validate_static_address(s, "v6", "2001:db8:30::0a")
    assert validate_static_address(s, "v6", "2001:db8:30::A")
    assert allocate_address(space6(), "v6", "web", "main", "2001:db8:30::0A") == "2001:db8:30::a"


def test_auto_takes_the_highest_free_address_and_skips_taken():
    assert allocate_address(space4(), "v4", "web", "main", "auto") == "172.30.0.254"
    s = space4(
        allocated={ip.ip_address("172.30.0.254"): "a/b"},
        live={ip.ip_address("172.30.0.253"): "cs-x"},
    )
    assert allocate_address(s, "v4", "web", "main", "auto") == "172.30.0.252"


def test_auto_on_v6_is_the_top_address():
    got = allocate_address(space6(), "v6", "w", "main", "auto")
    assert ip.ip_address(got) == ip.ip_address("2001:db8:30:0:ffff:ffff:ffff:ffff")


def test_ip_range_is_never_used():
    pool = ip.ip_network("172.30.0.0/25")
    s = space4(ip_range=pool)
    assert "dynamic pool" in validate_static_address(s, "v4", "172.30.0.100")[0]
    assert validate_static_address(s, "v4", "172.30.0.200") == []
    assert ip.ip_address(allocate_address(s, "v4", "w", "main", "auto")) > pool[-1]
    full = space4(
        ip_range=pool,
        allocated={ip.ip_address(f"172.30.0.{n}"): "a/b" for n in range(128, 255)},
    )
    with pytest.raises(ValueError, match="no free static v4"):
        allocate_address(full, "v4", "w", "main", "auto")


def test_auto_jumps_below_a_pool_in_the_upper_half():
    # an extra network's operator-set pool may sit anywhere; auto must not give up at it
    s = space4(ip_range=ip.ip_network("172.30.0.128/25"))
    assert allocate_address(s, "v4", "w", "main", "auto") == "172.30.0.127"


def test_allocate_literal_rejection_raises():
    with pytest.raises(ValueError, match="gateway"):
        allocate_address(space4(), "v4", "w", "main", "172.30.0.1")
