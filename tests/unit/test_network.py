import ipaddress
import threading

import pytest

from stackhull.core import locks
from stackhull.core.locks import LockBusy
from stackhull.core.settings import NetworkSettings, Settings
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.fake import FakeDocker
from stackhull.net import ipam
from stackhull.net.network import (
    GATEWAY_MODE_OPTION,
    NetworkAssertionError,
    NetworkConflict,
    adopt_network,
    assert_network,
    ensure_network,
    network_spec,
    trusted_cidrs,
)

V4 = "10.89.0.0/24"
V6 = "2001:db8:1:2:3::/80"


def make_settings(mode="nat66", **kw):
    net = {"v4_subnet": V4, "v6_mode": mode, "v6_subnet": None if mode == "off" else V6, **kw}
    if mode == "ula":
        net["v6_subnet"] = "fd12:3456:789a::/80"
    if mode == "routed":
        net["v6_subnet"] = "3fff:0:0:1::/64"
    return Settings(network=NetworkSettings(**net))


def calls(fake, method):
    return [c for c in fake.calls if c.method == method]


def test_spec_requires_subnets():
    with pytest.raises(ValueError, match="v4_subnet"):
        network_spec(Settings())
    unvalidated = NetworkSettings.model_construct(v4_subnet=ipaddress.ip_network(V4))
    with pytest.raises(ValueError, match="v6_subnet"):
        network_spec(Settings.model_construct(network=unvalidated))


def test_spec_shape():
    spec = network_spec(make_settings("routed"))
    assert spec["options"] == {GATEWAY_MODE_OPTION: "routed"}
    assert spec["ipam"][0] == {"subnet": V4, "gateway": "10.89.0.1", "ip_range": "10.89.0.0/25"}
    assert network_spec(make_settings("off"))["options"] == {}


def test_create_asserts_dual_stack(state_dir):
    fake = FakeDocker()
    assert ensure_network(make_settings(), fake, paths=state_dir) == "created"
    live = fake.network_inspect("stackhull")
    assert live["EnableIPv6"] is True
    assert live["Labels"][MANAGED_LABEL] == "true"
    assert [p["Subnet"] for p in live["IPAM"]["Config"]] == [V4, V6]
    assert live["Options"][GATEWAY_MODE_OPTION] == "nat"


@pytest.mark.parametrize("mode", ["nat66", "ula", "routed", "off"])
def test_create_every_mode_then_noop(state_dir, mode):
    fake, s = FakeDocker(), make_settings(mode)
    assert ensure_network(s, fake, paths=state_dir) == "created"
    assert ensure_network(s, fake, paths=state_dir) == "unchanged"
    assert len(calls(fake, "network_create")) == 1


def test_docker_dropped_ipv6_fails_closed_and_removes(state_dir):
    fake = FakeDocker()
    fake.drop_ipv6_next_network()
    with pytest.raises(NetworkAssertionError, match="dropped IPv6"):
        ensure_network(make_settings(), fake, paths=state_dir)
    assert fake.network_inspect("stackhull") is None
    assert len(calls(fake, "network_remove")) == 1


def test_managed_network_that_differs_raises_conflict_and_keeps_it(state_dir):
    fake = FakeDocker()
    ensure_network(make_settings(), fake, paths=state_dir)
    other = make_settings(v4_subnet="10.89.9.0/24")
    with pytest.raises(NetworkConflict, match="never recreated"):
        ensure_network(other, fake, paths=state_dir)
    assert fake.network_inspect("stackhull") is not None
    assert calls(fake, "network_remove") == []


def test_unmanaged_network_without_adopted_raises(state_dir):
    fake = FakeDocker()
    fake.add_network("stackhull", subnets=[V4, V6], enable_ipv6=True)
    with pytest.raises(NetworkConflict, match="not managed"):
        ensure_network(make_settings(), fake, paths=state_dir)
    assert calls(fake, "network_create") == [] and calls(fake, "network_remove") == []


def test_unmanaged_network_with_adopted_is_only_asserted(state_dir):
    fake = FakeDocker()
    fake.add_network("stackhull", subnets=[V4, V6], enable_ipv6=True)
    assert ensure_network(make_settings(adopted=True), fake, paths=state_dir) == "adopted"
    fake2 = FakeDocker()
    fake2.add_network("stackhull", subnets=[V4], enable_ipv6=False)
    with pytest.raises(NetworkAssertionError):
        ensure_network(make_settings(adopted=True), fake2, paths=state_dir)


def test_assert_reports_every_mismatch():
    fake = FakeDocker()
    fake.add_network("stackhull", subnets=["10.1.0.0/24"], enable_ipv6=False)
    with pytest.raises(NetworkAssertionError) as exc:
        assert_network(make_settings(), fake)
    msgs = " ".join(exc.value.mismatches)
    assert "EnableIPv6" in msgs and "v4 IPAM" in msgs and "v6 IPAM" in msgs


def test_assert_absent():
    with pytest.raises(NetworkAssertionError, match="does not exist"):
        assert_network(make_settings(), FakeDocker())


def test_assert_compares_addresses_not_strings():
    fake = FakeDocker()
    fake.add_network("stackhull", subnets=[V4, "2001:0DB8:1:2:3:0::/80"], enable_ipv6=True)
    assert_network(make_settings(adopted=True), fake)


def v1_network(fake, name="cognitivesystems", **kw):
    fake.add_network(
        name, subnets=[V4, V6], enable_ipv6=True,
        labels={"com.docker.compose.project": "cognitivesystems", "com.docker.compose.network": "default"},
        **kw,
    )  # fmt: skip


def test_adopt_v1_shaped_network():
    fake = FakeDocker()
    v1_network(fake)
    before = len(fake.calls)
    s = adopt_network("cognitivesystems", fake)
    assert (s.v6_mode, s.adopted, str(s.v4_subnet), str(s.v6_subnet)) == ("nat66", True, V4, V6)
    assert str(s.v4_gateway) == "10.89.0.1"
    assert {c.method for c in fake.calls[before:]} == {"network_inspect"}
    assert fake.network_inspect("cognitivesystems")["Labels"].get(MANAGED_LABEL) is None


@pytest.mark.parametrize(
    ("v6", "mode"),
    [
        ("fd12:3456:789a::/80", "ula"),
        ("fd10:11:12::/80", "ula"),  # a v1 network renumbered to a ULA before migration
        ("fc00:1::/80", "routed"),  # fc00::/8 is not RFC 4193 locally assigned: not ula
        ("2001:db8:30::/80", "nat66"),
        ("3fff:0:0:1::/64", "routed"),
    ],
)
def test_adopt_infers_mode(v6, mode):
    fake = FakeDocker()
    fake.add_network("n", subnets=[V4, v6], enable_ipv6=True)
    assert adopt_network("n", fake).v6_mode == mode


@pytest.mark.parametrize("v6", ["fd10:11:12::/80", "fd12:3456:789a::/48", "fc00:1::/80"])
def test_adoption_and_ula_validation_share_one_root(v6):
    """Adoption reports ``ula`` exactly where ``validate_v6_subnet('ula', ...)`` accepts the prefix."""
    fake = FakeDocker()
    fake.add_network("n", subnets=[V4, v6], enable_ipv6=True)
    adopted = adopt_network("n", fake).v6_mode == "ula"
    try:
        ipam.validate_v6_subnet("ula", v6)
        valid = True
    except ValueError:
        valid = False
    assert adopted == valid == ipaddress.ip_network(v6).subnet_of(ipam.ULA_ROOT)
    assert str(ipam.ULA_ROOT) == "fd00::/8"


def test_adopt_rejects_v4_only_and_absent():
    fake = FakeDocker()
    fake.add_network("n", subnets=[V4], enable_ipv6=False)
    with pytest.raises(NetworkAssertionError) as exc:
        adopt_network("n", fake)
    assert "EnableIPv6" in " ".join(exc.value.mismatches)
    with pytest.raises(NetworkAssertionError):
        adopt_network("missing", fake)


@pytest.mark.parametrize("mode", ["nat66", "ula", "routed", "off"])
def test_trusted_cidrs(mode):
    s = make_settings(mode)
    want = [V4] if mode == "off" else [V4, s.network.v6_subnet.compressed]
    assert trusted_cidrs(s) == want


def test_network_lock_held_during_create(state_dir):
    fake = FakeDocker()
    inside, done = threading.Event(), threading.Event()
    real = fake.network_create

    def slow_create(*a, **kw):
        inside.set()
        done.wait(5)
        return real(*a, **kw)

    fake.network_create = slow_create
    t = threading.Thread(target=lambda: ensure_network(make_settings(), fake, paths=state_dir))
    t.start()
    assert inside.wait(5)
    try:
        with pytest.raises(LockBusy):
            with locks.acquire("network", timeout=0.1, paths=state_dir):
                pass
    finally:
        done.set()
        t.join(5)
    assert fake.network_inspect("stackhull") is not None
