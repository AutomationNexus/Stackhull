"""WP-320: ``network.ipam_exclude``, the upgrade no-op, strict ``differs``, extra-network overlaps and the doctor."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest
from _api_helpers import make_api
from pydantic import ValidationError
from test_doctor_stack_nets import ctx_of, migrated, stack_doctor  # noqa: F401
import test_ipam_allocator as helpers
from test_ipam_allocator import FIRST, make_rt, stack_row
from test_stack_net_lifecycle import srt  # noqa: F401 - the fixture is used by name

from stackhull.core.settings import ExtraNetwork, NetworkSettings, Settings
from stackhull.lifecycle import segment, stack_net
from stackhull.net import extra, ipam

db = helpers.db  # the fixture, shared

NET = ipaddress.ip_network


# -- 5. the exclusion list

@pytest.mark.parametrize("bad", [
    ["10.89.0.5/24"],  # host bits set
    ["10.89.0.0/24", "10.89.0.0/24"],  # a duplicate
    ["10.0.0.0/7"],  # wider than /8
    ["2001:db8::/31"],  # wider than /32
    [f"10.{i}.0.0/16" for i in range(33)],  # a 33rd entry
])
def test_the_validator_refuses_a_bad_list(bad):
    with pytest.raises(ValidationError):
        NetworkSettings(ipam_exclude=bad)


def test_the_validator_takes_v4_and_v6_entries():
    got = NetworkSettings(ipam_exclude=["10.0.0.0/8", "2001:db8::/32"]).ipam_exclude
    assert got == [NET("10.0.0.0/8"), NET("2001:db8::/32")]


@pytest.mark.parametrize("kind", ["stack", "link", "sidecar", "core"])
def test_every_kind_avoids_an_excluded_range(db, state_dir, kind):
    rt = make_rt(db, state_dir, ipam_exclude=["10.89.0.0/20"], name="stackhull")
    got = ipam.allocate(rt, kind, "x", v6_mode="ula" if kind == "sidecar" else "off")
    assert got.v4 is not None and not got.v4.overlaps(NET("10.89.0.0/20"))
    assert str(got.v4) == "10.89.16.0/24"  # the pool order is unchanged


def test_an_exclusion_that_leaves_no_pool_names_the_setting(db, state_dir):
    rt = make_rt(db, state_dir, ipam_exclude=["10.0.0.0/8"])
    with pytest.raises(RuntimeError, match="ipam_exclude"):
        ipam.allocate(rt, "stack", "arr")


def test_the_list_is_editable_while_the_network_exists_and_an_unrelated_edit_keeps_it(cli):
    api = make_api(cli, apps={"base": {}})
    c = api.client()
    assert "ipam_exclude" not in c.get("/api/settings/network").json()["read_only"]
    r = c.put("/api/settings/network", json={"ipam_exclude": ["192.168.77.0/24"]})
    assert r.status_code == 200 and r.json()["values"]["ipam_exclude"] == ["192.168.77.0/24"]
    r = c.put("/api/settings/network", json={"probe_target": "example.com"})  # an unrelated edit (a patch)
    assert r.status_code == 200 and r.json()["values"]["ipam_exclude"] == ["192.168.77.0/24"]
    assert [str(n) for n in api.rt.settings.network.ipam_exclude] == ["192.168.77.0/24"]


# -- 6. an installed host: nothing moves

def test_a_consistent_host_gives_back_every_stored_pick(srt):  # noqa: F811
    migrated(srt)
    before = stack_net.rows(srt.db.connection())
    stack_net.allocate_all(srt)
    for row in before:
        got = ipam.allocate(srt, "stack", row["stack"], v6_mode="nat66")
        assert str(got.v4) == row["v4_subnet"] and (str(got.v6) if got.v6 else None) == row["v6_subnet"]
    assert stack_net.rows(srt.db.connection()) == before
    assert not [r for r in srt.db.connection().execute("SELECT 1 FROM activity WHERE action = 'net.ipam.repicked'")]


# -- 7. differs

def _net(gateway="10.89.0.1", driver="bridge"):
    return {"IPAM": {"Config": [{"Subnet": FIRST, "Gateway": gateway}]}, "EnableIPv6": False, "Driver": driver}


ROW = {"v4_subnet": FIRST, "v6_subnet": None, "v4_gateway": "10.89.0.1", "v6_gateway": None}


def test_strict_differs_reports_a_gateway_and_a_driver_and_the_default_does_not():
    assert stack_net.differs(_net(), ROW, strict=True) == []
    assert stack_net.differs(_net("10.89.0.9"), ROW) == [] and stack_net.differs(_net("10.89.0.9"), ROW, strict=True) == ["gateway"]
    assert stack_net.differs(_net(driver="macvlan"), ROW) == []
    assert stack_net.differs(_net(driver="macvlan"), ROW, strict=True) == ["driver"]


def test_a_gateway_only_difference_does_not_recreate_cs_observe(srt):  # noqa: F811
    stack_net.allocate_all(srt)
    stack_net.ensure(srt, "observe")
    srt.db.connection().execute("UPDATE stack_networks SET v4_gateway = '10.89.200.250' WHERE stack = 'observe'")
    steps = []
    segment._recreate_observe(SimpleNamespace(runtime=srt, step=steps.append))
    assert steps == []


# -- 8. an extra network

def test_an_extra_network_overlapping_a_stack_row_fails_and_one_inside_the_exclusion_does_not(db, state_dir):
    spec = ExtraNetwork(name="x1", v4_subnet=FIRST, v4_gateway="10.89.0.1")
    stack_row(db, "media", FIRST)
    docker = make_rt(db, state_dir).docker
    found = extra.validate(spec, Settings(), docker, db=db)
    assert [f.code for f in found if f.code == "subnet_overlap"] == ["subnet_overlap"]
    db.connection().execute("DELETE FROM stack_networks")
    excluded = Settings().model_copy(update={"network": Settings().network.model_copy(
        update={"ipam_exclude": [NET("10.89.0.0/16")]})})  # fmt: skip
    assert not [f for f in extra.validate(spec, excluded, docker, db=db) if f.code == "subnet_overlap"]


# -- 9. the doctor

def test_a_clean_host_has_no_ipam_warning(srt):  # noqa: F811
    migrated(srt)
    res = stack_doctor(srt)
    assert res is None or ("overlaps" not in res.summary and "ipam_exclude" not in res.summary)


def test_the_doctor_warns_about_an_overlap_between_two_owners(srt):  # noqa: F811
    stack_net.allocate_all(srt)
    arr = stack_net.get(srt.db, "arr")["v4_subnet"]
    srt.db.connection().execute("UPDATE stack_networks SET v4_subnet = ? WHERE stack = 'media'", (arr,))
    res = stack_doctor(srt)
    assert res.status == "warn" and "stack arr" in res.summary and "stack media" in res.summary and "overlaps" in res.summary


def test_the_doctor_warns_about_a_stored_subnet_inside_the_exclusion(srt):  # noqa: F811
    stack_net.allocate_all(srt)
    arr = NET(stack_net.get(srt.db, "arr")["v4_subnet"])
    net = srt.settings.network.model_copy(update={"ipam_exclude": [arr.supernet(new_prefix=16)]})
    res = stack_doctor(srt, settings=srt.settings.model_copy(update={"network": net}))
    assert res.status == "warn" and "stack arr" in res.summary and "network.ipam_exclude" in res.summary


def test_the_doctor_warns_about_a_gateway_that_changed_behind_cs(srt):  # noqa: F811
    migrated(srt)
    srt.db.connection().execute("UPDATE stack_networks SET v4_gateway = '10.89.200.250' WHERE stack = 'arr'")
    res = stack_doctor(srt)
    assert res.status == "warn" and "gateway" in res.summary and "cs-arr" in res.summary
