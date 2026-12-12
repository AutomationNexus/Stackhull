"""``network.publish_ip_v4`` / ``publish_ip_v6`` are the host IP of a bind that names none."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest
from _render_helpers import SETTINGS
from pydantic import ValidationError

from stackhull.apps.registry import Registry
from stackhull.core.settings import NetworkSettings, Settings
from stackhull.lifecycle import alloc
from stackhull.lifecycle.alloc import bind_ip, desired_binds
from stackhull.net import forward
from stackhull.net.forward_config import LocalCheck
from stackhull.net.ports import Listener

QBT = Registry.load().get("qbittorrent")
PUB4, PUB6 = "192.168.1.5", "2001:db8:30::5"
OWN4, OWN6 = "192.168.1.9", "2001:db8:30::9"


def settings(mode="nat66", **net):
    n = {**SETTINGS["network"], "v6_mode": mode, **net}
    if mode == "off":
        n.pop("v6_subnet"), n.pop("v6_gateway")
    return Settings.model_validate({**SETTINGS, "network": n})


def ips(s, options=None, exposure="lan"):
    return {(b.family, b.host_port): b.host_ip for b in desired_binds(QBT, options or {}, exposure, s)}


def test_without_a_publish_address_every_bind_keeps_the_wildcard():
    got = ips(settings())
    assert got and {ip for (f, _), ip in got.items() if f == "v4"} == {"0.0.0.0"}
    assert {ip for (f, _), ip in got.items() if f == "v6"} == {"::"}
    assert bind_ip("v4", None) == "0.0.0.0" and bind_ip("v6", "") == "::"
    assert {f for f, _ in ips(settings("off"))} == {"v4"}  # a v6 bind exists only while v6_mode is not off


def test_a_v4_publish_address_is_every_v4_binds_host_ip_and_v6_stays_the_wildcard():
    got = ips(settings(publish_ip_v4=PUB4))
    assert {ip for (f, _), ip in got.items() if f == "v4"} == {PUB4}
    assert {ip for (f, _), ip in got.items() if f == "v6"} == {"::"}


@pytest.mark.parametrize("mode", ["nat66", "ula", "routed"])
def test_a_v6_publish_address_is_every_v6_binds_host_ip(mode):
    got = ips(settings(mode, publish_ip_v4=PUB4, publish_ip_v6=PUB6))
    assert {ip for (f, _), ip in got.items() if f == "v4"} == {PUB4}
    assert {ip for (f, _), ip in got.items() if f == "v6"} == {PUB6}
    assert {f for f, _ in got} == {"v4", "v6"}


def test_a_bind_s_own_host_ip_wins_and_an_unset_family_falls_back():
    entry = {"container": "main", "container_port": 8080, "proto": "tcp", "host_port": 18080, "family": "both",
             "host_ip_v4": OWN4}  # fmt: skip
    got = ips(settings(publish_ip_v4=PUB4, publish_ip_v6=PUB6), {"network": {"binds": [entry]}})
    assert got[("v4", 18080)] == OWN4
    assert got[("v6", 18080)] == PUB6
    entry["host_ip_v6"] = OWN6
    got = ips(settings(publish_ip_v4=PUB4, publish_ip_v6=PUB6), {"network": {"binds": [entry]}})
    assert (got[("v4", 18080)], got[("v6", 18080)]) == (OWN4, OWN6)
    assert got[("v4", 42069)] == PUB4  # a default of the same app still uses the setting


def test_a_v6_publish_address_with_v6_off_is_refused_and_no_v6_bind_exists():
    with pytest.raises(ValueError, match="publish_ip_v6"):
        NetworkSettings(v6_mode="off", publish_ip_v6=PUB6)
    with pytest.raises(ValidationError, match="publish_ip_v6"):
        settings("off", publish_ip_v6=PUB6)
    assert {f for f, _ in ips(settings("off", publish_ip_v4=PUB4))} == {"v4"}
    NetworkSettings(v6_mode="off", publish_ip_v4=PUB4)  # v4 has no such rule


def test_the_settings_reject_a_publish_address_of_the_wrong_family():
    with pytest.raises(ValidationError):
        NetworkSettings(publish_ip_v4=PUB6)
    with pytest.raises(ValidationError):
        NetworkSettings(publish_ip_v6=PUB4)


# -- the pick probes the address that will really be bound


class FakeDocker:
    def list_containers(self, *a, **kw):
        return []

    def inspect_container(self, name):
        return None


def pick(fresh_db, state_dir, monkeypatch, s, listeners):
    monkeypatch.setattr(alloc, "HostListenerProbe", lambda host: SimpleNamespace(listeners=lambda: listeners))
    rt = SimpleNamespace(settings=s, db=fresh_db(state_dir.db), docker=FakeDocker(), host=None)
    return alloc.auto_default_ports(rt, QBT, {}, "lan")


def test_the_d48_pick_probes_the_publish_address_not_the_wildcard(fresh_db, state_dir, monkeypatch):
    held = [Listener("tcp", 8080, ipaddress.ip_address(PUB4)),  # the web port is taken on the publish address
            Listener("tcp", 8081, ipaddress.ip_address("10.9.9.9"))]  # 8081 is held on some other address only
    options, notes = pick(fresh_db, state_dir, monkeypatch, settings(publish_ip_v4=PUB4), held)
    (entry,) = options["network"]["binds"]
    assert entry["host_port"] == 8081 and entry["family"] == "both" and entry["auto"] is True  # not 8082
    assert notes
    options, _ = pick(fresh_db, state_dir, monkeypatch, settings(), [Listener("tcp", 8080, ipaddress.ip_address("0.0.0.0")),
                                                                   *held[1:]])  # fmt: skip
    assert options["network"]["binds"][0]["host_port"] == 8082  # the wildcard sees 8081 as taken


# -- read-only assertions about the modules this WP must not change


def test_a_lan_only_publish_address_is_not_a_forward_target_but_a_public_one_is(monkeypatch):
    assert not forward._public(PUB4)  # RFC 1918
    assert forward._public("0.0.0.0")  # the wildcard still is
    monkeypatch.setattr(forward, "routable", lambda ip: ip.is_global or ip in ipaddress.ip_network("192.0.2.0/24"))
    assert forward._public("192.0.2.10")  # an address equal to the host's public one still is
    assert not forward._public(PUB4)


def test_a_listener_on_the_hosts_own_address_is_accepted_by_the_forward_config_check():
    chk = LocalCheck(SimpleNamespace(read_text=lambda p: None))
    chk._listeners = [Listener("tcp", 2222, ipaddress.ip_address(PUB4))]
    assert chk.listener("tcp", 2222, 4, {PUB4}) == "ok"
    assert chk.listener("tcp", 2222, 4, {"192.168.1.77"}) == "lan_only"


# -- the edge and router-forwarded ports are exempt from the publish address (fix round 1)

TRAEFIK, SFTP = Registry.load().get("traefik"), Registry.load().get("sftpgo")


def by_port(m, s, exposure="lan", options=None, tcp=None):
    return {(b.family, b.host_port): b.host_ip for b in desired_binds(m, options or {}, exposure, s, tcp)}


def test_the_edge_and_its_tcp_entrypoints_keep_the_wildcard_with_both_addresses_set():
    got = by_port(TRAEFIK, settings(publish_ip_v4=PUB4, publish_ip_v6=PUB6), tcp={"smtp": 25})
    assert {80, 443, 25} <= {p for _, p in got}
    assert set(got.values()) == {"0.0.0.0", "::"}


def test_a_forward_declared_port_keeps_the_wildcard_and_an_ordinary_lan_port_binds_the_address():
    got = by_port(SFTP, settings(publish_ip_v4=PUB4, publish_ip_v6=PUB6))
    assert (got[("v4", 2222)], got[("v6", 2222)]) == ("0.0.0.0", "::")  # forward: required
    assert got[("v4", 1111)] == PUB4 and got[("v6", 1111)] == PUB6  # the web port is an ordinary lan port


def test_an_operator_bind_of_a_forward_port_keeps_the_wildcard_unless_it_names_an_address():
    adguard = Registry.load().get("adguard")
    entry = {"container": "main", "container_port": 853, "proto": "tcp", "host_port": 853, "family": "v4"}
    s = settings(publish_ip_v4=PUB4)
    assert by_port(adguard, s, options={"network": {"binds": [entry]}})[("v4", 853)] == "0.0.0.0"
    got = by_port(adguard, s, options={"network": {"binds": [{**entry, "host_ip_v4": OWN4}]}})
    assert got[("v4", 853)] == OWN4


def test_forward_targets_still_find_a_forward_declared_port_with_a_publish_address_set(bundled, monkeypatch):
    from _forward_helpers import DOMAIN, by_id, widen, with_domain
    from _panel_helpers import install

    from stackhull.core.db import now_iso

    widen(monkeypatch)
    with_domain(bundled, DOMAIN)
    install(bundled, "sftpgo", exposure="domain")
    for b in desired_binds(SFTP, {}, "domain", settings(publish_ip_v4=PUB4)):
        bundled.db.connection().execute(
            "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)", ("sftpgo", b.container, b.container_port, b.proto, b.family,
                                           b.host_ip, b.host_port, now_iso()))  # fmt: skip
    assert by_id(bundled)["sftpgo:2222/tcp"].families == ("v4", "v6")
