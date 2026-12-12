"""``cs vpn verify`` (net/vpn_verify.py), the lan_subnets guard and the Portainer warning."""

from __future__ import annotations

import json
import re
import socket
from types import SimpleNamespace

import pytest
from _panel_helpers import install
from test_shared_vpn import member
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.docker.controller import ExecResult
from stackhull.lifecycle import options, records
from stackhull.net import preflight, vpn_verify

srt = _srt
TUNNEL = {"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}}
PLAIN = {"HostConfig": {"NetworkMode": "stackhull"}}
RUNNING = {"State": {"Running": True, "Pid": 100}}
MANAGED = {"io.stackhull.managed": "true"}
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:[0-9a-fA-F]{0,4}:){3,}[0-9a-fA-F]{0,4}")
LINKS = "1: lo: <LOOPBACK>\n2: eth0@if9: <UP>\n3: tun0: <UP>\n"
RESOLVED = [(socket.AF_INET, "203.0.113.9", 443), (socket.AF_INET6, "2001:db8::9", 443)]


class Host:
    """The seam over ``nsenter`` and ``/proc``: ``routes`` maps a probe to the device, ``connect`` is the verdict."""

    def __init__(self):
        self.routes = {"-4": "tun0", "-6": None}
        self.default = {101: ""}
        self.connect = {"hit": 0, "ifaces": 1, "err": 0}
        self.resolv = "nameserver 127.0.0.1\n"

    def read_text(self, path):
        return self.resolv

    def run(self, argv):
        assert argv[:2] == ["nsenter", "-t"] and argv[3] == "-n"
        pid, cmd = int(argv[2]), argv[4:]
        if cmd[:3] == ["ip", "-o", "link"]:
            return 0, LINKS
        if cmd[0] == "ip" and cmd[2:4] == ["route", "get"]:
            dev = self.routes[cmd[1]]
            return (0, f"192.0.2.1 dev {dev} src 10.2.0.2 uid 0\n") if dev else (2, "")
        if cmd[0] == "ip" and cmd[2:4] == ["route", "show"]:
            return 0, self.default.get(pid, "")
        return 0, json.dumps(self.connect)  # the bypass script


@pytest.fixture
def world(srt):
    member(srt, "a")
    srt.docker.add_container("cs-a", project="cs-a", service="a", labels=MANAGED, inspect_extra={**RUNNING, **TUNNEL})
    row = records.get_app(srt.db, vpn.SHARED_ID)  # a is on the shared tunnel (the last cs-vpn render)
    records.upsert_app(srt.db, vpn.SHARED_ID, options={**row.options, "members": ["a"]}, exposure="internal",
                       auth_mode="none")
    srt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun", labels=MANAGED,
                             env=["HEALTH_TARGET_ADDRESS=probe.example.com:443", "WIREGUARD_PRIVATE_KEY=secret"],
                             inspect_extra=RUNNING)  # fmt: skip
    public(srt, "203.0.113.7")
    return SimpleNamespace(rt=srt, host=Host())


def public(rt, ip):
    rt.docker._execs.clear()
    rt.docker.script_exec("cs-vpn-gluetun", ("wget",), ExecResult(0, json.dumps({"public_ip": ip}), ""))


def run(w, **kw):
    return vpn_verify.verify(w.rt, host=w.host, resolve=lambda h, p: RESOLVED, **kw)


def status(rows, check):
    return {r.check: r.status for r in rows}[check]


def test_everything_ok(world):
    rows = run(world)
    assert {r.check: r.status for r in rows} == {c: "ok" for c in ("applied", "route", "bypass", "dns", "public-ip")}
    assert [r.reason for r in rows if r.check == "public-ip"] == ["tunnel public IP present: yes"]


def test_a_route_via_eth0_fails(world):
    world.host.routes["-4"] = "eth0"
    assert status(run(world), "route") == "fail"


def test_ipv6_without_a_route_is_fine_on_an_ipv4_only_tunnel_but_not_via_eth0(world):
    assert status(run(world), "route") == "ok"
    world.host.routes["-6"] = "eth0"
    assert status(run(world), "route") == "fail"


def test_a_bypass_connect_that_succeeds_fails(world):
    world.host.connect = {"hit": 1, "ifaces": 1, "err": 0}
    assert status(run(world), "bypass") == "fail"


def test_a_bypass_probe_that_cannot_bind_is_not_a_pass(world):
    world.host.connect = {"hit": 0, "ifaces": 1, "err": 1}
    assert status(run(world), "bypass") == "fail"
    assert status(run(world, strict=False), "bypass") == "skip"


def test_without_a_target_the_bypass_is_skipped(world):
    world.rt.docker.containers["cs-vpn-gluetun"].env = []
    assert status(run(world), "bypass") == "skip"
    assert status(run(world, target="probe.example.com:443"), "bypass") == "ok"


def test_resolv_conf_at_the_docker_resolver_fails(world):
    world.host.resolv = "nameserver 127.0.0.11\n"
    assert status(run(world), "dns") == "fail"
    world.host.resolv = "nameserver 127.0.0.1\nnameserver 192.168.1.1\n"
    assert status(run(world), "dns") == "fail"


def test_a_missing_public_ip_fails(world):
    public(world.rt, "")
    assert status(run(world), "public-ip") == "fail"


def test_a_plain_network_fails_applied(world):
    world.rt.docker.containers["cs-a"].inspect_extra = {**RUNNING, **PLAIN}
    assert status(run(world), "applied") == "fail"


def sidecar(world, monkeypatch, default=""):
    world.rt.docker.add_container("cs-a-redis", project="cs-a", service="a-redis", labels=MANAGED,
                                  inspect_extra={"State": {"Running": True, "Pid": 101}})  # fmt: skip
    world.host.default[101] = default
    # redis has no link network, so it is a sidecar that moves onto cs-a-vpn (exporters stay out of this set)
    monkeypatch.setattr(world.rt.registry, "get",
                        lambda a: SimpleNamespace(sidecars={"redis": object()}, vpn_sidecars={"redis": object()}))  # fmt: skip


def test_a_sidecar_without_a_default_route_is_ok(world, monkeypatch):
    sidecar(world, monkeypatch)
    assert status(run(world), "sidecar:redis") == "ok"


def test_a_sidecar_with_a_default_route_fails(world, monkeypatch):
    sidecar(world, monkeypatch, "default via 172.20.0.1 dev eth0\n")
    assert status(run(world), "sidecar:redis") == "fail"


def test_a_sidecar_whose_direct_connect_succeeds_fails(world, monkeypatch):
    sidecar(world, monkeypatch)
    world.host.connect = {"hit": 1, "ifaces": 1, "err": 0}
    assert status(run(world), "sidecar:redis") == "fail"


def test_the_output_has_no_ip_address(world):
    world.host.connect = {"hit": 1, "ifaces": 1, "err": 0}
    world.host.routes["-4"] = "eth0"
    world.host.resolv = "nameserver 192.168.1.1\nnameserver 2001:db8::53\n"
    text = "\n".join(vpn_verify.format_rows(run(world)))
    assert "fail" in text and not IP_RE.search(text), text
    leaky = [vpn_verify.Row("a", "dns", "fail", "got 198.51.100.7 and 2001:db8:0:1::5 here")]
    assert not IP_RE.search("\n".join(vpn_verify.format_rows(leaky)))


def test_no_probe_hard_codes_a_third_party_host():
    text = open(vpn_verify.__file__, encoding="utf-8").read()
    resolvers = (".".join(["1"] * 4), ".".join(["8"] * 4))  # built at runtime: the repo hygiene scan
    assert all(r not in text for r in resolvers) and "cloudflare" not in text.lower()


def test_the_cheap_subset_skips_bypass_and_public_ip(world):
    assert [r.check for r in run(world, checks=vpn_verify.CHEAP)] == ["applied", "route", "dns"]


def test_the_cheap_subset_checks_sidecar_routes_without_a_connect(world, monkeypatch):
    sidecar(world, monkeypatch)
    world.host.connect = {"hit": 1, "ifaces": 1, "err": 0}  # a connect would succeed: the cheap row never tries
    rows = run(world, checks=vpn_verify.CHEAP)
    assert [r.check for r in rows] == ["applied", "route", "dns", "sidecar:redis"]
    assert status(rows, "sidecar:redis") == "ok"
    assert status(run(world), "sidecar:redis") == "fail"  # cs vpn verify still probes the connect


def test_doctor_egress_fails_a_sidecar_with_a_default_route(world, monkeypatch):
    world.rt.host = world.host
    sidecar(world, monkeypatch, "default via 172.20.0.1 dev eth0\n")
    r = preflight.check_vpn_egress(world.rt)
    assert r.status == "fail" and r.data == {"apps": ["a"]} and "sidecar:redis" in r.summary
    assert "cs redeploy a" in r.hint and not IP_RE.search(r.summary)


def test_the_cheap_sidecar_row_reads_no_env_and_resolves_nothing(world, monkeypatch):
    sidecar(world, monkeypatch)
    resolved, envs = [], []
    v = vpn_verify.Verifier(world.rt, world.host, resolve=lambda h, p: resolved.append(h) or RESOLVED)
    real_env = v._env
    monkeypatch.setattr(v, "_env", lambda name: envs.append(name) or real_env(name))
    assert [r.status for r in v.sidecars("a", connect=False)] == ["ok"]
    assert resolved == [] and envs == []  # doctor's path: no env read, no getaddrinfo
    v.sidecars("a")
    assert resolved == ["probe.example.com"] and envs  # cs vpn verify's connect still needs its target


def old_tunnel(world):
    """``b``: a pending joiner (stored on, not on the recorded members) whose main runs in its live old gluetun."""
    rt, old_id = world.rt, "ab" * 32
    member(rt, "b")
    rt.docker.add_container("cs-b-gluetun", project="cs-b", service="b-gluetun", labels=MANAGED,
                            inspect_extra={**RUNNING, "Id": old_id})  # fmt: skip
    rt.docker.add_container("cs-b", project="cs-b", service="b", labels=MANAGED,
                            inspect_extra={"State": {"Running": True, "Pid": 102},
                                           "HostConfig": {"NetworkMode": f"container:{old_id}"}})  # fmt: skip


def by_app(rows, app, check):
    return next(r for r in rows if r.app == app and r.check == check)


def test_an_app_on_its_old_tunnel_gets_its_ipv4_route_checked_and_its_ipv6_skipped(world, monkeypatch):  # M2
    old_tunnel(world)
    asked = []
    monkeypatch.setattr(vpn_verify.Verifier, "_ipv4_only", lambda self, app: asked.append(app) or False)
    # False: the shared tunnel demands IPv6 (or is unset/unparsable, the stricter reading), and nothing has one
    rows = run(world, checks=vpn_verify.CHEAP)
    assert by_app(rows, "a", "route").status == "fail"  # a shared member still needs its IPv6 route
    b = by_app(rows, "b", "route")
    assert (b.status, b.reason) == ("skip", "IPv4 leaves through the tunnel device; on its old tunnel until it "
                                            "joins; IPv6 not checked")  # fmt: skip
    assert asked == ["a"]  # the shared group is never read for b's old tunnel
    world.host.routes["-4"] = "eth0"
    assert by_app(run(world, checks=vpn_verify.CHEAP), "b", "route").status == "fail"  # IPv4 still applies
    world.host.routes["-4"] = None
    assert by_app(run(world, checks=vpn_verify.CHEAP), "b", "route").reason == "no IPv4 route"


def test_doctor_egress_passes_with_an_app_on_its_old_tunnel(world):
    old_tunnel(world)
    world.rt.host = world.host
    assert preflight.check_vpn_egress(world.rt).status == "ok"


def test_doctor_egress(world):
    world.rt.host = world.host
    assert preflight.check_vpn_egress(world.rt).status == "ok"
    world.host.resolv = "nameserver 127.0.0.11\n"
    r = preflight.check_vpn_egress(world.rt)
    assert r.status == "fail" and r.data == {"apps": ["a"]} and not IP_RE.search(r.summary)


def test_the_job_fails_when_a_check_fails(world):
    world.rt.host = world.host
    ctx = SimpleNamespace(runtime=world.rt, log=lambda line: None)
    vpn_verify._job(ctx, {})
    world.host.resolv = "nameserver 127.0.0.11\n"
    with pytest.raises(RuntimeError, match="1 VPN check"):
        vpn_verify._job(ctx, {})


# --- lan_subnets and Portainer ---------------------------------------------------------------


@pytest.mark.parametrize(("net", "ok"), [("10.0.0.0/8", False), ("192.168.0.0/16", True), ("192.168.1.0/24", True),
                                          ("172.16.0.0/12", False), ("2001:db8::/32", False)])
def test_lan_subnet_prefix_floor(net, ok):
    try:
        vpn.VpnOptions.model_validate({"lan_subnets": [net]})
    except ValueError:
        assert not ok
    else:
        assert ok


def test_a_wide_prefix_is_refused_with_a_clear_message():
    with pytest.raises(ValueError, match="/48 or longer"):
        vpn._private_net("2001:db8::/32")
    with pytest.raises(ValueError, match="/16 or longer"):
        vpn._private_net("10.0.0.0/8")


def test_lan_subnet_warnings_name_the_entry_not_the_address():
    group = {"enabled": True, "lan_subnets": ["192.168.1.0/24", "10.20.0.0/16", "10.99.0.0/24"]}
    out = vpn.warnings(SimpleNamespace(id="qbittorrent"), group, "192.168.1.1", ["10.20.1.0/24"])
    assert len(out) == 2 and "lan_subnets[0]" in out[0] and "gateway" in out[0] and "lan_subnets[1]" in out[1]
    assert not IP_RE.search(" ".join(out))
    assert vpn.warnings(SimpleNamespace(id="x"), {"lan_subnets": ["192.168.1.0/24"]}, "192.168.1.1") == []


def test_portainer_with_a_vpn_warns_in_the_saved_options(bundled):
    install(bundled, "portainer")
    records.upsert_app(bundled.db, "vpn", options={"vpn": {"provider": "mullvad", "type": "wireguard",
                       "wireguard_addresses": ["10.64.0.2/32"]}}, exposure="internal", auth_mode="none")  # fmt: skip
    bundled.secrets.set("vpn.wireguard_private_key", "wg-key-synthetic-0001", kind="password", owner_app="vpn")
    body = {"vpn": {"enabled": True}}  # the shared tunnel is the only one
    m = bundled.registry.get("portainer")
    assert not options.validate(bundled, m, body)
    assert vpn.PORTAINER_WARNING in options.store(bundled, m, body)["warnings"]


def test_cli_verify_help(capsys):
    from stackhull.cli.parser import build_parser

    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["vpn", "verify", "--help"])
    assert exc.value.code == 0 and "--target" in capsys.readouterr().out


def _tunnel_env(w, addresses, saved):
    """Re-add the shared gluetun running with ``addresses`` while ``saved`` are the stored settings."""
    env = ["HEALTH_TARGET_ADDRESS=probe.example.com:443"]
    if addresses is not None:
        env.append("WIREGUARD_ADDRESSES=" + addresses)
    w.rt.docker.remove_container("cs-vpn-gluetun")
    w.rt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun", labels=MANAGED, env=env,
                              inspect_extra=RUNNING)  # fmt: skip
    public(w.rt, "203.0.113.7")
    row = records.get_app(w.rt.db, vpn.SHARED_ID)
    records.upsert_app(w.rt.db, vpn.SHARED_ID, options={**row.options, "vpn": saved}, exposure="internal",
                       auth_mode="none")  # fmt: skip


V4_SAVED = {"provider": "custom", "type": "wireguard", "wireguard_addresses": ["192.0.2.2/32"]}
V6_SAVED = {**V4_SAVED, "wireguard_addresses": ["192.0.2.2/32", "2001:db8::2/128"]}


def test_pending_ipv6_settings_do_not_demand_a_route_from_a_running_ipv4_only_tunnel(world):
    _tunnel_env(world, "192.0.2.2/32", V6_SAVED)
    assert status(run(world), "route") == "ok"


def test_a_running_ipv6_tunnel_demands_the_route_even_when_the_saved_settings_are_ipv4_only(world):
    _tunnel_env(world, "192.0.2.2/32, 2001:db8::2/128", V4_SAVED)
    rows = run(world)
    assert status(rows, "route") == "fail"
    assert "no IPv6 route" in next(r.reason for r in rows if r.check == "route")
    world.host.routes["-6"] = "tun0"
    assert status(run(world), "route") == "ok"


@pytest.mark.parametrize("addresses", [None, "", "not-an-address"])
def test_an_unreadable_running_env_falls_back_to_the_stored_settings(world, addresses):
    _tunnel_env(world, addresses, V6_SAVED)
    assert status(run(world), "route") == "fail"  # stored IPv6: a route is demanded
    _tunnel_env(world, addresses, V4_SAVED)
    assert status(run(world), "route") == "ok"


# --- ULA LAN subnets, the StackHull-network confirm and the v6 gateway warning --------------------


def test_a_ula_lan_subnet_is_private_and_a_global_or_link_local_one_is_not():
    assert vpn._private_net("fd12:3456:789a::/64") == "fd12:3456:789a::/64"
    assert vpn._private_net("fd00:1234::/48") == "fd00:1234::/48"
    for bad in ("2001:db8::/64", "fe80::/64"):
        with pytest.raises(ValueError) as exc:
            vpn._private_net(bad)
        assert "RFC 1918" in str(exc.value) and "RFC 4193" in str(exc.value)
    with pytest.raises(ValueError, match="global IPv6 prefix would let the app bypass the VPN"):
        vpn._private_net("2001:db8::/64")
    with pytest.raises(ValueError, match="/48 or longer"):
        vpn._private_net("fd00::/8")


def test_unacknowledged_lan_subnets_names_only_newly_added_broad_entries():
    cs = ["10.20.1.0/24", "fd12:3456:789a::/64"]

    def need(group, stored):
        return vpn.unacknowledged_lan_subnets(group, stored, cs)

    assert need({"enabled": True, "lan_subnets": ["10.0.0.0/8"]}, {}) == ["vpn.lan_subnets[0]"]
    assert need({"enabled": True, "lan_subnets": ["10.0.0.0/8"]},
                {"lan_subnets": ["10.0.0.0/8"]}) == []  # a stored broad entry never re-asks
    assert need({"enabled": True, "lan_subnets": ["192.168.1.0/24"]}, {}) == []  # gateway only
    assert need({"enabled": True, "lan_subnets": ["fd12:3456:789a::/48"]}, {}) == ["vpn.lan_subnets[0]"]
    assert need({"enabled": True, "lan_subnets": ["10.0.0.0/8"]},
                {"lan_subnets": ["not-a-network"]}) == ["vpn.lan_subnets[0]"]  # stored garbage is ignored


def test_a_v6_lan_subnet_that_contains_the_v6_gateway_warns():
    group = {"enabled": True, "lan_subnets": ["fd00:1::/48", "fd00:2::/48"]}
    out = vpn.warnings(SimpleNamespace(id="qbittorrent"), group, gateway6="fd00:1::1")
    assert len(out) == 1 and "lan_subnets[0]" in out[0] and "gateway" in out[0]
    assert vpn.warnings(SimpleNamespace(id="x"), group, gateway6="fd00:3::1") == []
