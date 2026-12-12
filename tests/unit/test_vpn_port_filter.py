"""Gluetun's port filter (``/iptables/post-rules.txt``): computation, golden text, reconcile, doctor."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_shared_vpn import member
from test_shared_vpn import srt as _srt
from test_vpn_stack_nets import GROUP, SECRETS, layout

from stackhull.apps import vpn
from stackhull.core import checks
from stackhull.docker.controller import ExecResult
from stackhull.lifecycle import shared_vpn, stack_net
from stackhull.net import preflight
from stackhull.render import port_filter as pf
from stackhull.render.compose import SharedMember, render_shared_vpn

srt = _srt
CORE = ("10.0.0.0/24", "fd00:0:0:1::/80")
ARR = ("10.1.0.0/24", "fd00:0:0:2::/80")
DL = ("10.2.0.0/24", None)  # a v6-off network
SUBNETS = {"core": CORE, "cs-arr": ARR, "cs-dl": DL}


@pytest.fixture(autouse=True)
def _mounts(monkeypatch):
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)


def ports(nets):
    return {n.name: sorted(n.ports) for n in nets}


def test_home_only_member_opens_its_ports_on_that_net_and_core_gets_control():
    got = pf.compute([(("cs-arr",), {8080})], SUBNETS, "core")
    assert ports(got) == {"core": [8000, 8080], "cs-arr": [8080]}


def test_cross_stack_link_opens_the_ports_on_both_nets():
    got = pf.compute([(("cs-arr", "cs-dl"), {8080, 9000})], SUBNETS, "core")
    assert ports(got) == {"core": [8000, 8080, 9000], "cs-arr": [8080, 9000], "cs-dl": [8080, 9000]}


def test_two_members_with_different_nets_and_ports():
    got = pf.compute([(("cs-arr",), {8080}), (("cs-dl",), {7000}), (("cs-arr", "cs-dl"), {6000})], SUBNETS, "core")
    assert ports(got) == {"core": [6000, 7000, 8000, 8080], "cs-arr": [6000, 8080], "cs-dl": [6000, 7000]}


def test_core_carries_the_union_of_member_ports_each_stack_net_only_its_own():
    got = pf.compute([(("cs-arr",), {8080}), (("cs-dl",), {7000})], SUBNETS, "core")
    assert ports(got) == {"core": [7000, 8000, 8080], "cs-arr": [8080], "cs-dl": [7000]}


def test_ipv4_only_tunnel_gets_no_ip6tables_lines(srt):
    ms = [SharedMember("a", nets=("cs-arr",), ports=frozenset({8080}))]
    nets = pf.compute([(m.nets, m.ports) for m in ms], SUBNETS, "core")
    assert "ip6tables" in pf.render(nets)
    v4 = {**GROUP, "wireguard_addresses": ["10.64.0.2/32"]}
    assert vpn.ipv4_only(vpn.VpnOptions.model_validate({**v4, "enabled": True}))
    r = render_shared_vpn(v4, ms, srt.settings, SECRETS, port_filter=nets, files_dir="/s/vpn/files")
    text = r.files["post-rules.txt"]
    assert "ip6tables" not in text and "neighbour" not in text and " -s 10.1.0.0/24 -p tcp" in text
    assert pf.render(pf.without_v6(nets)) == text


def test_legacy_member_lives_on_core_with_the_control_port():
    assert ports(pf.compute([((), {8080})], SUBNETS, "core")) == {"core": [8000, 8080]}


def test_a_member_holding_8000_moves_the_control_port_to_18000():
    # gluetun moves its control listener to 18000 when a member holds 8000 (apps.vpn.MOVED_LISTENERS)
    assert ports(pf.compute([(("cs-arr",), {8000})], SUBNETS, "core")) == {
        "core": [8000, 18000], "cs-arr": [8000]}


def test_a_member_holding_9999_alone_also_moves_the_control_port():
    # the trigger is RESERVED_PORTS = {8000, 9999}, so a lone 9999 holder (stash) moves the control
    # API too; keying on 8000 alone would list a dead port and omit the live one
    assert ports(pf.compute([(("cs-arr",), {9999})], SUBNETS, "core")) == {
        "core": [9999, 18000], "cs-arr": [9999]}


def test_no_members_no_filter_and_unknown_subnet_is_left_out():
    assert pf.compute([], SUBNETS, "core") == ()
    assert pf.render(()) == ""
    assert ports(pf.compute([(("cs-x",), {1})], SUBNETS, "core")) == {"core": [1, 8000]}


def test_text_is_order_independent_and_structurally_safe():
    nets = pf.compute([(("cs-arr",), {8080}), (("cs-dl",), {8080, 7000})], SUBNETS, "core")
    text = pf.render(nets)
    assert text == pf.render(list(reversed(nets)))
    assert text.count("neighbour-solicitation") == 1 and text.count("neighbour-advertisement") == 1
    assert "-j CS_IN" not in text and " -N " not in text  # no chain; a re-run must not abort the file
    assert "-A " not in text and "||" not in text and ">" not in text  # argv only: no shell syntax, no appends
    assert " -i " not in text  # subnet match only, never an interface name
    rules = [ln for ln in text.splitlines() if ln.startswith(("iptables ", "ip6tables "))]
    assert rules and all(ln.startswith(("iptables -I INPUT 1 ", "ip6tables -I INPUT 1 ")) for ln in rules)
    accepts = [ln for ln in text.splitlines() if ln.endswith("-j ACCEPT")]
    nd = [ln for ln in accepts if "ipv6-icmp" in ln]
    port_accepts = [ln for ln in accepts if "--dports" in ln]
    assert len(nd) == 2 and all("--hl-eq 255" in ln for ln in nd)
    assert port_accepts and all("--dports " in ln for ln in port_accepts)  # never a whole-subnet ACCEPT
    assert len(port_accepts) == sum(1 for n in nets for sub in (n.v4, n.v6) if sub and n.ports)
    # insertion order: the allowed-port ACCEPT must end up above its DROP (file read bottom-up: last line is INPUT 1)
    order = list(reversed([ln for ln in text.splitlines() if ln.startswith("iptables ")]))
    for sub in ("10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24"):
        acc = next(i for i, ln in enumerate(order) if f"-s {sub} " in ln and ln.endswith("-j ACCEPT"))
        drop = next(i for i, ln in enumerate(order) if f"-s {sub} -j DROP" in ln)
        assert acc < drop, sub


def test_golden_exact():
    nets = pf.compute([(("cs-arr",), {8080}), (("cs-dl",), {8080, 7000})], SUBNETS, "core")
    assert pf.render(nets) == (
        "# Stackhull port filter (WP-294): on each joined network only its members' TCP ports are open; do not edit\n"
        "# core: tcp 7000,8000,8080\n# cs-arr: tcp 8080\n# cs-dl: tcp 7000,8080\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW,INVALID -s 10.2.0.0/24 -j DROP\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW -s 10.2.0.0/24 -p tcp -m multiport --dports 7000,8080 -j ACCEPT\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW,INVALID -s 10.1.0.0/24 -j DROP\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW -s 10.1.0.0/24 -p tcp -m multiport --dports 8080 -j ACCEPT\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW,INVALID -s 10.0.0.0/24 -j DROP\n"
        "iptables -I INPUT 1 -m conntrack --ctstate NEW -s 10.0.0.0/24 -p tcp -m multiport --dports 7000,8000,8080 -j ACCEPT\n"
        "ip6tables -I INPUT 1 -m conntrack --ctstate NEW,INVALID -s fd00:0:0:2::/80 -j DROP\n"
        "ip6tables -I INPUT 1 -m conntrack --ctstate NEW -s fd00:0:0:2::/80 -p tcp -m multiport --dports 8080 -j ACCEPT\n"
        "ip6tables -I INPUT 1 -m conntrack --ctstate NEW,INVALID -s fd00:0:0:1::/80 -j DROP\n"
        "ip6tables -I INPUT 1 -m conntrack --ctstate NEW -s fd00:0:0:1::/80 -p tcp -m multiport --dports 7000,8000,8080 -j ACCEPT\n"
        "ip6tables -I INPUT 1 -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT\n"
        "ip6tables -I INPUT 1 -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT\n"
    )


def test_v4_only_has_no_ip6tables_lines_and_no_nd_accepts():
    text = pf.render(pf.compute([(("cs-dl",), {7000})], {"core": ("10.0.0.0/24", None), "cs-dl": DL}, "core"))
    assert "ip6tables" not in text and "neighbour" not in text
    assert " -s 10.2.0.0/24 -j DROP" in text and " -s 10.2.0.0/24 -p tcp" in text


def test_a_net_with_no_ports_is_dropped_without_an_empty_multiport_rule():
    got = pf.compute([(("cs-arr",), set())], SUBNETS, "core")  # a member that listens on nothing
    text = pf.render(got)
    assert " -s 10.1.0.0/24 -j DROP" in text
    assert "# cs-arr: no open ports (all dropped)" in text
    assert "--dports  -j" not in text and "--dports \n" not in text
    assert " -s 10.1.0.0/24 -p tcp" not in text  # no ACCEPT line for an empty set: it would abort gluetun


def test_live_rules_parses_iptables_s_input_and_ignores_foreign_rules():
    out = ("-P INPUT DROP\n-A INPUT -m conntrack --ctstate NEW,INVALID -s 10.1.0.0/24 -j DROP\n"
           "-A INPUT -m conntrack --ctstate NEW -s 10.1.0.0/24 -p tcp -m tcp -m multiport --dports 8080,9000 -j ACCEPT\n"
           "-A INPUT -m conntrack --ctstate NEW -s 10.0.0.0/24 -p tcp -m tcp --dports 8000 -j ACCEPT\n"
           "-A INPUT -m conntrack --ctstate NEW,INVALID -s 10.9.0.0/24 -p tcp -m multiport --dports 8080 -j RETURN\n"
           "-A INPUT -d 10.0.0.0/24 -i eth3 -j ACCEPT\n")  # fmt: skip
    assert pf.live_rules(out) == {"10.1.0.0/24": ({8080, 9000}, True), "10.0.0.0/24": ({8000}, False)}
    # a pre-review RETURN rule is not an allowed-port rule (it applies INPUT's DROP policy and breaks members)
    assert "10.9.0.0/24" not in pf.live_rules(out)



def test_more_than_15_ports_are_split_into_multiport_chunks_all_above_the_drop():
    # iptables' multiport takes at most 15 ports ("too many ports specified", verified on gluetun v3.41.3);
    # one failing line aborts gluetun's file and kills the tunnel. Core carries every member's ports + control.
    many = set(range(9001, 9018))  # 17 member ports -> core holds 18 with the control port
    text = pf.render(pf.compute([(("cs-arr",), many)], SUBNETS, "core"))
    for cmd, sub in (("iptables", "10.0.0.0/24"), ("iptables", "10.1.0.0/24"), ("ip6tables", "fd00:0:0:1::/80")):
        lines = [ln for ln in text.splitlines() if ln.startswith(f"{cmd} ") and f"-s {sub} " in ln]
        accepts = [ln for ln in lines if ln.endswith("-j ACCEPT")]
        got = [p for ln in accepts for p in ln.split("--dports ")[1].split()[0].split(",")]
        assert all(len(ln.split("--dports ")[1].split()[0].split(",")) <= pf.MULTIPORT_MAX for ln in accepts)
        assert len(accepts) == 2 and len(got) == len(set(got))  # no port twice, nothing lost
        want = many | ({pf.CONTROL_PORT} if sub in ("10.0.0.0/24", "fd00:0:0:1::/80") else set())
        assert {int(p) for p in got} == want
        # emitted after the DROP, so each chunk is inserted ABOVE it (the file is read bottom-up: last line = INPUT 1)
        drop = next(i for i, ln in enumerate(lines) if ln.endswith("-j DROP"))
        assert all(lines.index(ln) > drop for ln in accepts)
    # live_rules unions the chunks back into one port set per subnet (the doctor's view)
    live = "\n".join("-A INPUT " + ln.split(" -I INPUT 1 ", 1)[1] for ln in text.splitlines() if ln.startswith("iptables "))
    assert pf.live_rules(live)["10.0.0.0/24"] == (many | {pf.CONTROL_PORT}, True)


def test_exactly_15_ports_stay_one_line_so_existing_files_are_byte_identical():
    fifteen = set(range(9001, 9016))
    text = pf.render(pf.compute([(("cs-arr",), fifteen)], SUBNETS, "core"))
    arr = [ln for ln in text.splitlines() if ln.startswith("iptables ") and "-s 10.1.0.0/24 " in ln and "ACCEPT" in ln]
    core = [ln for ln in text.splitlines() if ln.startswith("iptables ") and "-s 10.0.0.0/24 " in ln and "ACCEPT" in ln]
    head = "iptables -I INPUT 1 -m conntrack --ctstate NEW -s {} -p tcp -m multiport --dports {} -j ACCEPT"
    assert arr == [head.format("10.1.0.0/24", ",".join(map(str, range(9001, 9016))))]  # the older line, exactly
    assert core == [head.format("10.0.0.0/24", "8000," + ",".join(map(str, range(9001, 9015)))),
                    head.format("10.0.0.0/24", "9015")]  # 16 with the control port: 15 + 1, sorted  # fmt: skip


def test_live_rules_reads_the_real_iptables_s_print_order():
    # iptables -S prints the state set in kernel bit order, so the rendered ``--ctstate NEW,INVALID`` DROP
    # comes back as ``--ctstate INVALID,NEW``, with the match options reordered too (print format verified on
    # gluetun v3.41.3, iptables v1.8.11 nf_tables; ports here are synthetic). The last-inserted chunk prints first.
    out = ("-P INPUT DROP\n"
           "-A INPUT -s 10.1.0.0/24 -p tcp -m conntrack --ctstate NEW -m multiport --dports 16 -j ACCEPT\n"
           "-A INPUT -s 10.1.0.0/24 -p tcp -m conntrack --ctstate NEW -m multiport"
           " --dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 -j ACCEPT\n"
           "-A INPUT -s 10.1.0.0/24 -m conntrack --ctstate INVALID,NEW -j DROP\n"
           "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")  # fmt: skip
    assert pf.live_rules(out) == {"10.1.0.0/24": (set(range(1, 17)), True)}
    v6 = ("-A INPUT -s fd00:0:0:2::/80 -p tcp -m conntrack --ctstate NEW -m multiport --dports 8080 -j ACCEPT\n"
          "-A INPUT -s fd00:0:0:2::/80 -m conntrack --ctstate INVALID,NEW -j DROP\n")  # fmt: skip
    assert pf.live_rules(v6) == {"fd00:0:0:2::/80": ({8080}, True)}


@pytest.mark.parametrize("line", [
    "-A INPUT -s 10.2.0.0/24 -m conntrack --ctstate NEW,RELATED,ESTABLISHED -j DROP",  # not our DROP's set
    "-A INPUT -s 10.2.0.0/24 -m conntrack --ctstate NEW -j DROP",  # NEW only: INVALID would pass
    "-A INPUT -s 10.2.0.0/24 -m conntrack ! --ctstate NEW -j DROP",  # negated
    "-A INPUT -s 10.2.0.0/24 -p tcp -m conntrack --ctstate NEW,RELATED -m multiport --dports 22 -j ACCEPT",
    "-A INPUT -s 10.2.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j DROP",
])  # fmt: skip
def test_live_rules_ignores_look_alike_rules(line):
    """A look-alike must never make the doctor see a DROP or an allowed port that this module did not write."""
    assert pf.live_rules(line + "\n") == {}


def test_render_mounts_the_file_read_only_and_hash_follows_it(srt):
    ms = [SharedMember("a", nets=("cs-arr",), ports=frozenset({8080}))]
    nets = pf.compute([(m.nets, m.ports) for m in ms], SUBNETS, "core")
    one = render_shared_vpn(GROUP, ms, srt.settings, SECRETS, port_filter=nets, files_dir="/s/vpn/files")
    g = yaml.safe_load(one.compose_yaml)["services"][vpn.SHARED_SERVICE]
    (mount,) = g["volumes"]
    assert mount["source"] == "/s/vpn/files/post-rules.txt" and mount["target"] == "/iptables/post-rules.txt"
    assert mount["read_only"] is True and set(one.files) == {"post-rules.txt"}
    nets2 = pf.compute([(("cs-arr",), {8080, 8081})], SUBNETS, "core")
    two = render_shared_vpn(GROUP, ms, srt.settings, SECRETS, port_filter=nets2, files_dir="/s/vpn/files")
    assert one.render_hash != two.render_hash
    none = render_shared_vpn(GROUP, ms, srt.settings, SECRETS)
    assert "volumes" not in yaml.safe_load(none.compose_yaml)["services"][vpn.SHARED_SERVICE] and none.files == {}


def _stored(srt, monkeypatch, homes):
    stack_net.allocate_all(srt)
    layout(monkeypatch, homes)


def test_reconcile_writes_the_file_and_restarts_only_when_it_changes(srt, monkeypatch):
    net = srt.settings.network.model_copy(update={"v4_subnet": "10.77.0.0/24", "v6_mode": "off"})
    srt.settings = srt.settings.model_copy(update={"network": net})
    ctx = StubCtx(srt)
    member(srt, "a")
    layout(monkeypatch, {})
    assert shared_vpn.reconcile(ctx, "a") is not None
    f = srt.paths.stacks / "vpn" / "files" / "post-rules.txt"
    assert f.is_file() and "-s 10.77.0.0/24 -p tcp" in f.read_text() and "ip6tables" not in f.read_text()
    assert shared_vpn.reconcile(ctx, None) is None  # nothing moved: no restart
    calls = len(srt.docker.calls)
    real = shared_vpn.port_filter
    monkeypatch.setattr(shared_vpn, "port_filter", lambda rt, ms: tuple(
        pf.FilterNet(n.name, n.v4, n.v6, n.ports | {4242}) for n in real(rt, ms)))
    assert shared_vpn.reconcile(ctx, None) is not None  # the file changed: gluetun is re-created
    assert "4242" in f.read_text()
    assert [c for c in srt.docker.calls[calls:] if c.method in ("compose_up", "compose_recreate")]


def test_stack_net_member_gets_its_net_in_the_filter(srt, monkeypatch):
    member(srt, "a")
    _stored(srt, monkeypatch, {"a": "cs-downloads"})
    ms = [shared_vpn._member(srt, "a")]
    got = shared_vpn.port_filter(srt, ms)
    names = {n.name for n in got}
    assert "cs-downloads" in names and all(not (n.name == "cs-downloads" and pf.CONTROL_PORT in n.ports) for n in got)
    row = stack_net.get_by_name(srt.db, "cs-downloads")
    assert {n.name: n.v4 for n in got}["cs-downloads"] == row["v4_subnet"]


def _sidecar_rows(srt, app_id, *subnets):
    for fam, sub in (("v4" if ":" not in s else "v6", s) for s in subnets):
        srt.db.connection().execute(
            "INSERT INTO addresses(app_id, container, network, family, address, created_at) VALUES (?,?,?,?,?,?)",
            (app_id, vpn.SIDECAR_NET_CONTAINER, vpn.sidecar_network(app_id), fam, sub, "2026-01-01T00:00:00"))  # fmt: skip


def test_a_members_sidecar_net_opens_its_ports_and_nothing_else(srt, monkeypatch):
    member(srt, "a")
    _stored(srt, monkeypatch, {"a": "cs-downloads"})
    _sidecar_rows(srt, "a", "10.98.7.0/24")  # paperless's gotenberg/tika net: joined by gluetun
    ms = [SharedMember("a", ports=frozenset({8080}), sidecar_net="cs-a-vpn", nets=("cs-downloads",))]
    got = ports(shared_vpn.port_filter(srt, ms))
    assert got["cs-a-vpn"] == [8080]  # the member's own ports, never another member's
    assert got["cs-downloads"] == [8080] and 8000 in got[srt.settings.network.name]
    text = pf.render(shared_vpn.port_filter(srt, ms))
    assert " -s 10.98.7.0/24 -p tcp -m multiport --dports 8080 -j ACCEPT" in text
    assert " -s 10.98.7.0/24 -j DROP" in text


def test_a_sidecar_net_with_no_stored_subnet_is_left_out_of_the_filter(srt, monkeypatch):
    member(srt, "a")
    _stored(srt, monkeypatch, {"a": "cs-downloads"})
    ms = [SharedMember("a", ports=frozenset({8080}), sidecar_net="cs-a-vpn", nets=("cs-downloads",))]
    got = shared_vpn.port_filter(srt, ms)  # fail safe: no subnet, no rule (the doctor reports it unfiltered)
    assert "cs-a-vpn" not in {n.name for n in got}
    assert ports(got)["cs-downloads"] == [8080]


# ---- doctor ----------------------------------------------------------------------------------------------------


def _doctor_env(srt, monkeypatch, *, mounts, execs, networks=()):
    member(srt, "a")
    layout(monkeypatch, {"a": "cs-arr"})
    stack_net.allocate_all(srt)
    for n in networks:  # the live network the tunnel joined (a test may have created it with other subnets first)
        if n not in srt.docker.networks:
            row = stack_net.get_by_name(srt.db, n)
            srt.docker.add_network(n, subnets=[row["v4_subnet"]] if row and row["v4_subnet"] else [])
    shared_vpn._record(srt, ["a"])
    want = shared_vpn.port_filter(srt, [shared_vpn._member(srt, "a")])
    srt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service="gluetun",
                             labels={"io.stackhull.managed": "true"}, networks=list(networks),
                             inspect_extra={"Mounts": mounts})
    srt.docker.set_health(vpn.SHARED_CONTAINER, "healthy")
    for cmd, res in execs(want).items():
        srt.docker.script_exec(vpn.SHARED_CONTAINER, (cmd, "-S", "INPUT"), res)
    return want


def _live(want, pick, drop=None, no_drop=False, verdict="ACCEPT"):
    lines = []
    guard = "--ctstate NEW" if verdict == "ACCEPT" else "--ctstate NEW,INVALID"
    for n in want:
        if sub := pick(n):
            p = sorted(n.ports - ({drop} if drop else set()))
            if p:
                lines.append(f"-A INPUT -m conntrack {guard} -s {sub} -p tcp -m multiport"
                             f" --dports {','.join(map(str, p))} -j {verdict}")  # fmt: skip
            if not no_drop:
                lines.append(f"-A INPUT -m conntrack --ctstate NEW,INVALID -s {sub} -j DROP")
    return ExecResult(0, "\n".join(lines) + "\n", "")


RO = [{"Destination": pf.MOUNT, "RW": False}]


def test_doctor_ok_when_mounted_and_chains_hold_the_member_ports(srt, monkeypatch):
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4), "ip6tables": _live(want, lambda n: n.v6)}

    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs)
    r = preflight.check_vpn_port_filter(srt)
    assert r.id == "vpn.port_filter" and r.status == "ok", r.summary


def test_doctor_fails_when_a_member_port_is_missing_live(srt, monkeypatch):
    def execs(want):
        port = max(next(n for n in want if n.name == "cs-arr").ports)
        return {"iptables": _live(want, lambda n: n.v4, drop=port), "ip6tables": _live(want, lambda n: n.v6)}

    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs)
    r = preflight.check_vpn_port_filter(srt)
    assert r is not None and r.status == "fail" and "unreachable" in r.summary


def test_doctor_fails_when_the_live_filter_is_empty_with_members_present(srt, monkeypatch):
    # an installed-but-not-enforced file (a re-run aborted it, the chain is orphaned) must FAIL, not warn:
    # every port of every joined subnet is open.
    def execs(want):
        empty = ExecResult(0, "-P INPUT DROP\n", "")
        return {"iptables": empty, "ip6tables": empty}

    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs)
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "does not enforce" in r.summary and "no rule" in r.summary
    assert "Restart" in (r.hint or "")


def test_doctor_fails_when_a_net_has_an_accept_without_its_drop(srt, monkeypatch):
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4, no_drop=True), "ip6tables": _live(want, lambda n: n.v6)}

    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs)
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "not dropped" in r.summary


def test_doctor_fails_when_the_live_filter_still_uses_the_pre_review_return_rule(srt, monkeypatch):
    # RETURN in the built-in INPUT chain applies gluetun's DROP policy -- every member port is dead
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4, verdict="RETURN"),
                "ip6tables": _live(want, lambda n: n.v6, verdict="RETURN")}

    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs)
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "no allowed-port rule" in r.summary


def test_doctor_fails_when_gluetun_joined_a_net_the_filter_does_not_cover(srt, monkeypatch):
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4), "ip6tables": _live(want, lambda n: n.v6)}

    srt.docker.add_network("cs-a-vpn")
    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs, networks=("cs-a-vpn",))
    r = preflight.check_vpn_port_filter(srt)  # a sidecar net with no stored subnet is joined but unfiltered
    assert r.status == "fail" and "cs-a-vpn" in r.summary and "sidecar" in r.summary


def test_doctor_fails_when_a_joined_networks_subnet_has_drifted(srt, monkeypatch):
    # a recreated stack network can move to a new subnet; the filter would then open the OLD one
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4), "ip6tables": _live(want, lambda n: n.v6)}

    srt.docker.add_network("cs-arr", subnets=["10.244.0.0/24"])
    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs, networks=("cs-arr",))
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "cs-arr" in r.summary and "the filter uses" in r.summary


def test_doctor_fails_when_a_joined_net_gained_an_address_family(srt, monkeypatch):
    # a v4-only stack net recreated dual-stack has NO rule for its new v6 subnet -- that whole subnet
    # would stay open even though every rule the filter carries still matches
    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4), "ip6tables": _live(want, lambda n: n.v6)}

    net = srt.settings.network.model_copy(update={"v6_mode": "off"})  # the render saw IPv4 only
    srt.settings = srt.settings.model_copy(update={"network": net})
    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs, networks=("cs-arr",))
    srt.docker.networks["cs-arr"]["IPAM"]["Config"].append(  # the live network grew a v6 pool after the render
        {"Subnet": "fd00:0:0:99::/80", "Gateway": "fd00:0:0:99::1"})  # fmt: skip
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "cs-arr" in r.summary and "no IPv6 rule" in r.summary


def test_doctor_fails_when_members_exist_but_no_subnet_is_known(srt, monkeypatch):
    # an empty filter with members present is not "nothing to check": nothing is filtered
    _doctor_env(srt, monkeypatch, mounts=RO, execs=lambda w: {})
    monkeypatch.setattr(shared_vpn, "port_filter", lambda rt, ms: ())
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "fail" and "known subnet" in r.summary


def test_doctor_warns_when_a_joined_net_has_only_ipv6_subnets(srt, monkeypatch):
    # an IPv4-only tunnel cannot filter a v6-only network; flag it instead of silently passing
    srt.settings = srt.settings.model_copy(
        update={"network": srt.settings.network.model_copy(update={"v6_mode": "off"})})

    def execs(want):
        return {"iptables": _live(want, lambda n: n.v4)}

    srt.docker.add_network("cs-a-vpn", subnets=["fd00:9::/64"], enable_ipv6=True)
    _doctor_env(srt, monkeypatch, mounts=RO, execs=execs, networks=("cs-a-vpn",))
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "warn" and "only IPv6" in r.summary


def test_doctor_never_crashes_on_a_daemon_error(srt, monkeypatch):
    from stackhull.docker.controller import DockerUnavailable

    def boom(*_a, **_k):
        raise DockerUnavailable("daemon gone")

    _doctor_env(srt, monkeypatch, mounts=RO, execs=lambda w: {})
    monkeypatch.setattr(srt.docker, "inspect_container", boom)
    assert preflight.check_vpn_port_filter(srt) is None


def test_doctor_warns_when_mount_is_missing_or_writable(srt, monkeypatch):
    _doctor_env(srt, monkeypatch, mounts=[{"Destination": pf.MOUNT, "RW": True}], execs=lambda w: {})
    r = preflight.check_vpn_port_filter(srt)
    assert r.status == "warn" and "read-only" in r.summary


def test_doctor_skips_while_the_tunnel_is_still_starting(srt, monkeypatch):
    # a starting container has not applied its rules yet; vpn.shared reports it, this check must not FAIL
    _doctor_env(srt, monkeypatch, mounts=RO, execs=lambda w: {})
    srt.docker.set_health(vpn.SHARED_CONTAINER, "starting")
    assert preflight.check_vpn_port_filter(srt) is None


def test_doctor_is_registered_for_the_doctor_phase_and_skips_without_members(srt):
    assert checks._REGISTRY["vpn.port_filter"].phases == {"doctor"}
    ctx = SimpleNamespace(db=srt.db, registry=srt.registry, settings=srt.settings, docker=srt.docker)
    assert preflight.check_vpn_port_filter(ctx) is None
