"""The read-only local config check (listener + host firewall), the ladder's last rung."""

from __future__ import annotations

import json

import pytest
from _forward_helpers import widen

from stackhull.net import forward_config

SS = """\
udp   UNCONN 0 0       0.0.0.0:853       0.0.0.0:*  users:(("docker-proxy",pid=10,fd=4))
udp   UNCONN 0 0          [::]:853          [::]:*  users:(("docker-proxy",pid=11,fd=4))
tcp   LISTEN 0 4096  127.0.0.1:2222      0.0.0.0:*  users:(("sshd",pid=12,fd=3))
tcp   LISTEN 0 4096   [fd00::5]:2223        [::]:*  users:(("x",pid=13,fd=3))
tcp   LISTEN 0 4096 [2001:db8::10]:2224     [::]:*  users:(("x",pid=14,fd=3))
tcp   LISTEN 0 4096 192.168.1.5:2225     0.0.0.0:*  users:(("x",pid=15,fd=3))
"""


class Host:
    def __init__(self, ss=SS, ipt4="", ipt6="", nft=None, daemon=None):
        self.out = {"ss": ss, "iptables": ipt4, "ip6tables": ipt6, "nft": nft}
        self.daemon = daemon
        self.calls = []

    def run(self, argv):
        self.calls.append(argv)
        text = self.out.get(argv[0])
        return None if text is None else (0, text)

    def read_text(self, path):
        return json.dumps(self.daemon) if path == "/etc/docker/daemon.json" and self.daemon is not None else None


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


def _check(host, proto, port, fam, own=()):
    return forward_config.LocalCheck(host, {4: ["eth0"], 6: ["eth0"]}).check(proto, port, fam, set(own))


def test_a_wildcard_listener_is_config_ok_on_both_families():
    assert _check(Host(), "udp", 853, 4) == ("config_ok", None)
    assert _check(Host(), "udp", 853, 6) == ("config_ok", None)


def test_listener_problems_are_config_bad_with_the_reason():
    assert _check(Host(), "tcp", 2222, 4, own={"192.168.1.5"}) == ("config_bad", "lan_only")  # loopback only
    assert _check(Host(), "tcp", 2223, 6, own={"fd00::5"}) == ("config_bad", "lan_only")  # a ULA is not global
    assert _check(Host(), "tcp", 2224, 6, own={"2001:db8::10"}) == ("config_ok", None)
    assert _check(Host(), "tcp", 2225, 4, own={"192.168.1.5"}) == ("config_ok", None)  # v4: the bind itself only
    assert _check(Host(), "tcp", 9999, 4) == ("config_bad", "not_listening")


def test_no_userland_proxy_makes_a_missing_listener_unknown():
    host = Host(daemon={"userland-proxy": False}, ipt4=None, ipt6=None)
    assert _check(host, "tcp", 9999, 4) is None
    host = Host(daemon={"userland-proxy": False})
    assert _check(host, "tcp", 9999, 4) == ("config_ok", None)  # the firewall half was readable and clean


@pytest.mark.parametrize(("rule", "drops"), [
    ("-A INPUT -p udp -m udp --dport 853 -j DROP", True),
    ("-A DOCKER-USER -i eth0 -p udp -m udp --dport 853 -j REJECT --reject-with icmp-port-unreachable", True),
    ("-A FORWARD -p udp -m multiport --dports 53,800:900 -j DROP", True),
    ("-A INPUT -p udp -m udp --dport 853 -j ACCEPT", False),
    ("-A INPUT -s 192.0.2.0/24 -p udp -m udp --dport 853 -j DROP", False),  # source-limited
    ("-A INPUT -i wg0 -p udp -m udp --dport 853 -j DROP", False),  # another interface
    ("-A INPUT ! -i eth0 -p udp -m udp --dport 853 -j DROP", False),  # negated
    ("-A INPUT -p tcp -m tcp --dport 853 -j DROP", False),  # another protocol
    ("-A OUTPUT -p udp -m udp --dport 853 -j DROP", False),  # not an inbound chain
    ("-P INPUT DROP", False),  # a policy is not judged
])  # fmt: skip
def test_iptables_explicit_drops(rule, drops):
    want = ("config_bad", "firewall_drops") if drops else ("config_ok", None)
    assert _check(Host(ipt4=rule + "\n"), "udp", 853, 4) == want


NFT = """\
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		udp dport 853 drop
	}
	chain output {
		type filter hook output priority filter; policy accept;
		tcp dport 2224 drop
	}
}
table ip6 other {
	chain fwd {
		type filter hook forward priority filter; policy accept;
		ip6 saddr 2001:db8::/32 tcp dport 2224 drop
	}
}
"""


def test_nftables_explicit_drops_in_input_or_forward_chains():
    assert _check(Host(nft=NFT), "udp", 853, 6) == ("config_bad", "firewall_drops")
    assert _check(Host(nft=NFT), "tcp", 2224, 6, own={"2001:db8::10"}) == ("config_ok", None)  # output / saddr only


def test_nothing_readable_is_unknown_and_nothing_is_ever_written():
    host = Host(ss=None, ipt4=None, ipt6=None)
    host.read_text = lambda path: None
    assert _check(host, "udp", 853, 4) is None
    host = Host(nft=NFT)
    _check(host, "udp", 853, 4)
    assert all(argv[0] in ("ss", "iptables", "ip6tables", "nft") for argv in host.calls)
    assert all(a in ("-Hlntup", "-S", "list", "ruleset") for argv in host.calls for a in argv[1:])


def test_a_host_without_read_text_is_handled():
    class Bare:
        def run(self, argv):
            return None

    assert forward_config.LocalCheck(Bare()).check("udp", 853, 4, set()) is None
