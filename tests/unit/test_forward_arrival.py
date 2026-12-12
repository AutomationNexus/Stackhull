"""The nonce-arrival probe (frames, checksums, the BPF filter, matching and the probe loop)."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading

import pytest

from stackhull.net import arrival

REAL_OPEN, REAL_SEND_IP = arrival.open_capture, arrival.send_ip  # before the autouse fixture replaces them
SRC4, DST4 = "192.0.2.10", "192.0.2.20"
SRC6, DST6 = "2001:db8::10", "2001:db8::20"
GW_MAC, OWN_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"


def _probe(fam=4, proto="udp", port=853, nonce=None):
    return arrival.Probe(fam, proto, port, nonce or os.urandom(16))


def _ipv4(src, dst, proto, l4, frag=0):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, frag, 64, proto, 0,
                       ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)  # fmt: skip
    csum = arrival.checksum(head)
    return head[:10] + struct.pack("!H", csum) + head[12:] + l4


def _frame4(probe, sport=40000, frag=0):
    l4 = arrival.segment(SRC4, DST4, probe, sport)
    return arrival.ethernet(OWN_MAC, GW_MAC, arrival.ETH_P_IP, _ipv4(SRC4, DST4, arrival.PROTO[probe.proto], l4, frag))


def _frame6(probe):
    return arrival.v6_frame(GW_MAC, OWN_MAC, SRC6, DST6, probe)


# -- checksums and frames -----------------------------------------------------------------------------------


def test_the_checksum_is_rfc1071():
    # the RFC 1071 worked example: 0001 f203 f4f5 f6f7 -> sum ddf2, checksum 220d
    assert arrival.checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D
    assert arrival.checksum(b"\x01") == arrival.checksum(b"\x01\x00")  # odd length pads with zero


@pytest.mark.parametrize(("src", "dst"), [(SRC4, DST4), (SRC6, DST6)])
def test_a_udp_datagram_checksums_to_zero_over_the_pseudo_header(src, dst):
    p = _probe(proto="udp")
    seg = arrival.udp_datagram(src, dst, 40000, 853, p.payload)
    assert struct.unpack("!HHH", seg[:6]) == (40000, 853, 8 + len(p.payload))
    assert arrival.checksum(arrival.pseudo_header(src, dst, 17, len(seg)) + seg) == 0
    assert seg[8:] == arrival.MAGIC + p.nonce


@pytest.mark.parametrize(("src", "dst"), [(SRC4, DST4), (SRC6, DST6)])
def test_a_tcp_syn_carries_the_nonce_and_checksums_to_zero(src, dst):
    p = _probe(proto="tcp", port=2222)
    seg = arrival.tcp_syn(src, dst, 40000, 2222, p)
    sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", seg[:14])
    assert (sport, dport, seq, ack, off >> 4, flags) == (40000, 2222, int.from_bytes(p.nonce[:4], "big"), 0, 5, arrival.SYN)
    assert seg[20:] == arrival.MAGIC + p.nonce
    assert arrival.checksum(arrival.pseudo_header(src, dst, 6, len(seg)) + seg) == 0


def test_the_v6_frame_is_ethernet_ipv6_udp():
    p = _probe(fam=6, proto="udp", port=21116)
    frame = _frame6(p)
    assert frame[:6] == bytes.fromhex(GW_MAC.replace(":", "")) and frame[6:12] == bytes.fromhex(OWN_MAC.replace(":", ""))
    assert struct.unpack("!H", frame[12:14])[0] == 0x86DD
    ver, plen, nxt, hop = struct.unpack("!IHBB", frame[14:22])
    assert (ver >> 28, plen, nxt, hop) == (6, len(frame) - 54, 17, 64)
    assert frame[22:38] == ipaddress.IPv6Address(SRC6).packed and frame[38:54] == ipaddress.IPv6Address(DST6).packed
    seg = frame[54:]
    assert arrival.checksum(arrival.pseudo_header(SRC6, DST6, 17, len(seg)) + seg) == 0
    assert arrival.matches(frame, p)


# -- matching -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_the_nonce_matches_and_a_wrong_nonce_or_port_does_not(proto):
    p = _probe(proto=proto)
    assert arrival.matches(_frame4(p), p)
    assert not arrival.matches(_frame4(_probe(proto=proto, port=p.port)), p)  # another nonce
    assert not arrival.matches(_frame4(_probe(proto=proto, port=p.port + 1, nonce=p.nonce)), p)  # another port
    other = "tcp" if proto == "udp" else "udp"
    assert not arrival.matches(_frame4(_probe(proto=other, port=p.port, nonce=p.nonce)), p)
    assert not arrival.matches(_frame6(_probe(fam=6, proto=proto, port=p.port, nonce=p.nonce)), p)  # other family


def test_a_tcp_match_survives_a_rewritten_payload_or_sequence():
    p = _probe(proto="tcp", port=2222)
    frame = bytearray(_frame4(p))
    frame[-16:] = bytes(16)  # a middlebox stripped the SYN data: the sequence number still proves it
    assert arrival.matches(bytes(frame), p)
    frame = bytearray(_frame4(p))
    frame[34 + 4:34 + 8] = bytes(4)  # a sequence-randomising firewall: the payload still proves it
    assert arrival.matches(bytes(frame), p)
    frame[-16:] = bytes(16)
    assert not arrival.matches(bytes(frame), p)


def test_a_syn_ack_or_a_fragment_never_matches():
    p = _probe(proto="tcp", port=2222)
    frame = bytearray(_frame4(p))
    frame[34 + 13] = arrival.SYN | arrival.ACK
    assert not arrival.matches(bytes(frame), p)
    assert not arrival.matches(_frame4(p, frag=10), p)
    assert not arrival.matches(b"\x00" * 10, p)


# -- the BPF program, run by a small classic-BPF interpreter ------------------------------------------------


def _run_bpf(program, pkt):
    a = x = pc = 0
    while True:
        code, jt, jf, k = program[pc]
        if code == 0x28:
            a = struct.unpack_from("!H", pkt, k)[0] if k + 2 <= len(pkt) else None
        elif code == 0x30:
            a = pkt[k] if k < len(pkt) else None
        elif code == 0x48:
            a = struct.unpack_from("!H", pkt, x + k)[0] if x + k + 2 <= len(pkt) else None
        elif code == 0x50:
            a = pkt[x + k] if x + k < len(pkt) else None
        elif code == 0x54:
            a &= k
        elif code == 0xB1:
            x = (pkt[k] & 0x0F) * 4
        elif code == 0x15:
            pc += jt if a == k else jf
        elif code == 0x45:
            pc += jt if a & k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"opcode {code:#x}")
        if a is None:
            return 0  # an out-of-bounds load drops the packet
        pc += 1


@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_the_bpf_filter_keeps_only_the_family_protocol_and_port(proto):
    p4, p6 = _probe(proto=proto, port=853), _probe(fam=6, proto=proto, port=853)
    f4, f6 = arrival.bpf(4, proto, 853), arrival.bpf(6, proto, 853)
    assert _run_bpf(f4, _frame4(p4)) > 0 and _run_bpf(f6, _frame6(p6)) > 0
    assert _run_bpf(f4, _frame6(p6)) == 0 and _run_bpf(f6, _frame4(p4)) == 0
    assert _run_bpf(f4, _frame4(_probe(proto=proto, port=854))) == 0
    assert _run_bpf(f6, _frame6(_probe(fam=6, proto=proto, port=854))) == 0
    other = "tcp" if proto == "udp" else "udp"
    assert _run_bpf(f4, _frame4(_probe(proto=other, port=853))) == 0
    assert _run_bpf(f4, _frame4(p4, frag=10)) == 0


def _flags(frame, off, flags):
    out = bytearray(frame)
    out[off + 13] = flags
    return bytes(out)


@pytest.mark.parametrize(("fam", "l4_at"), [(4, 34), (6, 54)])
def test_the_tcp_filter_keeps_only_a_bare_syn(fam, l4_at):
    p = _probe(fam=fam, proto="tcp", port=2222)
    frame, prog = (_frame4(p) if fam == 4 else _frame6(p)), arrival.bpf(fam, "tcp", 2222)
    assert _run_bpf(prog, frame) > 0
    for flags in (arrival.SYN | arrival.ACK, arrival.ACK, 0x04, 0x01 | arrival.ACK, 0):  # syn-ack, ack, rst, fin
        assert _run_bpf(prog, _flags(frame, l4_at, flags)) == 0
    assert _run_bpf(prog, _flags(frame, l4_at, arrival.SYN | 0x08)) > 0  # SYN+PSH still has no ACK
    assert _run_bpf(arrival.bpf(fam, "udp", 2222), frame) == 0


def test_the_tcp_filter_reads_the_flags_past_ipv4_options():
    p = _probe(proto="tcp", port=2222)
    l4 = arrival.segment(SRC4, DST4, p, 40000)
    ip = bytearray(_ipv4(SRC4, DST4, 6, b""))
    ip[0] = 0x46
    pkt = arrival.ethernet(OWN_MAC, GW_MAC, 0x0800, bytes(ip[:20]) + b"\x01\x01\x01\x00" + l4)
    assert _run_bpf(arrival.bpf(4, "tcp", 2222), pkt) > 0
    assert _run_bpf(arrival.bpf(4, "tcp", 2222), _flags(pkt, 38, arrival.SYN | arrival.ACK)) == 0


@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_an_ipv6_fragment_or_extension_header_is_dropped(proto):
    p = _probe(fam=6, proto=proto, port=853)
    frame = bytearray(_frame6(p))
    frame[14 + 6] = 44  # a fragment header in front of the L4 header
    assert _run_bpf(arrival.bpf(6, proto, 853), bytes(frame)) == 0
    frame[14 + 6] = 0  # hop-by-hop options
    assert _run_bpf(arrival.bpf(6, proto, 853), bytes(frame)) == 0
    assert _run_bpf(arrival.bpf(6, proto, 853), _frame6(p)[:40]) == 0  # truncated: an out-of-bounds load drops


def test_the_bpf_filter_reads_the_port_past_ipv4_options():
    p = _probe(proto="udp", port=853)
    l4 = arrival.segment(SRC4, DST4, p, 40000)
    ip = bytearray(_ipv4(SRC4, DST4, 17, b""))
    ip[0] = 0x46  # one 4-byte option
    pkt = arrival.ethernet(OWN_MAC, GW_MAC, 0x0800, bytes(ip[:20]) + b"\x01\x01\x01\x00" + l4)
    assert _run_bpf(arrival.bpf(4, "udp", 853), pkt) > 0
    assert arrival.matches(pkt, p)


# -- the probe loop with a fake capture and a fake sender ---------------------------------------------------


class FakeCapture:
    """Delivers the frames ``deliver(probe)`` returns for each sent probe; records what it was asked."""

    def __init__(self, deliver):
        self.deliver, self.closed, self.waits = deliver, False, 0

    def wait(self, probes, timeout):
        self.waits += 1
        return any(arrival.matches(f, p) for p in probes for f in self.deliver(p))

    def close(self):
        self.closed = True


class Host:
    def __init__(self, routes4=(("eth0", "192.0.2.1"),), routes6=(("eth0", "fe80::1"),), run=None,
                 lladdr=GW_MAC, address=OWN_MAC):
        self.routes = {4: list(routes4), 6: list(routes6)}
        self.calls, self._run, self.lladdr, self.address = [], run, lladdr, address

    def ip_json(self, *args):
        if "route" in args:
            return [{"dst": "default", "dev": d, "gateway": g} for d, g in self.routes[4 if "-4" in args else 6]]
        if "neigh" in args:
            return [{"dst": "fe80::1", "lladdr": self.lladdr, "state": ["REACHABLE"]}]
        if "link" in args:
            return [{"ifname": "eth0", "address": self.address}]
        return []

    def run(self, argv):
        self.calls.append(argv)
        return self._run(argv) if self._run else (0, "")


def _arrival(deliver, host=None, **kw):
    cap = FakeCapture(deliver)
    sent = []

    def sender(cell, probe, dst, src):
        sent.append((cell, probe, dst, src))

    a = arrival.Arrival(host or Host(), capture=lambda devs, fam, proto, port: cap, sender=kw.pop("sender", sender), **kw)
    return a, cap, sent


def test_an_arrived_nonce_verifies():
    a, cap, sent = _arrival(lambda p: [_frame4(p)])
    assert a.probe("v4_hairpin", "udp", 853, [DST4]) == (True, None)
    assert len(sent) == 1 and cap.closed and a.opened


def test_a_wrong_nonce_or_another_port_is_no_arrival():
    a, cap, sent = _arrival(lambda p: [_frame4(_probe(proto=p.proto, port=p.port)), _frame4(_probe(proto=p.proto, port=p.port + 1, nonce=p.nonce))])
    assert a.probe("v4_tunnel", "udp", 853, [DST4]) == (False, "no_arrival")
    assert len(sent) == arrival.TRIES and cap.waits == arrival.TRIES and cap.closed


def test_a_late_arrival_of_an_earlier_nonce_counts():
    first = []

    def deliver(p):
        first.append(p)
        return [_frame4(first[0])] if len(first) == 2 else []

    a, _, sent = _arrival(deliver)
    assert a.probe("v4_hairpin", "tcp", 2222, [DST4]) == (True, None) and len(sent) == 2


def test_no_capture_permission_is_none():
    a = arrival.Arrival(Host(), sender=lambda *x: None)
    assert a.probe("v4_hairpin", "udp", 853, [DST4]) == (None, "no_capture")  # the autouse fixture: no AF_PACKET
    assert a.opened is False


def test_the_real_open_capture_is_none_without_permission_or_off_linux():
    if hasattr(socket, "AF_PACKET") and hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root on Linux: the capture opens (the integration test covers it)")
    assert REAL_OPEN(["eth0"], 4, "udp", 853) is None
    assert REAL_OPEN([], 4, "udp", 853) is None


def test_no_uplink_or_no_address_says_so():
    a, _, _ = _arrival(lambda p: [], host=Host(routes4=(("docker0", None), ("br-1234", None))))
    assert a.probe("v4_hairpin", "udp", 853, [DST4]) == (None, "no_uplink")
    assert a.probe("v4_hairpin", "udp", 853, []) == (None, "no_address")


def test_a_sender_that_cannot_send_is_its_reason():
    a, cap, _ = _arrival(lambda p: [], sender=lambda cell, probe, dst, src: "tunnel_no_v6")
    assert a.probe("v6_tunnel", "udp", 853, [DST6]) == (None, "tunnel_no_v6") and cap.closed


def test_the_v6_hairpin_tries_a_second_source_after_the_first():
    a, _, sent = _arrival(lambda p: [])
    assert a.probe("v6_hairpin", "udp", 853, [DST6], alt_src=SRC6) == (False, "no_arrival")
    assert [s for _, _, _, s in sent] == ["", SRC6, SRC6]


def test_the_tunnel_sender_enters_the_namespace():
    host = Host(run=lambda argv: (0, ""))
    a = arrival.Arrival(host, pid=4242)
    p = _probe()
    assert a._send("v4_tunnel", p, DST4, "") is None
    argv = host.calls[0]
    assert argv[:8] == ["nsenter", "-t", "4242", "-n", sys.executable, "-I", "-m", "stackhull.net.arrival"]
    assert argv[8] == "send" and json.loads(argv[9]) == {"fam": 4, "proto": "udp", "dst": DST4, "port": 853, "nonce": p.nonce.hex()}
    host._run = lambda argv: (arrival.NO_ROUTE, "")
    assert a._send("v6_tunnel", _probe(fam=6), DST6, "") == "tunnel_no_v6"
    host._run = lambda argv: None
    assert a._send("v4_tunnel", p, DST4, "") == "send_failed"
    assert arrival.Arrival(host)._send("v4_tunnel", p, DST4, "") == "no_tunnel"


def test_the_v6_frame_goes_to_the_gateway_mac(monkeypatch):
    frames = []
    monkeypatch.setattr(arrival, "send_frame", lambda dev, frame: frames.append((dev, frame)) or True)
    a = arrival.Arrival(Host())
    p = _probe(fam=6)
    assert a._send("v6_hairpin", p, DST6, "") is None
    dev, frame = frames[0]
    assert dev == "eth0" and frame[:54] == arrival.v6_frame(GW_MAC, OWN_MAC, DST6, DST6, p)[:54]  # the source port is random
    assert arrival.matches(frame, p)
    assert arrival.Arrival(Host(routes6=(("eth0", None),)))._send("v6_hairpin", p, DST6, "") == "no_gateway"


def test_the_send_helper_cli_rejects_bad_input():
    assert arrival.main([]) == arrival.ERROR
    assert arrival.main(["send", "{bad"]) == arrival.ERROR
    assert arrival.main(["other", "{}"]) == arrival.ERROR


def test_the_real_udp_sender_reaches_loopback():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(5)
    port = srv.getsockname()[1]
    nonce = os.urandom(16)
    try:
        assert REAL_SEND_IP(4, "udp", "127.0.0.1", port, nonce) == arrival.SENT
        assert srv.recv(64) == arrival.MAGIC + nonce
    finally:
        srv.close()


# -- Linux, root: a real capture on loopback ----------------------------------------------------------------


linux_root = pytest.mark.skipif(
    not (hasattr(socket, "AF_PACKET") and hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs Linux and root (AF_PACKET)")  # fmt: skip


@linux_root
@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_a_real_capture_sees_the_nonce_on_loopback(proto):
    """On ``lo`` a host's own packet is seen both outgoing and incoming: the incoming copy is PACKET_HOST."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    cap = REAL_OPEN(["lo"], 4, proto, port)
    assert cap is not None
    try:
        p = _probe(proto=proto, port=port)
        got = []
        th = threading.Thread(target=lambda: got.append(cap.wait([p], 3.0)))
        th.start()
        assert REAL_SEND_IP(4, proto, "127.0.0.1", port, p.nonce) == arrival.SENT
        th.join(5)
        assert got == [True]
        assert REAL_SEND_IP(4, proto, "127.0.0.1", port, os.urandom(16)) == arrival.SENT
        assert cap.wait([p], 0.5) is False  # another nonce never matches
    finally:
        cap.close()


@linux_root
def test_the_send_helper_runs_as_a_module():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(5)
    port = srv.getsockname()[1]
    nonce = os.urandom(16)
    req = json.dumps({"fam": 4, "proto": "udp", "dst": "127.0.0.1", "port": port, "nonce": nonce.hex()})
    try:
        done = subprocess.run([sys.executable, "-m", "stackhull.net.arrival", "send", req], timeout=30, check=False)
        assert done.returncode == arrival.SENT
        assert srv.recv(64) == arrival.MAGIC + nonce
    finally:
        srv.close()


# -- MAC handling -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "want"), [
    ("02:00:00:00:00:01", "02:00:00:00:00:01"),
    ("02:AB:00:00:00:01", "02:ab:00:00:00:01"),
    ("00:00:00:00:00:00", None),  # all zero
    ("ff:ff:ff:ff:ff:ff", None),  # broadcast
    ("01:00:5e:00:00:01", None),  # multicast
    ("02:00:00:00:00", None), ("02:00:00:00:00:01:02", None), ("02:00:00:00:00:zz", None), ("0200.0000.0001", None),
    ("", None), (None, None), (12, None), (["02:00:00:00:00:01"], None),
])  # fmt: skip
def test_ethernet_mac_accepts_only_a_unicast_mac(value, want):
    assert arrival.ethernet_mac(value) == want


@pytest.mark.parametrize(("lladdr", "address"), [
    ("not-a-mac", OWN_MAC), (None, OWN_MAC), (GW_MAC, "00:00:00:00:00:00"), (GW_MAC, 7), ("ff:ff:ff:ff:ff:ff", OWN_MAC),
])  # fmt: skip
def test_a_malformed_neighbour_or_link_address_is_no_gateway_mac(monkeypatch, lladdr, address):
    monkeypatch.setattr(arrival, "_nudge", lambda dev, gw: None)
    monkeypatch.setattr(arrival.time, "sleep", lambda s: None)
    a = arrival.Arrival(Host(lladdr=lladdr, address=address))
    assert a.v6_link() == "no_gateway_mac"
    assert a._send("v6_hairpin", _probe(fam=6), DST6, "") == "no_gateway_mac"
