"""Nonce-arrival forward probe (WP-211): prove a forward by seeing our own packet ARRIVE on the uplink.

The app never has to answer, so silent UDP ports (DoQ, a relay) can be proven like any TCP port. One probe:

1. a random 16-byte nonce per try (``TRIES`` tries in a ``WINDOW_S`` window);
2. an ``AF_PACKET`` socket on each uplink of the family (the device of the default route, never a bridge),
   with a classic BPF filter on ``ip``/``ip6``, the protocol and the destination port, attached before the
   socket is bound so nothing else is ever read; only ``PACKET_HOST`` frames count (never our own outgoing
   frame), and the frame is read before Docker's DNAT and the IP stack, so a later drop does not matter;
3. a sender for the cell (see ``CELLS``):

   - ``v4_tunnel`` / ``v6_tunnel``: from the shared VPN namespace (``nsenter -n``), so the packet crosses the
     internet and comes back in through the forward (the full outside path);
   - ``v4_hairpin``: from the host to the public IPv4 (the upstream NAT's DNAT + hairpin);
   - ``v6_hairpin``: a raw Ethernet frame on the uplink to the IPv6 default gateway's MAC with the host's
     own global IPv6 as destination: the gateway routes it back on-link (gateway and bridge path only).

**Matching.** UDP: the datagram payload holds ``MAGIC + nonce``. TCP: a bare SYN is crafted on a raw
``IPPROTO_TCP`` socket (stdlib only, no handshake, the port's app is never involved); its initial sequence
number is the first 4 nonce bytes and its SYN data holds ``MAGIC + nonce`` (RFC 793 allows data on a SYN).
An arrival matches on the destination port, SYN without ACK, and either the sequence number or the payload,
so it survives address and source-port translation (a MASQUERADE or a VPN exit rewrites ports, not
sequence numbers; a sequence-randomising firewall still leaves the payload).

Linux only, and only with root or ``CAP_NET_RAW``: anywhere else the probe returns ``None`` with a reason and
the caller keeps its old behaviour. Nothing here logs or returns an address, a name or a nonce.
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import random
import select
import socket
import struct
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"CSFP"
WINDOW_S = 3.0
TRIES = 3
CELLS = ("v4_tunnel", "v6_tunnel", "v4_hairpin", "v6_hairpin")
BRIDGE_PREFIXES = ("docker", "br-", "veth", "cni", "flannel", "virbr", "lo")

ETH_P_ALL, ETH_P_IP, ETH_P_IPV6 = 0x0003, 0x0800, 0x86DD
SOL_PACKET, PACKET_IGNORE_OUTGOING, SO_ATTACH_FILTER = 263, 23, 26
PACKET_HOST = 0
PROTO = {"tcp": 6, "udp": 17}
SYN, ACK = 0x02, 0x10
# send-helper exit codes (the tunnel sender runs this module in the VPN namespace)
SENT, ERROR, NO_ROUTE = 0, 1, 2


@dataclass(frozen=True)
class Probe:
    """One arrival to wait for: family 4/6, protocol, destination port and the nonce."""

    fam: int
    proto: str
    port: int
    nonce: bytes

    @property
    def seq(self) -> int:
        """The TCP initial sequence number our SYN carries."""
        return int.from_bytes(self.nonce[:4], "big")

    @property
    def payload(self) -> bytes:
        """Return the bytes a UDP datagram or a TCP SYN carries: ``MAGIC + nonce``."""
        return MAGIC + self.nonce


# -- frame builders ------------------------------------------------------------------------------------------


def checksum(data: bytes) -> int:
    """Return the Internet checksum (RFC 1071) of ``data``."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pseudo_header(src: str, dst: str, proto: int, length: int) -> bytes:
    """Return the IPv4 or IPv6 pseudo-header an L4 checksum covers."""
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if s.version == 4:
        return s.packed + d.packed + struct.pack("!BBH", 0, proto, length)
    return s.packed + d.packed + struct.pack("!I3xB", length, proto)


def udp_datagram(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    """Build a UDP header + payload with its checksum (0 is sent as 0xFFFF)."""
    length = 8 + len(payload)
    head = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(pseudo_header(src, dst, PROTO["udp"], length) + head + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def tcp_syn(src: str, dst: str, sport: int, dport: int, probe: Probe) -> bytes:
    """Build a bare TCP SYN whose sequence number and data carry the nonce."""
    data = probe.payload
    head = struct.pack("!HHIIBBHHH", sport, dport, probe.seq, 0, 5 << 4, SYN, 64240, 0, 0)
    csum = checksum(pseudo_header(src, dst, PROTO["tcp"], len(head) + len(data)) + head + data)
    return head[:16] + struct.pack("!H", csum) + head[18:] + data


def segment(src: str, dst: str, probe: Probe, sport: int | None = None) -> bytes:
    """Build the L4 segment for ``probe`` (UDP datagram or TCP SYN)."""
    sport = sport or random.randint(32768, 60999)  # noqa: S311 - a source port, not a secret
    if probe.proto == "udp":
        return udp_datagram(src, dst, sport, probe.port, probe.payload)
    return tcp_syn(src, dst, sport, probe.port, probe)


def ipv6_packet(src: str, dst: str, proto: int, payload: bytes, hop: int = 64) -> bytes:
    """Build an IPv6 header (no extension headers) + ``payload``."""
    head = struct.pack("!IHBB", 6 << 28, len(payload), proto, hop)
    return head + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + payload


def ethernet_mac(value: Any) -> str | None:
    """Return ``value`` as a lower-case unicast Ethernet MAC (``aa:bb:cc:dd:ee:ff``), or None when it is not one."""
    if not isinstance(value, str):
        return None
    parts = value.strip().lower().split(":")
    if len(parts) != 6 or not all(len(x) == 2 and all(ch in "0123456789abcdef" for ch in x) for x in parts):
        return None
    raw = bytes.fromhex("".join(parts))
    if raw == bytes(6) or raw[0] & 1:  # all-zero or multicast/broadcast is never a gateway or our own uplink
        return None
    return ":".join(parts)


def ethernet(dst_mac: str, src_mac: str, ethertype: int, payload: bytes) -> bytes:
    """Build an Ethernet II frame (no VLAN tag); MACs as ``aa:bb:...``."""
    return bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + struct.pack("!H", ethertype) + payload


def v6_frame(gw_mac: str, own_mac: str, src: str, dst: str, probe: Probe) -> bytes:
    """Build the ``v6_hairpin`` frame: to the gateway's MAC, for the host's own global IPv6."""
    return ethernet(gw_mac, own_mac, ETH_P_IPV6, ipv6_packet(src, dst, PROTO[probe.proto], segment(src, dst, probe)))


# -- matching ------------------------------------------------------------------------------------------------


def l4_of(frame: bytes) -> tuple[int, int, bytes] | None:
    """Return ``(family, protocol, L4 bytes)`` of an Ethernet frame, or ``None`` (not IP, a fragment, short)."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    if ethertype == ETH_P_IP and len(frame) >= 34:
        ihl = (frame[14] & 0x0F) * 4
        if struct.unpack_from("!H", frame, 20)[0] & 0x1FFF or ihl < 20:
            return None  # a non-first fragment has no L4 header
        return 4, frame[23], frame[14 + ihl:]
    if ethertype == ETH_P_IPV6 and len(frame) >= 54:
        return 6, frame[20], frame[54:]
    return None


def matches(frame: bytes, probe: Probe) -> bool:
    """Whether ``frame`` is ``probe``'s arrival (see the module doc for the rule)."""
    got = l4_of(frame)
    if got is None or got[0] != probe.fam or got[1] != PROTO[probe.proto]:
        return False
    l4 = got[2]
    if probe.proto == "udp":
        return len(l4) >= 8 and struct.unpack_from("!H", l4, 2)[0] == probe.port and probe.payload in l4[8:]
    if len(l4) < 20 or struct.unpack_from("!H", l4, 2)[0] != probe.port:
        return False
    flags, offset = l4[13], (l4[12] >> 4) * 4
    if not flags & SYN or flags & ACK:
        return False
    return struct.unpack_from("!I", l4, 4)[0] == probe.seq or probe.payload in l4[offset:]


_NEED, _REJECT = "need", "reject"  # a jeq that must hold / a jset that must not


def _program(body: list[tuple[int, int, str | None]]) -> list[tuple[int, int, int, int]]:
    """Resolve ``(code, k, kind)`` steps into jumps: a failed ``need`` or a hit ``reject`` goes to the drop."""
    n, out = len(body), []
    for i, (code, k, kind) in enumerate(body):
        to_drop = n - i  # accept sits at index n, drop at n + 1
        out.append((code, 0, to_drop, k) if kind == _NEED else (code, to_drop, 0, k) if kind == _REJECT else (code, 0, 0, k))
    return out + [(0x06, 0, 0, 0x40000), (0x06, 0, 0, 0)]  # accept / drop


def bpf(fam: int, proto: str, port: int) -> list[tuple[int, int, int, int]]:
    """Return the classic BPF program: ``ip``/``ip6`` frames of ``proto`` to ``port``; TCP only a SYN without ACK.

    IPv4 skips non-first fragments and reads the port past IP options; IPv6 takes no extension headers (a
    fragment header is another next-header value, so it is dropped).
    """
    p = PROTO[proto]
    if fam == 4:
        body = [
            (0x28, 12, None), (0x15, ETH_P_IP, _NEED),  # ldh ethertype; jeq IPv4
            (0x30, 23, None), (0x15, p, _NEED),  # ldb protocol; jeq
            (0x28, 20, None), (0x45, 0x1FFF, _REJECT),  # ldh frag; jset offset -> drop
            (0xB1, 14, None),  # ldxb 4*(ip[0]&0xf)
            (0x48, 16, None), (0x15, port, _NEED),  # ldh [x+16] (dst port); jeq
        ]  # fmt: skip
        if proto == "tcp":
            body += [(0x50, 27, None), (0x54, SYN | ACK, None), (0x15, SYN, _NEED)]  # ldb [x+27] flags; and; jeq SYN
        return _program(body)
    body = [
        (0x28, 12, None), (0x15, ETH_P_IPV6, _NEED),  # ldh ethertype; jeq IPv6
        (0x30, 20, None), (0x15, p, _NEED),  # ldb next header; jeq
        (0x28, 56, None), (0x15, port, _NEED),  # ldh dst port; jeq
    ]  # fmt: skip
    if proto == "tcp":
        body += [(0x30, 67, None), (0x54, SYN | ACK, None), (0x15, SYN, _NEED)]  # ldb flags; and; jeq SYN
    return _program(body)


# -- capture -------------------------------------------------------------------------------------------------


class Capture:
    """Packet sockets on the uplinks, filtered in the kernel; read only for the probe window."""

    def __init__(self, socks: list[Any]) -> None:
        self.socks = socks

    def wait(self, probes: list[Probe], timeout: float) -> bool:
        """Return True as soon as an arriving frame matches one of ``probes`` (``timeout`` seconds at most)."""
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            ready, _, _ = select.select(self.socks, [], [], left)
            for s in ready:
                try:
                    frame, addr = s.recvfrom(65535)
                except OSError:
                    continue
                if len(addr) > 2 and addr[2] != PACKET_HOST:
                    continue  # our own outgoing frame, a broadcast or another host's
                if any(matches(frame, p) for p in probes):
                    return True
        return False

    def close(self) -> None:
        """Close every socket."""
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass


def _attach(s: Any, program: list[tuple[int, int, int, int]]) -> Any:
    code = b"".join(struct.pack("HBBI", *ins) for ins in program)
    buf = ctypes.create_string_buffer(code)
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(program), ctypes.addressof(buf)))
    return buf  # the kernel copies the program; kept alive until the call returns anyway


def open_capture(devs: list[str], fam: int, proto: str, port: int) -> Capture | None:
    """Open one filtered packet socket per uplink; ``None`` off Linux or without ``CAP_NET_RAW``."""
    if not hasattr(socket, "AF_PACKET") or not devs:
        return None
    socks = []
    try:
        for dev in devs:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # protocol 0: nothing arrives before bind
            socks.append(s)
            try:
                s.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
            except OSError:
                pass  # kernels before 4.20: the PACKET_HOST check below still skips our own frames
            _attach(s, bpf(fam, proto, port))
            s.bind((dev, ETH_P_ALL))
            s.setblocking(False)
    except (OSError, AttributeError, ValueError):
        for s in socks:
            s.close()
        return None
    return Capture(socks)


# -- senders -------------------------------------------------------------------------------------------------


def _family(fam: int) -> int:
    return socket.AF_INET if fam == 4 else socket.AF_INET6


def source_for(fam: int, dst: str, port: int) -> str | None:
    """Return the source address the kernel picks toward ``dst`` (a UDP ``connect``: nothing is sent)."""
    try:
        with socket.socket(_family(fam), socket.SOCK_DGRAM) as s:
            s.connect((dst, port))
            return s.getsockname()[0]
    except OSError:
        return None


def send_ip(fam: int, proto: str, dst: str, port: int, nonce: bytes) -> int:
    """Send one probe packet to ``dst`` through the routing table; return ``SENT`` | ``NO_ROUTE`` | ``ERROR``."""
    probe = Probe(fam, proto, port, nonce)
    src = source_for(fam, dst, port)
    if src is None:
        return NO_ROUTE
    try:
        if proto == "udp":
            with socket.socket(_family(fam), socket.SOCK_DGRAM) as s:
                s.sendto(probe.payload, (dst, port))
        else:
            with socket.socket(_family(fam), socket.SOCK_RAW, socket.IPPROTO_TCP) as s:
                s.sendto(segment(src.split("%")[0], dst, probe), (dst, 0))
    except OSError:
        return ERROR
    return SENT


def send_frame(dev: str, frame: bytes) -> bool:
    """Put one Ethernet frame on ``dev``."""
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as s:
            s.bind((dev, ETH_P_IPV6))
            s.send(frame)
        return True
    except (OSError, AttributeError):
        return False


def main(argv: list[str]) -> int:
    """``python -m stackhull.net.arrival send <json>`` (the tunnel sender, run in the VPN namespace)."""
    if len(argv) != 2 or argv[0] != "send":
        return ERROR
    try:
        req = json.loads(argv[1])
        return send_ip(int(req["fam"]), str(req["proto"]), str(req["dst"]), int(req["port"]), bytes.fromhex(req["nonce"]))
    except (ValueError, KeyError, TypeError):
        return ERROR


# -- the probe -----------------------------------------------------------------------------------------------


# (cell, probe, destination, source or "") -> None when sent, else a reason code
Sender = Callable[[str, Probe, str, str], str | None]


@dataclass
class Arrival:
    """One run's arrival prober over a ``HostProbe``; ``sender`` and ``capture`` are the test seams.

    ``opened`` says whether a capture could be opened at least once this run (the doctor's hint).
    """

    host: Any
    pid: int | None = None  # the VPN namespace to send the tunnel cells from
    sender: Sender | None = None
    capture: Callable[[list[str], int, str, int], Capture | None] | None = None
    window: float = WINDOW_S
    tries: int = TRIES
    opened: bool = False
    _links: dict[int, list[dict[str, Any]]] = field(default_factory=dict, repr=False)
    _v6: Any = field(default=None, repr=False)

    def uplinks(self, fam: int) -> list[dict[str, Any]]:
        """Return the default routes of the family (``dev`` + ``gateway``), bridges excluded."""
        if fam not in self._links:
            try:
                rows = self.host.ip_json(f"-{fam}", "route", "show", "default") or []
            except Exception:  # no route table is no uplink
                rows = []
            seen, out = set(), []
            for r in rows if isinstance(rows, list) else []:
                dev = r.get("dev") if isinstance(r, dict) else None
                if dev and not str(dev).startswith(BRIDGE_PREFIXES) and dev not in seen:
                    seen.add(dev)
                    out.append({"dev": str(dev), "gateway": r.get("gateway")})
            self._links[fam] = out
        return self._links[fam]

    def probe(self, cell: str, proto: str, port: int, dsts: list[str], *,
              alt_src: str | None = None) -> tuple[bool | None, str | None]:
        """Probe one cell: ``(True, None)`` arrived, ``(False, "no_arrival")`` sent, never seen, ``(None, why)``.

        Each try sends a fresh nonce (to the next destination) and waits ``window / tries``; any nonce of this
        probe arriving later in the window still counts. ``alt_src`` is a second host IPv6 the
        ``v6_hairpin`` frame uses as its source after the first try (a gateway may refuse a self-sourced one).
        """
        fam = 6 if cell.startswith("v6") else 4
        if not dsts:
            return None, "no_address"
        devs = [u["dev"] for u in self.uplinks(fam)]
        if not devs:
            return None, "no_uplink"
        cap = (self.capture or _module_open)(devs, fam, proto, port)
        if cap is None:
            return None, "no_capture"
        self.opened = True
        sent: list[Probe] = []
        send = self.sender or self._send
        try:
            for i in range(max(1, self.tries)):
                probe = Probe(fam, proto, port, os.urandom(16))
                dst = dsts[i % len(dsts)]
                src = alt_src if cell == "v6_hairpin" and i and alt_src else ""
                why = send(cell, probe, dst, src)
                if why is not None:
                    if not sent:
                        return None, why
                    break
                sent.append(probe)
                if cap.wait(sent, self.window / max(1, self.tries)):
                    return True, None
            return False, "no_arrival"
        finally:
            cap.close()

    # the real senders ---------------------------------------------------------------------------------------

    def _send(self, cell: str, probe: Probe, dst: str, src: str) -> str | None:
        if cell.endswith("_tunnel"):
            return self._send_tunnel(probe, dst)
        if cell == "v4_hairpin":
            code = send_ip(4, probe.proto, dst, probe.port, probe.nonce)
            return None if code == SENT else ("no_route" if code == NO_ROUTE else "send_failed")
        return self._send_v6_frame(probe, dst, src)

    def _send_tunnel(self, probe: Probe, dst: str) -> str | None:
        if self.pid is None:
            return "no_tunnel"
        req = json.dumps({"fam": probe.fam, "proto": probe.proto, "dst": dst, "port": probe.port, "nonce": probe.nonce.hex()})
        got = self.host.run(["nsenter", "-t", str(self.pid), "-n", sys.executable, "-I", "-m", __name__, "send", req])
        if got is None:
            return "send_failed"
        if got[0] == NO_ROUTE:
            return "tunnel_no_v6" if probe.fam == 6 else "no_route"
        return None if got[0] == SENT else "send_failed"

    def v6_link(self) -> tuple[str, str, str] | str:
        """``(dev, gateway MAC, own MAC)`` for the ``v6_hairpin`` frame, or a reason code (cached per run)."""
        if self._v6 is None:
            self._v6 = self._find_v6_link()
        return self._v6

    def _find_v6_link(self) -> tuple[str, str, str] | str:
        links = [u for u in self.uplinks(6) if u.get("gateway")]
        if not links:
            return "no_gateway"
        dev, gw = links[0]["dev"], str(links[0]["gateway"])
        gw_mac = self._neigh(dev, gw)
        if gw_mac is None:
            _nudge(dev, gw)  # one empty datagram to the gateway makes the kernel resolve its MAC
            time.sleep(0.2)
            gw_mac = self._neigh(dev, gw)
        own = self._own_mac(dev)
        if gw_mac is None or own is None:
            return "no_gateway_mac"
        return dev, gw_mac, own

    def _neigh(self, dev: str, gw: str) -> str | None:
        rows = self.host.ip_json("-6", "neigh", "show", gw, "dev", dev) or []
        for r in rows if isinstance(rows, list) else []:
            state = r.get("state") if isinstance(r, dict) else None
            if (
                isinstance(r, dict)
                and "FAILED" not in (state if isinstance(state, list) else [state])
                and (mac := ethernet_mac(r.get("lladdr"))) is not None
            ):
                return mac
        return None

    def _own_mac(self, dev: str) -> str | None:
        rows = self.host.ip_json("link", "show", "dev", dev) or []
        for r in rows if isinstance(rows, list) else []:
            if isinstance(r, dict) and (mac := ethernet_mac(r.get("address"))) is not None:
                return mac
        return None

    def _send_v6_frame(self, probe: Probe, dst: str, src: str) -> str | None:
        link = self.v6_link()
        if isinstance(link, str):
            return link
        dev, gw_mac, own = link
        return None if _module_send_frame(dev, v6_frame(gw_mac, own, src or dst, dst, probe)) else "send_failed"


def _module_open(devs: list[str], fam: int, proto: str, port: int) -> Capture | None:
    return sys.modules[__name__].open_capture(devs, fam, proto, port)  # looked up per call: the test seam


def _module_send_frame(dev: str, frame: bytes) -> bool:
    return sys.modules[__name__].send_frame(dev, frame)


def _nudge(dev: str, gw: str) -> None:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.sendto(b"", (gw, 9, 0, socket.if_nametoindex(dev)))
    except (OSError, AttributeError):
        pass


if __name__ == "__main__":  # pragma: no cover - exercised in the VPN namespace
    sys.exit(main(sys.argv[1:]))
