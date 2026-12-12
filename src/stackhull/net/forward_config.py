"""The forward check's last rung (WP-211): a read-only local config check when no live sender exists.

A live arrival needs a sender outside the host (the VPN tunnel) or a hairpin (the upstream NAT for IPv4, the
IPv6 gateway). When neither can run, the honest floor is to check the two local halves of a working forward:

* **listener**: something holds the port on a wildcard socket or on one of the host's own addresses of the
  family (``ss``, ``/proc/net`` fallback via ``net.ports``). With Docker's ``userland-proxy`` off no proxy
  listens, so this half is unknown. IPv6 needs a global address (a ULA or link-local bind is ``lan_only``);
  for IPv4 the upstream NAT is out of reach, so only the bind itself is checked.
* **firewall**: no explicit ``DROP``/``REJECT`` for the protocol and port in the ``INPUT``, ``FORWARD`` or
  ``DOCKER-USER`` chains (``iptables -S`` / ``ip6tables -S``), or in an nftables chain hooked on ``input`` or
  ``forward``. A rule limited to a source, a set or another interface is not a blanket drop. A default
  ``DROP`` policy is not judged (Docker's own ``FORWARD`` policy is ``DROP``). Nothing is ever changed.

The result is ``config_ok`` (configured, not live-proven), ``config_bad`` with ``not_listening`` |
``lan_only`` | ``firewall_drops``, or ``None`` when neither half can be read. It never says verified.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from stackhull.net.ports import HostListenerProbe, Listener

CHAINS = ("INPUT", "FORWARD", "DOCKER-USER")
_NARROW = ("-s", "--source", "--src-range", "--match-set", "--ipv4", "--ipv6")


class LocalCheck:
    """One run's config check over a ``HostProbe``; the listener table and rules are read once."""

    def __init__(self, host: Any, uplinks: dict[int, list[str]] | None = None) -> None:
        self.host = host
        self.uplinks = uplinks or {}
        self._listeners: list[Listener] | None = None
        self._rules: dict[int, list[str] | None] = {}
        self._nft: str | None | bool = False  # False: not read yet

    # -- listener half ----------------------------------------------------------------------------------------

    def listeners(self) -> list[Listener] | None:
        """Return the host's listeners, or ``None`` when neither ``ss`` nor ``/proc/net`` can be read."""
        if self._listeners is None:
            try:
                self._listeners = HostListenerProbe(self.host).listeners()
            except Exception:  # an unreadable table is unknown, never a failure
                return None
        return self._listeners

    def _userland_proxy_off(self) -> bool:
        try:
            text = self.host.read_text("/etc/docker/daemon.json")
            data = json.loads(text) if text else {}
        except (AttributeError, ValueError, OSError):
            return False
        return isinstance(data, dict) and data.get("userland-proxy") is False

    def listener(self, proto: str, port: int, fam: int, own: set[str]) -> str | None:
        """Return ``ok`` | ``lan_only`` | ``not_listening``, or ``None`` when it cannot be known."""
        rows = self.listeners()
        if rows is None:
            return None
        hits = [r for r in rows if r.proto == proto and r.port == port and (r.dual or r.ip.version == fam)]
        for r in hits:
            if r.dual or r.ip.is_unspecified or (str(r.ip) in own and (fam == 4 or _global(r.ip))):
                return "ok"
        if hits:
            return "lan_only"
        if not rows or self._userland_proxy_off():
            return None  # an empty table was not read; with no userland proxy a DNAT'd port has no listener
        return "not_listening"

    # -- firewall half ----------------------------------------------------------------------------------------

    def _iptables(self, fam: int) -> list[str] | None:
        if fam not in self._rules:
            got = self.host.run(["iptables" if fam == 4 else "ip6tables", "-S"])
            self._rules[fam] = got[1].splitlines() if got and got[0] == 0 else None
        return self._rules[fam]

    def _ruleset(self) -> str | None:
        if self._nft is False:
            got = self.host.run(["nft", "list", "ruleset"])
            self._nft = got[1] if got and got[0] == 0 else None
        return self._nft if isinstance(self._nft, str) else None

    def drops(self, proto: str, port: int, fam: int) -> bool | None:
        """Whether an explicit rule drops ``proto``/``port``; ``None`` when no rule set could be read."""
        rules, nft = self._iptables(fam), self._ruleset()
        if rules is None and nft is None:
            return None
        devs = set(self.uplinks.get(fam, []))
        return bool(rules and any(_ipt_drops(r, proto, port, devs) for r in rules)) or bool(
            nft and _nft_drops(nft, proto, port, fam))

    # -- the verdict ------------------------------------------------------------------------------------------

    def check(self, proto: str, port: int, fam: int, own: set[str]) -> tuple[str, str | None] | None:
        """Return ``("config_ok", None)``, ``("config_bad", reason)`` or ``None`` (nothing could be read)."""
        try:
            lst = self.listener(proto, port, fam, own)
            drop = self.drops(proto, port, fam)
        except Exception:  # a host that cannot be read says nothing
            return None
        if lst in ("not_listening", "lan_only"):
            return "config_bad", lst
        if drop:
            return "config_bad", "firewall_drops"
        if lst is None and drop is None:
            return None
        return "config_ok", None


def _global(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    from stackhull.net import forward  # the routable() seam the tests widen

    return forward.routable(ip)


def _arg(words: list[str], flag: str) -> str | None:
    i = words.index(flag) + 1 if flag in words else 0
    return words[i] if 0 < i < len(words) else None


def _ipt_drops(rule: str, proto: str, port: int, uplinks: set[str]) -> bool:
    words = rule.split()
    if len(words) < 2 or words[0] != "-A" or words[1] not in CHAINS:
        return False
    if _arg(words, "-j") not in ("DROP", "REJECT") or _arg(words, "-p") != proto:
        return False
    if "!" in words or any(w in words for w in _NARROW):
        return False  # a negated or source-limited rule is not a blanket drop
    if (dev := _arg(words, "-i")) is not None and dev not in uplinks:
        return False
    spec = _arg(words, "--dport") or _arg(words, "--destination-port")
    if spec is not None:
        return _port_in(spec, port)
    spec = _arg(words, "--dports")
    return spec is not None and any(_port_in(s, port) for s in spec.split(","))


def _port_in(spec: str, port: int) -> bool:
    lo, _, hi = spec.partition(":")
    try:
        return int(lo) <= port <= int(hi or lo)
    except ValueError:
        return False


_HOOK = re.compile(r"type\s+filter\s+hook\s+(input|forward)\b")


def _nft_drops(ruleset: str, proto: str, port: int, fam: int) -> bool:
    """Scan nftables chains hooked on input/forward for ``<proto> dport <port> ... drop|reject``."""
    table_fam, hooked, depth, chain_depth = "", False, 0, -1
    for raw in ruleset.splitlines():
        line = raw.strip()
        if line.startswith("table "):
            table_fam = line.split()[1] if len(line.split()) > 2 else "ip"
        if line.startswith("chain "):
            chain_depth, hooked = depth, False
        if _HOOK.search(line):
            hooked = table_fam in ("inet", "bridge", "netdev") or table_fam == ("ip" if fam == 4 else "ip6")
        if (
            hooked
            and depth > chain_depth >= 0
            and re.search(rf"\b{proto}\s+dport\s+{port}\b", line)
            and re.search(r"\b(drop|reject)\b", line)
            and "saddr" not in line
            and "@" not in line
        ):
            return True
        depth += line.count("{") - line.count("}")
        if depth <= chain_depth:
            chain_depth, hooked = -1, False
    return False
