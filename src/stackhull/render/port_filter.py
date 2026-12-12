"""The shared gluetun's INPUT port filter, written as gluetun's ``/iptables/post-rules.txt`` (Phase NETSEG).

gluetun accepts INPUT from every attached subnet on every port (measured on gluetun v3.41.3), so after
segmentation any app on a network the tunnel joins would reach every listening port of every member. The filter
ACCEPTs, per joined network, only the members' TCP ports on that network's subnet, and DROPs the rest (v4 and v6).
The verdict is ACCEPT, not RETURN: these rules sit in the built-in INPUT chain, whose policy gluetun sets to DROP,
and RETURN from INPUT applies that policy -- every allowed port would be dropped.

The networks are those gluetun is attached to: the core network, every stack network a member joins, and every
member's own internal sidecar network (``cs-<app>-vpn``). A sidecar net carries its member's ports only:
its helpers legitimately connect to that member, and nothing else may reach the namespace through it::

    compute([(("cs-arr", "cs-a-vpn"), {8080})], {"core": (...), "cs-arr": (...), "cs-a-vpn": (...)}, "core")
    # -> core: 8000,8080 | cs-arr: 8080 | cs-a-vpn: 8080

gluetun v3.41.3 runs the lines of ``/iptables/post-rules.txt`` once, at process start, after it builds its own
chains and before it connects (source facts in :func:`render`); the mounted file is the whole mechanism. Pure
module: no Docker, no DB.

Every detail below was established by a real-Docker experiment (``wsl-experiments.md`` of 2026-12-01, section Q4)
plus the v3.41.3 source; each one broke when done differently.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from stackhull.apps import vpn  # RESERVED_PORTS only: the same trigger render_shared_vpn uses

POST_RULES = "post-rules.txt"  # the file under the stack's ``files/``
MOUNT = "/iptables/post-rules.txt"  # where gluetun reads it; always mounted read-only
# gluetun's control API. It listens on 127.0.0.1 only (HTTP_CONTROL_SERVER_ADDRESS, 18000 when a member's port
# collides), so this rule is dormant today: it exists so a future bind change, and the documented
# operator reach from the core network, do not find the tunnel's own API filtered out.
CONTROL_PORT = 8000
# Where gluetun moves that listener when a member's own port collides (``apps.vpn.MOVED_LISTENERS``: the control
# API becomes 127.0.0.1:18000). The rule must list the port gluetun actually listens on.
MOVED_CONTROL_PORT = 18000
# The state guard every rule carries: it must be here, not a blanket jump (see render()).
GUARD = "--ctstate NEW,INVALID"
# The allowed-port ACCEPT carries only ``--ctstate NEW``.
NEW = "--ctstate NEW"
# The state sets live_rules() accepts as this module's rules, compared as sets (``iptables -S`` reorders them).
_DROP_STATES = frozenset({"NEW", "INVALID"})
_ACCEPT_STATES = frozenset({"NEW"})
# iptables' multiport match takes at most 15 ports per rule (XT_MULTI_PORTS); a 16th makes the line fail, which
# aborts gluetun's post-rules file and kills the shared tunnel (see render()). Core carries the union of every
# member's ports plus the control port, so a large VPN segment reaches it: render() splits the ports into chunks.
MULTIPORT_MAX = 15


@dataclass(frozen=True)
class FilterNet:
    """One joined network: its subnets (``v6`` is None for a v6-off network) and the TCP ports open on it."""

    name: str
    v4: str | None
    v6: str | None
    ports: frozenset[int]


def compute(members: Iterable[tuple[Iterable[str], Iterable[int]]], subnets: Mapping[str, tuple[str | None, str | None]],
            core: str) -> tuple[FilterNet, ...]:
    """Return the filter, nets sorted by name: each member's ports on each of its networks, plus every member's ports and the control port on core.

    ``members`` is ``(nets, ports)`` per member; a member with no stack network (legacy layout) lives on ``core``.
    ``subnets`` maps a network name to its ``(v4, v6)`` subnets; a network without a known subnet cannot be matched
    and is left out. No members means no filter at all: gluetun keeps its defaults.
    """
    ports: dict[str, set[int]] = {}
    for nets, mports in members:
        for n in tuple(nets) or (core,):
            ports.setdefault(n, set()).update(mports)
    if not ports:
        return ()
    # core carries the UNION of every member's ports plus the control port, not just 8000: render_shared_vpn gives
    # gluetun every member's alias on core, so Traefik (on core and every net) may resolve an alias to gluetun's
    # core address; host-published ports (docker-proxy) and StackHull's own health probes arrive from the core gateway;
    # and legacy (not yet segmented) apps reach members via core during the migration.
    union = set().union(*ports.values())
    # the port gluetun really listens on. The trigger is ``apps.vpn.moves_listeners`` -- a member holding
    # ANY reserved listener port (8000 the control API, 9999 the health server) moves BOTH to 18xxx/19xxx, so
    # keying on 8000 alone would list a dead port and omit the live one (e.g. stash alone holds 9999).
    control = MOVED_CONTROL_PORT if union & vpn.RESERVED_PORTS else CONTROL_PORT
    ports.setdefault(core, set()).update({control} | union)
    out = []
    for n in sorted(ports):
        v4, v6 = subnets.get(n, (None, None))
        if v4 or v6:
            out.append(FilterNet(n, v4, v6, frozenset(ports[n])))
    return tuple(out)


def _dports(ports: Iterable[int]) -> str:
    return ",".join(str(p) for p in sorted(ports))


def _chunks(ports: Iterable[int]) -> list[list[int]]:
    """Split the sorted ports into runs of at most MULTIPORT_MAX (one ``-m multiport`` rule each)."""
    ordered = sorted(ports)
    return [ordered[i:i + MULTIPORT_MAX] for i in range(0, len(ordered), MULTIPORT_MAX)]


def render(nets: Sequence[FilterNet]) -> str:
    r"""Return the post-rules text (byte-stable: nets and ports sorted); ``""`` when there is nothing to filter.

    **How gluetun v3.41.3 runs this file** (read from the source, not assumed):

    - it is ``/iptables/post-rules.txt`` (``internal/firewall/firewall.go:56``), read in
      ``runUserPostRules`` (``internal/firewall/iptables.go:260-331``): each line is split on ``\\n``, must start
      with ``iptables `` / ``iptables-nft `` / ``iptables-legacy `` / ``ip6tables ...`` (any other line, comments
      included, is silently skipped), the rest is split with ``strings.Fields`` and run as
      ``exec.CommandContext(ctx, c.ipTables, flags...)`` (``iptables.go:78-81``): **argv, never a shell**. Shell
      syntax (``\\|\\| true``, redirection) is not executed; it is either skipped or a hard error.
    - the first line that exits non-zero aborts the rest and returns the error (``iptables.go:274-330``); the
      deferred rollback flips only the rules that ran, and only ``-A``/``--append`` <-> ``-D``/``--delete``
      (``flipRule``, ``iptables.go:26-44``); ``enable()`` then flushes every chain and gluetun exits, so ONE bad
      line takes the whole tunnel down for every member.
    - it runs from ``enable()`` only (``internal/firewall/enable.go:147``, ``remove`` is the constant ``false`` at
      :84), reached only from ``SetEnabled(ctx, true)`` (``enable.go:10-24,35``), called once at process start
      (``cmd/gluetun/main.go:234-235``). Nothing removes or re-runs it on a VPN reconnect: the reconnect paths only
      call ``SetVPNConnection`` / ``SetAllowedPort`` / ``RemoveAllowedPort`` (``internal/vpn/openvpn.go:51``,
      ``internal/vpn/tunnelup.go:28``, ``internal/vpn/cleanup.go:10``). ``SetEnabled(true)`` on an enabled
      firewall returns before doing anything (``enable.go:17-23``).

    Consequences, which shape the lines below: no custom chain (``-N`` fails on a re-run and would abort the file
    and kill the tunnel; there is no shell to guard it with), and every rule is inserted into INPUT itself with
    ``-I INPUT 1``. Each line is emitted in REVERSE of the wanted INPUT order (positions count from 1, so the last
    line emitted ends up first), which also makes a second run harmless: its whole block lands ABOVE the first run's
    and decides every packet, so an identical file only duplicates rules with identical verdicts, and a CHANGED file
    (it is part of the render hash, so its change recreates gluetun) decides every packet too, even if the container
    was merely restarted and the old rules survived in its namespace. The real-Docker suite asserts all of
    this after two reconnects and a plain ``docker restart``.
    """
    nets = sorted(nets, key=lambda n: n.name)
    if not nets:
        return ""
    out = ["# Stackhull port filter (WP-294): on each joined network only its members' TCP ports are open; do not edit"]
    out += [f"# {n.name}: tcp {_dports(n.ports)}" if n.ports else f"# {n.name}: no open ports (all dropped)"
            for n in nets]  # fmt: skip
    for cmd, pick in (("iptables", lambda n: n.v4), ("ip6tables", lambda n: n.v6)):
        sel = [(n, pick(n)) for n in nets if pick(n)]
        if not sel:  # a v6-off installation: iptables lines only
            continue
        # Emit in reverse: the ACCEPT must end up ABOVE its net's DROP (different subnets' rules never overlap, so
        # their relative order does not matter, but it is kept deterministic).
        for n, sub in reversed(sel):
            # Subnet match, never ``-i <iface>``: interface indices are randomised on every recreate.
            # Never ACCEPT a whole net: ACCEPT the subnet's member ports, DROP the rest. The verdict must be ACCEPT,
            # not RETURN: in the built-in INPUT chain RETURN terminates traversal and applies gluetun's DROP policy
            # (RETURN made every allowed port fail while the doctor saw "RETURN above DROP" and passed).
            # ``--ctstate NEW,INVALID`` on the DROP only: a blanket drop killed the members' own replies (gluetun
            # relies on its ESTABLISHED accept below these rules), while established/related packets never reach
            # them. The ACCEPT is ``--ctstate NEW`` only and sits ABOVE the DROP, so an allowed new connection is
            # accepted before the DROP is reached; INVALID packets match the DROP only and are still dropped.
            out.append(f"{cmd} -I INPUT 1 -m conntrack {GUARD} -s {sub} -j DROP")
            # A member with no published port: the net carries nothing, so DROP only. More than MULTIPORT_MAX ports
            # become one ACCEPT per chunk, all emitted after (so inserted ABOVE) the DROP; up to 15 ports this is the
            # single line it always was, so the file (and the render hash) is byte-identical for every existing net.
            for chunk in _chunks(n.ports):
                out.append(f"{cmd} -I INPUT 1 -m conntrack {NEW} -s {sub} -p tcp -m multiport"
                           f" --dports {_dports(chunk)} -j ACCEPT")  # fmt: skip
    if any(n.v6 for n in nets):
        # IPv6 needs these two neighbour-discovery accepts or cold IPv6 inbound dies at gluetun's ip6tables DROP
        # policy. ``--hl-eq 255`` keeps them to on-link ND; they are emitted last so they sit above every DROP.
        out.append("ip6tables -I INPUT 1 -p ipv6-icmp --icmpv6-type neighbour-solicitation -m hl --hl-eq 255 -j ACCEPT")
        out.append("ip6tables -I INPUT 1 -p ipv6-icmp --icmpv6-type neighbour-advertisement -m hl --hl-eq 255 -j ACCEPT")
    return "\n".join(out) + "\n"


_SRC = re.compile(r"(?:^| )-s (\S+)")
_STATE = re.compile(r"(?:^| )(! )?--ctstate (\S+)")
_DPORTS = re.compile(r"--dports? (\S+)")


def norm_subnet(s: str) -> str:
    """Normalise a subnet for comparison (``iptables -S`` prints it in canonical form)."""
    try:
        return str(ipaddress.ip_network(s, strict=False))
    except ValueError:
        return s


def live_rules(iptables_s: str) -> dict[str, tuple[set[int] | None, bool]]:
    """Parse ``iptables -S INPUT`` into ``{source subnet: (allowed tcp ports or None, DROP present)}`` (doctor).

    Only this module's rules count: a DROP whose state set is exactly ``{NEW, INVALID}`` and a ``--dports`` ACCEPT
    whose state set is exactly ``{NEW}``, neither negated. Any other rule the container has is ignored, so a
    foreign ``NEW,RELATED`` ACCEPT or a ``NEW``-only DROP never passes for ours (the doctor must not go green on a
    look-alike). A ``--dports`` RETURN is deliberately NOT read as allowed ports:
    that is the pre-review rule, which in the built-in INPUT chain applies gluetun's DROP policy and breaks every
    member, so the doctor must report it as a missing allowed-port rule, never accept it.
    """
    out: dict[str, tuple[set[int] | None, bool]] = {}
    for line in iptables_s.splitlines():
        line = line.strip()
        # The state set is matched as a set: ``iptables -S`` prints it in the kernel's bit order, not as written, so
        # the rendered ``--ctstate NEW,INVALID`` DROP reads back as ``--ctstate INVALID,NEW`` (verified on
        # gluetun v3.41.3, iptables 1.8.11 nf_tables). A substring match on ``--ctstate NEW`` missed every real DROP
        # and made the doctor report each net as "not dropped".
        if (not line.startswith("-A INPUT ") or (st := _STATE.search(line)) is None or st.group(1)
                or (m := _SRC.search(line)) is None):  # fmt: skip
            continue
        states = frozenset(st.group(2).split(","))
        ports, drop = out.get(norm_subnet(m.group(1)), (None, False))
        if line.endswith(" -j DROP") and states == _DROP_STATES:
            drop = True
        elif line.endswith(" -j ACCEPT") and states == _ACCEPT_STATES and (d := _DPORTS.search(line)):
            ports = (ports or set()) | {int(p) for p in d.group(1).split(",") if p.isdigit()}
        else:
            continue
        out[norm_subnet(m.group(1))] = (ports, drop)
    return out


def without_v6(nets: Sequence[FilterNet]) -> tuple[FilterNet, ...]:
    """Drop the v6 subnets: an IPv4-only tunnel has no usable ip6tables, and one failing line aborts gluetun's file."""
    return tuple(FilterNet(n.name, n.v4, None, n.ports) for n in nets)
