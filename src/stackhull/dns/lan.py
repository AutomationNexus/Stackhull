"""DNS on the LAN (WP-202, ADR-085; WP-229): AdGuard answers LAN clients with the host's LAN address (no hairpin).

``desired_rewrites`` is pure. ``sync_rewrites`` talks to AdGuard only through its ``dns_rewrites`` hook
(``apps/adguard/hooks.py``); it never calls Cloudflare.

WP-229: the feature is off by default and, when on, LAN-client-scoped. A plain ``/control/rewrite/*`` entry
answers every client, including remote DoT/DoQ/DoH users, who then received private addresses. Stackhull now writes AdGuard
*user rules* instead: ``|name^$dnsrewrite=NOERROR;A;<lan addr>,client=<lan cidr>[|<cidr>...]`` (AdGuard's
``client`` modifier takes IPs/CIDRs separated by ``|``). The rule uses the exact-match form (one leading pipe, which
anchors at the start of the hostname): ``||name^`` would match the name and every subdomain, so an apex row would
answer the whole zone (the wildcard exclusion below would be defeated). Only clients inside the host's LAN
subnet(s) get the LAN answer. The rules live between ``! Stackhull-BEGIN`` / ``! Stackhull-END`` comment markers; ``/control/filtering/set_rules``
replaces all user rules, so Stackhull reads them, swaps only the marked block and writes everything else back unchanged.
A ``$dnsrewrite`` for ``A`` alone leaves ``AAAA`` empty (NODATA) for the name, so the host's global IPv6 gets its
own scoped ``AAAA`` rule, as before.

Legacy: earlier versions created plain rewrites owned through a ledger in ``dns_state`` (``lan_rewrites``: the JSON
list of ``[domain, answer]`` pairs). The first run deletes the live ledger pairs and drops the ledger. A live
rewrite that is not in the ledger is never deleted or changed; a desired name that has such a foreign rewrite is
not written (a conflict: AdGuard applies plain rewrites before user rules, so it would shadow the scoped rule).

Switching off (``dns.lan_rewrites`` false, or ``dns.mode`` ``off``) removes the marked block (and any legacy
ledger pair) on the next run: the operator's change submits one reconcile that does only this LAN clean-up (no
Cloudflare call).

The wildcard ``*.<zone>`` is never rewritten: in AdGuard a wildcard rewrite answers every subdomain without an
exact rewrite, so it would send a manual host without a ``lan_addr`` (a router), a manual CNAME/TXT name or a
foreign zone record to the Stackhull host on the LAN. DoT/DoQ ClientID names keep their public answer there. The result
counts go to ``dns_state`` (``lan_last``, conflicts as masked labels); logs carry counts only, never a name or an
address.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from stackhull.core.db import now_iso
from stackhull.dns import facts as F
from stackhull.dns import store
from stackhull.dns.model import fqdn, is_ours
from stackhull.dns.plan import mask
from stackhull.net import forward

log = logging.getLogger(__name__)

APP, PHASE = "adguard", "dns_rewrites"
LEDGER, LAST, RULES = "lan_rewrites", "lan_last", "lan_rules"  # LEDGER: the legacy plain rewrites (pre WP-229)
BEGIN, END = "! Stackhull-BEGIN lan-rewrites (managed by Stackhull)", "! Stackhull-END lan-rewrites"
# Every block spelling the splitter treats as ours: the current one, the display-cased spelling a rename adopts,
# and the predecessor's own block. Writes keep the current spelling until both changes land together.
BEGINS = frozenset({BEGIN, "! StackHull-BEGIN lan-rewrites (managed by StackHull)",
                    "! CS-BEGIN lan-rewrites (managed by CognitiveSystems)"})
ENDS = frozenset({END, "! StackHull-END lan-rewrites", "! CS-END lan-rewrites"})
Pair = tuple[str, str]


@dataclass
class LanResult:
    """``skipped`` | ``ok`` | ``partial`` | ``failed`` | ``planned`` (review mode: nothing written)."""

    status: str
    reason: str = ""
    added: int = 0
    adopted: int = 0
    removed: int = 0
    dropped: int = 0  # ledger pairs already gone live
    failed: int = 0
    conflicts: list[str] = field(default_factory=list)  # masked labels
    desired: int = 0

    def summary(self) -> dict[str, Any]:
        """Return what ``lan_last`` stores (counts and masked labels only)."""
        return {"status": self.status, "reason": self.reason, "added": self.added, "adopted": self.adopted,
                "removed": self.removed, "dropped": self.dropped, "failed": self.failed,
                "conflicts": sorted(self.conflicts), "desired": self.desired}  # fmt: skip


def _adguard(rt: Any) -> bool:
    from stackhull.lifecycle import records  # late: the lifecycle imports the dns layer's peers

    rec = records.get_app(rt.db, APP) if rt.db is not None else None
    return rec is not None and rec.installed


def _private_v4(text: Any) -> ipaddress.IPv4Address | None:
    try:
        ip = ipaddress.IPv4Address(str(text))
    except ValueError:
        return None
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or forward.routable(ip):
        return None  # a LAN address only: never one the internet routes
    return ip


def _lan_iface(rt: Any) -> tuple[str, ipaddress.IPv4Address, int | None] | None:
    """Return ``(dev, address, prefixlen)`` of the private IPv4 on the default-route interface, or ``None``."""
    host = getattr(rt, "host", None)
    if host is None:
        return None
    try:
        routes = host.ip_json("-4", "route", "show", "default") or []
        devs = [str(r["dev"]) for r in routes if isinstance(r, dict) and r.get("dev")]
        cs_net = rt.settings.network.v4_subnet
        net = ipaddress.IPv4Network(str(cs_net)) if cs_net is not None else None
        for dev in devs:
            if dev.startswith(F.BRIDGE_PREFIXES):
                continue
            for row in host.ip_json("-4", "addr", "show", "dev", dev) or []:
                if not isinstance(row, dict) or str(row.get("ifname", dev)).startswith(F.BRIDGE_PREFIXES):
                    continue
                for a in row.get("addr_info", []):
                    ip = _private_v4(a.get("local")) if isinstance(a, dict) else None
                    if ip is not None and (net is None or ip not in net):
                        plen = a.get("prefixlen")
                        return dev, ip, plen if isinstance(plen, int) and 0 < plen <= 32 else None
    except Exception:  # unknown: no rewrite at all
        log.info("dns lan: the host's LAN IPv4 could not be read")
    return None


def host_lan_v4(rt: Any) -> str | None:
    """Return the private IPv4 on the host's default-route interface, or ``None``.

    ``ip -j -4 route show default`` names the interface, ``ip -j -4 addr show dev <if>`` its address. A bridge
    interface (Docker, veth, CNI) and an address in the Stackhull Docker network are never used.
    """
    got = _lan_iface(rt)
    return str(got[1]) if got else None


def host_lan_nets(rt: Any) -> list[str]:
    """Return the LAN client CIDRs the scoped rules apply to: the interface's IPv4 network, plus its ULA IPv6 ones.

    Empty when the prefix length is unknown (a rule scoped wrong would answer the wrong clients, so none is
    written). Only ``fc00::/7`` IPv6 networks count: a global prefix would scope the rule to the public internet.
    """
    got = _lan_iface(rt)
    if got is None or got[2] is None:
        return []
    dev, ip, plen = got
    out = [str(ipaddress.IPv4Network(f"{ip}/{plen}", strict=False))]
    try:
        for row in rt.host.ip_json("-6", "addr", "show", "dev", dev) or []:
            for a in row.get("addr_info", []) if isinstance(row, dict) else []:
                plen6 = a.get("prefixlen") if isinstance(a, dict) else None
                try:
                    ip6 = ipaddress.IPv6Address(str(a.get("local")))
                except ValueError:
                    continue
                if ip6 in ipaddress.IPv6Network("fc00::/7") and isinstance(plen6, int) and 0 < plen6 <= 128:
                    net6 = str(ipaddress.IPv6Network(f"{ip6}/{plen6}", strict=False))
                    if net6 not in out:
                        out.append(net6)
    except Exception:  # IPv6 is optional
        log.info("dns lan: the host's LAN IPv6 could not be read")
    return out


def _enabled(rt: Any) -> bool:
    s = rt.settings.dns
    return bool(s.lan_rewrites) and s.mode != "off"


def desired_rewrites(rt: Any, desired: Any, facts: F.Facts, lan_v4: str | None = None) -> list[Pair]:
    """Return the sorted ``(domain, answer)`` pairs Stackhull wants in AdGuard; no call is made.

    Every Stackhull A/AAAA name of ``desired`` (never the wildcard, see the module docstring) gets the host's LAN IPv4 and, when the host has one,
    its global IPv6 (so AdGuard never answers AAAA empty for a rewritten name). A manual ``host`` row with a
    ``lan_addr`` gets that address, plus its computed IPv6 when it has a ``v6_suffix``; one without keeps its
    public answer. Nothing while the feature is off, AdGuard is not installed or ``lan_v4`` is unknown.
    """
    if not _enabled(rt) or not lan_v4 or not _adguard(rt):
        return []
    zone = fqdn(rt.settings.edge.domain or "")
    if not zone:
        return []
    out: set[Pair] = set()
    for r in desired.records:
        if is_ours(r.owner) and r.type in ("A", "AAAA") and not r.name.startswith("*."):
            out.add((r.name, lan_v4))
            if facts.host_v6 is not None:
                out.add((r.name, str(facts.host_v6)))
    for row in store.list_manual(rt.db):
        if not row.enabled or row.kind != "host" or not row.lan_addr:
            continue
        name = zone if row.name == "@" else f"{row.name}.{zone}"
        out.add((name, str(ipaddress.ip_address(row.lan_addr))))
        if row.v6_suffix and facts.host_v6 is not None:
            out.add((name, str(F.from_suffix(facts.host_v6, row.v6_suffix))))
    return sorted(out)


def ledger(rt: Any) -> set[Pair]:
    """Return the pairs Stackhull owns in AdGuard (``dns_state`` ``lan_rewrites``)."""
    try:
        got = json.loads(store.get_state(rt.db, LEDGER) or "[]")
    except ValueError:
        return set()
    if not isinstance(got, list):
        return set()
    return {(str(p[0]).lower(), str(p[1])) for p in got if isinstance(p, list | tuple) and len(p) == 2}


def _save_ledger(rt: Any, pairs: set[Pair]) -> None:
    store.set_state(rt.db, LEDGER, json.dumps(sorted([d, a] for d, a in pairs)))


def rules_state(rt: Any) -> list[str]:
    """Return the rule lines Stackhull last wrote (``dns_state`` ``lan_rules``); non-empty means a block may exist."""
    try:
        got = json.loads(store.get_state(rt.db, RULES) or "[]")
    except ValueError:
        return []
    return [x for x in got if isinstance(x, str)] if isinstance(got, list) else []


_NAME = re.compile(r"[a-z0-9_.-]+")


def render_rules(pairs: list[Pair], nets: list[str]) -> list[str]:
    """Return the sorted scoped ``$dnsrewrite`` lines for ``pairs``; a name that is not a plain hostname is skipped."""
    scope = "|".join(nets)
    out = set()
    for domain, answer in pairs:
        try:
            ip = ipaddress.ip_address(answer)
        except ValueError:
            continue  # Stackhull only ever writes address answers
        if not _NAME.fullmatch(domain) or not nets:
            continue
        out.add(f"|{domain}^$dnsrewrite=NOERROR;{'A' if ip.version == 4 else 'AAAA'};{ip},client={scope}")
    return sorted(out)


def split_block(rules: list[str]) -> tuple[list[str], list[str], int] | None:
    """Split user rules into ``(rules without the Stackhull blocks, all their rule lines, the first index)``.

    A host adopted from the predecessor (or renamed for display) can carry more than one complete managed
    block: every accepted spelling is ours, so they are all removed and the caller writes exactly one current
    block, converging the host. ``None`` when the markers are unbalanced -- a BEGIN without a matching END, a
    stray END, two BEGINs with no END between them -- so Stackhull writes nothing rather than guess.
    """
    marks = [(i, r.strip()) for i, r in enumerate(rules) if r.strip() in BEGINS or r.strip() in ENDS]
    if not marks:
        return list(rules), [], len(rules)
    kinds = [r in BEGINS for _, r in marks]  # True: BEGIN, False: END
    if not kinds[0] or kinds[-1] or any(a == b for a, b in zip(kinds, kinds[1:], strict=False)):
        return None  # must strictly alternate BEGIN, END, BEGIN, END
    spans = [(marks[i][0], marks[i + 1][0]) for i in range(0, len(marks), 2)]
    drop = {i for b, e in spans for i in range(b, e + 1)}
    rest = [r for i, r in enumerate(rules) if i not in drop]
    return rest, [r for b, e in spans for r in rules[b + 1 : e]], spans[0][0]


def with_block(rest: list[str], at: int, block: list[str]) -> list[str]:
    """Return ``rest`` with the marked ``block`` inserted at ``at`` (nothing, not even markers, when it is empty)."""
    if not block:
        return list(rest)
    return rest[:at] + [BEGIN, *block, END] + rest[at:]


def _dropped(cur: list[str], old: list[str], lines: list[str]) -> int:
    """Count the rule and marker lines a rewrite drops, including a collapsed duplicate block.

    Rule lines compare as multisets, so a duplicate managed block's repeated rules count, and every managed
    marker beyond the single block that is written is an operator-visible removal even when the rules match.
    """
    rules = sum((Counter(old) - Counter(lines)).values())
    marks = max(0, sum(1 for r in cur if r.strip() in BEGINS or r.strip() in ENDS) - 2)
    return rules + marks


def _hook(jctx: Any, action: str, pairs: list[Pair]) -> dict[str, Any]:
    return _call(jctx, action, [list(p) for p in pairs])


def _call(jctx: Any, action: str, payload: list[Any]) -> dict[str, Any]:
    from stackhull.lifecycle import hookctx  # late: see _adguard

    res = hookctx.run_phase(jctx, APP, PHASE, action, payload)
    value = res.value if res.ok and res.status == "ok" else None
    if not isinstance(value, dict):
        return {"reason": f"hook {res.status}"}
    return value


def _pairs(value: Any) -> list[Pair] | None:
    if not isinstance(value, list):
        return None
    out = []
    for p in value:
        if not (isinstance(p, list | tuple) and len(p) == 2 and all(isinstance(x, str) for x in p)):
            return None
        out.append((fqdn(p[0]), _answer(p[1])))
    return out


def _answer(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return text.strip()  # a CNAME or a keyword answer (never one of Stackhull's)


def _store(rt: Any, res: LanResult) -> LanResult:
    store.set_state(rt.db, LAST, json.dumps({"at": now_iso(), **res.summary()}, sort_keys=True))
    return res


def plan(want: list[Pair], live: list[Pair], legacy: set[Pair]) -> dict[str, Any]:
    """Split the work into ``keep``, ``remove``, ``drop`` and ``conflict``.

    ``keep``: pairs to write as scoped rules; ``remove``: legacy pairs live; ``drop``: legacy pairs already gone;
    ``conflict``: domains with a foreign live plain rewrite (left out of ``keep``).

    A plain rewrite that is not a legacy ledger pair is foreign: AdGuard applies it before user rules, so it would
    shadow the scoped rule, and it is never touched.
    """
    here = set(live)
    foreign = {d for d, a in here if (d, a) not in legacy}
    conflict = {d for d, _ in want if d in foreign}
    return {"keep": [p for p in sorted(set(want)) if p[0] not in foreign], "conflict": conflict,
            "remove": sorted(legacy & here), "drop": sorted(legacy - here)}  # fmt: skip


def sync_rewrites(rt: Any, *, ctx: Any = None, survey: Any = None) -> LanResult:
    """Bring AdGuard's Stackhull rewrites in line with the desired set; never raises.

    ``survey`` is the zone run's (``reconcile.Survey``); without one (the run was skipped or failed) only the
    switch-off clean-up runs, so a failed survey never removes a rewrite. ``review`` mode stores the plan counts
    and writes nothing; ``auto`` writes.
    """
    try:
        return _sync(rt, ctx or SimpleNamespace(runtime=rt, log=lambda _m: None), survey)
    except Exception as exc:  # a LAN failure never fails the zone run
        log.info("dns lan: the sync failed (%s)", type(exc).__name__)
        try:
            return _store(rt, LanResult("failed", type(exc).__name__))
        except Exception:
            return LanResult("failed", type(exc).__name__)


def _sync(rt: Any, jctx: Any, survey: Any) -> LanResult:
    legacy, had = ledger(rt), rules_state(rt)
    on = _enabled(rt)
    if not _adguard(rt):  # state is kept: a reinstall with the old config still has Stackhull's rewrites and rules
        res = LanResult("skipped", "adguard is not installed")
        return _store(rt, res) if legacy or had else res
    if on and survey is None:
        return _store(rt, LanResult("skipped", "no plan this run"))
    if not on and not legacy and not had:
        return LanResult("skipped", "lan rewrites are off")
    zone = fqdn(rt.settings.edge.domain or "")
    want: list[Pair] = []
    nets: list[str] = []
    if on:
        lan_v4, nets = host_lan_v4(rt), host_lan_nets(rt)
        if lan_v4 is None or not nets:  # nothing removed on an unknown; never an unscoped rule
            return _store(rt, LanResult("skipped", "the LAN subnet is unknown"))
        want = desired_rewrites(rt, survey.want, survey.facts, lan_v4)
    live: list[Pair] = []
    if on or legacy:
        got = _hook(jctx, "list", [])
        pairs = _pairs(got.get("rewrites"))
        if pairs is None:
            return _store(rt, LanResult("failed", str(got.get("reason") or "unexpected list")))
        live = pairs
    p = plan(want, live, legacy)
    lines = render_rules(p["keep"], nets) if on else []
    res = LanResult("ok", desired=len(lines), conflicts=[mask(d, zone) for d in sorted(p["conflict"])])
    review = on and rt.settings.dns.mode == "review"
    cur = None
    if on or had:
        cur = _rules_get(jctx)
        if cur is None:
            return _store(rt, LanResult("failed", "the user rules could not be read"))
    if review:
        res.status, res.reason = "planned", "review mode"
        res.dropped = len(p["drop"])
        res.removed = len(p["remove"])
        if cur is not None:
            res.added = len(set(lines) - set(_current_block(cur)))
        return _finish(rt, res)
    # 1. the legacy plain rewrites go first: they are what leaked LAN answers to remote clients
    if p["remove"]:
        done = _apply(jctx, "delete", p["remove"], res)
        legacy -= done
        res.removed = len(done)
    res.dropped = len(p["drop"])
    _save_ledger(rt, legacy - set(p["drop"]))
    # 2. the marked block of scoped rules
    if cur is not None:
        _write_block(rt, jctx, cur, lines, res)
    if res.failed:
        res.status = "partial" if (res.added or res.removed) else "failed"
    return _finish(rt, res)


def _rules_get(jctx: Any) -> list[str] | None:
    got = _call(jctx, "rules_get", [])
    rules = got.get("rules")
    return list(rules) if isinstance(rules, list) and all(isinstance(r, str) for r in rules) else None


def _current_block(rules: list[str]) -> list[str]:
    split = split_block(rules)
    return split[1] if split else []


def _write_block(rt: Any, jctx: Any, cur: list[str], lines: list[str], res: LanResult) -> None:
    """Swap the marked block for ``lines`` and write all user rules back (only when something changed)."""
    split = split_block(cur)
    if split is None:  # unbalanced markers: someone edited them; Stackhull writes nothing rather than guess
        res.failed += 1
        res.reason = "unbalanced Stackhull markers in the user rules"
        return
    rest, old, at = split
    new = with_block(rest, at, lines)
    res.added += len(set(lines) - set(old))
    if new == cur:
        store.set_state(rt.db, RULES, json.dumps(lines))
        return
    got = _call(jctx, "rules_set", new)
    if got.get("ok") is not True:
        res.failed += 1
        res.reason = str(got.get("reason") or "set_rules failed")
        res.added = 0
        return
    res.removed += _dropped(cur, old, lines)
    store.set_state(rt.db, RULES, json.dumps(lines))


def _apply(jctx: Any, action: str, pairs: list[Pair], res: LanResult) -> set[Pair]:
    got = _hook(jctx, action, pairs)
    done = {p for p in (_pairs(got.get("done")) or []) if p in set(pairs)}
    res.failed += len(pairs) - len(done)
    if not done and got.get("reason"):
        res.reason = str(got["reason"])
    return done


def _finish(rt: Any, res: LanResult) -> LanResult:
    log.info("dns lan: %s, %d added, %d adopted, %d removed, %d dropped, %d failed, %d conflict(s)", res.status,
             res.added, res.adopted, res.removed, res.dropped, res.failed, len(res.conflicts))  # fmt: skip
    return _store(rt, res)
