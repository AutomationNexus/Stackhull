"""Zone import / adoption: read the live zone, propose adopts and manual rows, write nothing.

``import_zone`` makes Cloudflare GETs only and works in ``off`` mode: it is the step before switching DNS on.
An exact foreign copy of a desired record is queued as a pending ``adopt`` (approval re-tags it, no content
changes). A foreign record at a name StackHull does not want becomes a manual-row *suggestion*, stored in ``dns_state``
(``import_suggestions``) until accepted. An accepted suggestion only creates the manual row: the next reconcile
then plans an ``adopt`` for the matching foreign record, which still goes through review. Nothing is logged
beyond counts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from stackhull.dns import facts as F
from stackhull.dns import reconcile as R
from stackhull.dns import store
from stackhull.dns.cloudflare import CloudflareClient, LiveRecord
from stackhull.dns.plan import record_dict, same

log = logging.getLogger(__name__)

SUGGESTIONS = "import_suggestions"
_VALUE_KINDS = {"CNAME": "cname", "TXT": "txt", "MX": "mx", "SRV": "srv", "CAA": "caa"}
OUTSIDE_64 = "AAAA outside this host's /64: add a fixed-address row later"


@dataclass
class ImportResult:
    """What the import found: queued adopts, stored suggestions, the counts and every live record."""

    adopt: list[dict[str, Any]] = field(default_factory=list)
    queued: int = 0
    suggestions: list[dict[str, Any]] = field(default_factory=list)
    counts: dict[str, dict[str, int]] = field(default_factory=dict)
    records: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """Return the JSON-ready result."""
        return {"adopt": self.adopt, "queued": self.queued, "suggestions": self.suggestions,
                "counts": self.counts, "records": self.records, "notes": self.notes}  # fmt: skip


def _owner(lv: LiveRecord) -> str:
    return "manual" if lv.record.source.startswith("manual:") else lv.record.owner


def _rel(name: str, zone: str) -> str:
    return "@" if name == zone else name[: -len(zone) - 1]


def _sid(row: dict[str, Any]) -> str:
    raw = json.dumps({k: row.get(k) for k in sorted(row) if k not in ("id", "note", "live_ids")}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _host_row(name: str, recs: list[LiveRecord], facts: F.Facts, notes: list[str]) -> dict[str, Any]:
    v6 = sorted((lv for lv in recs if lv.record.type == "AAAA"), key=lambda lv: lv.id)
    v4 = sorted((lv for lv in recs if lv.record.type == "A"), key=lambda lv: lv.id)
    row: dict[str, Any] = {"name": name, "kind": "host", "v6_suffix": None, "v4_mode": "none", "v4_fixed": None}
    note = None
    here = F.prefix64(facts.host_v6) if facts.host_v6 is not None else None
    for lv in v6:
        try:
            addr = ipaddress.IPv6Address(lv.record.content)
        except ValueError:
            continue
        if here is not None and addr in here:
            row["v6_suffix"] = str(ipaddress.IPv6Address(int(addr) & ((1 << 64) - 1)))
            break
    if v6 and row["v6_suffix"] is None:
        note = OUTSIDE_64
    if v4:
        pub = next((lv for lv in v4 if facts.public_v4.value and lv.record.content == facts.public_v4.value), None)
        if pub is not None:
            row["v4_mode"] = "nat"
        else:
            row["v4_mode"], row["v4_fixed"] = "fixed", v4[0].record.content
    if len(v6) > 1 or len(v4) > 1:
        notes.append(f"{name}: more than one address per family, one row suggested")
    row["note"] = note
    row["live_ids"] = [lv.id for lv in (*v6, *v4)]
    return row


def _value_row(name: str, lv: LiveRecord) -> dict[str, Any]:
    r = lv.record
    kind = _VALUE_KINDS[r.type]
    value, priority = r.content, r.priority if r.type == "MX" else None
    d = r.data or {}
    if r.type == "SRV":
        priority = d.get("priority", r.priority)
        if {"weight", "port", "target"} <= set(d):
            value = f"{d['weight']} {d['port']} {d['target']}"
    elif r.type == "CAA" and {"flags", "tag", "value"} <= set(d):
        value = f'{d["flags"]} {d["tag"]} "{d["value"]}"'
    return {"name": name, "kind": kind, "value": value, "priority": priority, "note": None, "live_ids": [lv.id]}


def _suggest(s: R.Survey, notes: list[str]) -> list[dict[str, Any]]:
    wanted = {r.name for r in s.want.records} | s.want.unknown_a | s.want.v6_only
    foreign = [lv for lv in s.live if lv.record.owner == "foreign" and lv.record.name not in wanted]
    out: list[dict[str, Any]] = []
    hosts: dict[str, list[LiveRecord]] = {}
    for lv in sorted(foreign, key=lambda lv: (lv.record.name, lv.record.type, lv.id)):
        t = lv.record.type
        if t in ("A", "AAAA"):
            hosts.setdefault(lv.record.name, []).append(lv)
        elif t in _VALUE_KINDS:
            out.append(_value_row(_rel(lv.record.name, s.zone), lv))
    for name, recs in hosts.items():
        out.append(_host_row(_rel(name, s.zone), recs, s.facts, notes))
    good: list[dict[str, Any]] = []
    for row in out:
        fields = {k: v for k, v in row.items() if k not in ("note", "live_ids")}
        try:
            store._validate(fields)
        except store.DnsStoreError as exc:  # e.g. a wildcard name, or an AAAA-only host outside the /64
            extra = f" ({row['note']})" if row.get("note") else ""
            notes.append(f"{row['name']} {row['kind']}: listed only: {exc}{extra}")
            continue
        row["id"] = _sid(fields)
        good.append(row)
    good.sort(key=lambda r: (r["name"], r["kind"], r["id"]))
    return good


def import_zone(rt: Any, *, client: CloudflareClient | None = None, fetch: Callable[[str], str] | None = None,
                prober: Any = None) -> ImportResult:  # fmt: skip
    """Read the zone (GETs only), queue exact-match adopts and store manual-row suggestions.

    Raises ``reconcile.DnsUnavailable`` while DNS is off (no Cloudflare call), without a domain, a
    token or the zone, or while a run holds the lock.
    """
    if not R._LOCK.acquire(timeout=R.LOCK_WAIT_S):
        raise R.DnsUnavailable("a DNS run is in progress, try again")
    try:
        s = R.survey(rt, client=client, fetch=fetch, prober=prober)
        res = ImportResult(notes=list(s.want.notes))
        for item in s.plan.items:
            live = item.live
            if item.action != "adopt" or live is None or live.record.type != item.record.type:
                continue
            if not same(item.record, live.record):
                continue  # a content change is the reconcile's adopt, never an import proposal
            res.adopt.append(item.as_dict())
            res.queued += R.queue_item(rt, item)
        res.suggestions = _suggest(s, res.notes)
        store.set_state(rt.db, SUGGESTIONS, json.dumps(res.suggestions, sort_keys=True))
        by_owner: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for lv in s.live:
            by_owner[_owner(lv)] = by_owner.get(_owner(lv), 0) + 1
            by_type[lv.record.type] = by_type.get(lv.record.type, 0) + 1
            res.records.append({"id": lv.id, **record_dict(lv.record), "owner": _owner(lv)})
        res.counts = {"owner": by_owner, "type": by_type}
    finally:
        R._LOCK.release()
    log.info("dns import: %d records, %d adopt queued, %d suggestions", len(s.live), res.queued, len(res.suggestions))
    return res


def suggestions(rt: Any) -> list[dict[str, Any]]:
    """Return the stored suggestions."""
    try:
        got = json.loads(store.get_state(rt.db, SUGGESTIONS) or "[]")
    except ValueError:
        return []
    return got if isinstance(got, list) else []


def accept_suggestions(rt: Any, ids: Iterable[str]) -> list[store.ManualRow]:
    """Create the manual rows for the chosen suggestions (unknown ids are ignored) and drop them from the list.

    A clash with an existing row raises ``store.DnsStoreError``; the rows created before it stay.
    """
    wanted = {str(i) for i in ids}
    left = suggestions(rt)
    made: list[store.ManualRow] = []
    try:
        for row in list(left):
            if row.get("id") not in wanted:
                continue
            fields = {k: v for k, v in row.items() if k not in ("id", "note", "live_ids")}
            made.append(store.add_manual(rt.db, **fields))
            left.remove(row)
    finally:
        store.set_state(rt.db, SUGGESTIONS, json.dumps(left, sort_keys=True))
    return made
