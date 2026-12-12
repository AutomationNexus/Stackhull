"""The DNS plan: desired set against the live zone, as items StackHull may write, must review or only lists.

``build_plan`` is pure: no call, no database, no clock. Ownership follows the owner comment: a live record that
carries it (``owner`` ``cs``) is StackHull's, whatever its source (panel, app, route or a manual row); a live record
without it is ``foreign`` and is never written here. Reasons carry the type and a masked label only.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from stackhull.dns.cloudflare import LiveRecord
from stackhull.dns.desired import DesiredSet
from stackhull.dns.model import Record, comment_matches, key, normalize_content, previous_owner

AUTO, REVIEW, LISTED = "auto", "review", "listed"
KEPT = "kept"  # the class of an in-sync record, listed only on request (``Plan.in_sync``; never in ``items``)
CLASSES = (AUTO, REVIEW, LISTED)
# create/update: a StackHull record; delete: a StackHull record no longer wanted; adopt: re-tag a foreign record that blocks a
# desired one; foreign: a listed foreign record; blocked: a desired record that waits for an adopt or a delete
ACTIONS = ("create", "update", "delete", "adopt", "foreign", "blocked")
SAME_TYPE_EXCLUSIVE = ("A", "AAAA", "MX", "CAA", "SRV", "TLSA")
TXT_POLICIES = ("v=spf1", "v=dmarc1", "v=stsv1", "v=tlsrptv1", "v=dkim1")
DKIM_PREFIX = "mail:dkim:"  # a StackHull DKIM TXT that is no longer wanted is only listed, never queued
DKIM_GONE = "DKIM selector {} is no longer served by Stalwart; remove it by hand after confirming"
TLSA_PREFIX = "tlsa:"  # tlsa:current and tlsa:next are one pool at the name, matched by content
TLSA_GONE = "delete {}: a TLSA pin no served key matches any more (the old key after a rollover)"
RESTAMP_NOTE = "carries a previous owner's note"  # the reason prefix of an adopt that ``dns restamp`` takes


HOST_POOL = "host"  # one plan group for the app, group and route sources of an address name
HOST_SOURCES = ("app:", "group:", "route:")  # a route taken over by an app (or given back) is one update


def _group(r: Record) -> tuple[str, str, str]:
    """Return the plan group: ``key(r)``, except one pool for every StackHull TLSA pin at the name.

    A pin never changes in place: a hash that moves from ``tlsa:next`` to ``tlsa:current`` is only a comment
    update, and an old pin is a delete in review, so no pin is ever missing while a sender caches the set.
    The same holds for a host name whose source moves between an app, a switch group and an external route
    (``--take-over-route`` and its undo): a comment update in place, never a create that the zone refuses as a
    duplicate (Cloudflare 81058) next to a delete in review.
    """
    if r.source.startswith(TLSA_PREFIX):
        return (r.type, r.name, TLSA_PREFIX)
    if r.source.startswith(HOST_SOURCES):
        return (r.type, r.name, HOST_POOL)  # a name that moves from ``app:x`` to ``group:y`` is one update
    return key(r)


@dataclass(frozen=True)
class PlanItem:
    """One planned change. ``record`` is the desired record (create, update, adopt, blocked) or the live one."""

    id: str
    cls: str  # auto | review | listed
    action: str
    record: Record
    live_id: str | None
    reason: str
    live: LiveRecord | None = None  # the live record an update, adopt or delete acts on
    restamp: bool = False  # an adopt that only swaps a previous owner's note for ours (see ``restamp_drift``)

    def as_dict(self) -> dict[str, Any]:
        """Return the item with its ``class`` key (for the API and the review queue)."""
        proxied = self.live.record.proxied if self.live is not None else self.record.proxied
        return {"id": self.id, "class": self.cls, "action": self.action, "record": record_dict(self.record),
                "live_id": self.live_id, "proxied": proxied, "reason": self.reason}  # fmt: skip


@dataclass
class Plan:
    """Every item, plus the StackHull live counts per family (for the guard) and how many live StackHull A were kept."""

    items: list[PlanItem] = field(default_factory=list)
    cs_counts: dict[str, int] = field(default_factory=dict)
    kept: int = 0
    in_sync: list[PlanItem] = field(default_factory=list)  # live StackHull records already as wanted (action ``keep``)

    def counts(self) -> dict[str, Any]:
        """Return the counts by class and by type and class; no name, no content."""
        by_class = {c: 0 for c in CLASSES}
        by_type: dict[str, dict[str, int]] = {}
        for i in self.items:
            by_class[i.cls] += 1
            row = by_type.setdefault(i.record.type, {})
            row[i.cls] = row.get(i.cls, 0) + 1
        return {"class": by_class, "type": by_type, "kept": self.kept}


def record_dict(r: Record) -> dict[str, Any]:
    """Return a JSON-ready record."""
    return {"type": r.type, "name": r.name, "content": r.content, "ttl": r.ttl, "priority": r.priority,
            "data": r.data, "owner": r.owner, "source": r.source, "proxied": r.proxied}  # fmt: skip


def mask(name: str, zone: str) -> str:
    """Return the first label plus ``.<zone>`` (the apex is ``<zone>``); never the zone itself."""
    if not zone or name == zone:
        return "<zone>"
    return name.split(".", 1)[0] + ".<zone>"


def item_id(action: str, r: Record, live: LiveRecord | None = None) -> str:
    """Return a stable id over the action, the record and the live record it acts on.

    A review approval survives a re-plan, but never moves to a different or changed live record.
    """
    target = None if live is None else [live.id, live.record.type, normalize_content(live.record.type,
                                        live.record.content), live.record.ttl, live.record.priority]  # fmt: skip
    raw = json.dumps([action, r.type, r.name, r.source, normalize_content(r.type, r.content), target])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def same(want: Record, have: Record) -> bool:
    """Whether a live record already carries the desired content (MX priority and structured data included).

    When both sides carry structured ``data`` it is the truth: Cloudflare's read-only ``content`` for an SRV
    also carries the priority, so comparing text there would never match (the data holds the same fields).
    When only one side carries it (or it is malformed) the normalized content is compared instead. A desired
    SRV keeps the priority only in its data, so a live SRV without data still cannot match; Cloudflare always
    returns data for one, and this fallback serves the types whose content is complete on its own.
    """
    if isinstance(want.data, dict) and isinstance(have.data, dict):
        return want.data == have.data
    if normalize_content(want.type, want.content) != normalize_content(have.type, have.content):
        return False
    return want.type != "MX" or want.priority == have.priority


def restamp_drift(want: Record, live: LiveRecord | None) -> str | None:
    """Why ``live`` is not a re-stamp candidate for ``want``, or ``None`` when it is.

    A candidate carries a previous owner's note (``model.previous_owner``) naming ``want``'s source, and is an
    exact copy of ``want``: type, name, content (structured data included), TTL and the MX priority.
    Re-stamping it changes the note only: the write sends the comment alone, so the proxied flag is never
    touched (and is not compared). The plan uses this to flag an adopt; the apply checks it again
    against the fresh live record right before the write.
    """
    if live is None:
        return "the live record is unknown"
    note = previous_owner(live.comment)
    if note is None or note[1] != want.source:
        return "the live note is not a previous owner's note for this record"
    have = live.record
    if (have.type, have.name) != (want.type, want.name) or not same(want, have):
        return "the live content differs"
    if want.ttl != have.ttl:
        return "the live TTL differs"
    if want.type == "MX" and want.priority != have.priority:  # SRV: the priority is in the data compared above
        return "the live priority differs"
    return None


def _policy(r: Record) -> str | None:
    text = normalize_content("TXT", r.content).strip().lower()
    return next((p for p in TXT_POLICIES if text.startswith(p)), None)


def conflicts(want: Record, other: Record) -> bool:
    """Whether a record at the same name blocks ``want`` (CNAME exclusivity, single-owner types, TXT policies)."""
    if want.name != other.name:
        return False
    if want.type == "CNAME" or other.type == "CNAME":
        return True
    if want.type != other.type:
        return False
    if want.type in SAME_TYPE_EXCLUSIVE:
        return True
    return want.type == "TXT" and _policy(want) is not None and _policy(want) == _policy(other)


def _drift(want: Record, live: LiveRecord) -> str | None:
    """Why a matched live record still needs an update (TTL or comment), else ``None``."""
    if want.ttl != live.record.ttl:
        return "ttl"
    if not comment_matches(live.comment, want):
        return "comment"
    return None


def _kept(source: str, prefix: str) -> bool:
    """Whether ``source`` is frozen by a ``keep_sources`` entry: the exact entry or a ``<entry>:`` family member.

    ``mail`` freezes ``mail``, ``mail:dkim:x`` and ``mail:srv`` but never a source such as ``mailbox``; an entry
    that ends in ``:`` (``tlsa:``, ``mail:dkim:``) is a plain prefix.
    """
    if prefix.endswith(":"):
        return source.startswith(prefix)
    return source == prefix or source.startswith(prefix + ":")


def build_plan(desired: DesiredSet, live: list[LiveRecord], *, facts: Any = None, zone: str = "") -> Plan:
    """Diff ``desired`` against ``live``; every item is classed ``auto``, ``review`` or ``listed``.

    Groups are ``(type, name, source)``. A 1:1 group whose content differs is one update (the id is kept);
    otherwise missing contents are creates and surplus live records are deletes. Every delete and every adopt
    is review. At a name in ``desired.unknown_a`` no A is created, updated or deleted (a live StackHull A is kept);
    a group whose source starts with a ``desired.keep_sources`` prefix is left alone the same way.
    ``facts`` is not read here: the guard (``dns.guard.apply``) uses it for the safety rails afterwards.
    """
    plan = Plan()
    mine = [lv for lv in live if lv.record.owner != "foreign"]
    foreign = sorted((lv for lv in live if lv.record.owner == "foreign"), key=lambda lv: lv.id)
    for t in ("A", "AAAA"):
        plan.cs_counts[t] = sum(lv.record.type == t for lv in mine)
    want_groups: dict[tuple[str, str, str], list[Record]] = {}
    for r in desired.records:
        group = want_groups.setdefault(_group(r), [])
        if not any(same(r, g) for g in group):
            group.append(r)
    live_groups: dict[tuple[str, str, str], list[LiveRecord]] = {}
    for lv in sorted(mine, key=lambda lv: lv.id):
        live_groups.setdefault(_group(lv.record), []).append(lv)
    seen: set[str] = set()
    paired: set[str] = set()  # foreign ids an adopt already targets
    flagged: dict[str, str] = {}  # foreign id -> why it is listed as a conflict

    def add(cls: str, action: str, rec: Record, reason: str, lv: LiveRecord | None = None,
            restamp: bool = False) -> None:  # fmt: skip
        iid = item_id(action, rec, lv)
        if iid not in seen:  # an exact duplicate (same live content twice) is handled on the next run
            seen.add(iid)
            plan.items.append(PlanItem(iid, cls, action, rec, lv.id if lv else None, reason, lv, restamp))

    def create(r: Record) -> None:
        label = f"{r.type} at {mask(r.name, zone)}"
        # an exact foreign copy blocks too (a TXT without a policy would otherwise be duplicated): adopt it
        blockers = [f for f in foreign if conflicts(r, f.record) or (
            f.record.type == r.type and f.record.name == r.name and same(r, f.record))]  # fmt: skip
        if blockers:
            free = [f for f in blockers if f.id not in paired]
            free.sort(key=lambda f: (f.record.type != r.type, not same(r, f.record), f.id))
            for f in blockers:
                flagged.setdefault(f.id, f"a foreign {f.record.type} blocks a StackHull {label}")
            if free:
                f = free[0]
                paired.add(f.id)
                proxied = ("; it is proxied and keeps that setting" if f.record.proxied else "")
                why = f"a foreign {f.record.type} blocks a StackHull {label}: adopt it{proxied}"
                note = previous_owner(f.comment)
                restamp = note is not None and restamp_drift(r, f) is None  # still review, never auto
                if restamp and note is not None:
                    why = f"{RESTAMP_NOTE} ({note[0]}): {why}"
                add(REVIEW, "adopt", r, why, f, restamp)
            else:
                add(LISTED, "blocked", r, f"StackHull {label} waits for the adopt of a foreign record")
            return
        others = [lv for lv in mine if key(lv.record) != key(r) and lv.record.name == r.name
                  and "CNAME" in (r.type, lv.record.type)]  # fmt: skip
        if others:  # CNAME exclusivity against another StackHull source: its delete is in review, so this waits for it
            add(REVIEW, "create", r, f"create {label} after the review of another StackHull record there")
            return
        add(AUTO, "create", r, f"create {label}")

    for k in sorted(set(want_groups) | set(live_groups)):
        type_, name, _source = k
        wants, lives = want_groups.get(k, []), live_groups.get(k, [])
        if any(_kept(_source, p) for p in desired.keep_sources):
            continue  # e.g. the DKIM read is unknown: a live StackHull DKIM TXT is neither created nor deleted
        if type_ == "A" and name in desired.unknown_a and not _source.startswith("manual:"):
            plan.kept += len(lives)  # the A proof is unknown: a live StackHull A stays exactly as it is
            continue
        label = f"{type_} at {mask(name, zone)}"
        pool = _source == TLSA_PREFIX
        if not pool and len(wants) == 1 and len(lives) == 1 and not same(wants[0], lives[0].record):
            add(AUTO, "update", wants[0], f"update {label}: content", lives[0])
            continue
        rest = list(lives)
        for r in wants:
            hit = next((lv for lv in rest if same(r, lv.record)), None)
            if hit is None:
                create(r)
                continue
            rest.remove(hit)
            if why := _drift(r, hit):
                add(AUTO, "update", r, f"update {label}: {why}", hit)
            else:
                plan.in_sync.append(PlanItem(item_id("keep", hit.record, hit), KEPT, "keep", hit.record, hit.id,
                                             "in sync", hit))  # fmt: skip
        for lv in rest:
            if _source.startswith(DKIM_PREFIX):  # never queued: a partial read or a stale approval must not drop it
                add(LISTED, "delete", lv.record, DKIM_GONE.format(mask(name, zone)), lv)
                continue
            if pool:
                why = TLSA_GONE.format(label)
            elif type_ == "A" and name in desired.v6_only:
                why = f"delete {label}: the IPv4 forward is not proven (v6 only)"
            else:
                why = f"delete {label}: no longer wanted"
            add(REVIEW, "delete", lv.record, why, lv)
    for f in foreign:
        if f.id in paired:
            continue
        why = flagged.get(f.id) or next(
            (f"a foreign {f.record.type} shares {mask(f.record.name, zone)} with a StackHull {r.type}"
             for r in desired.records if conflicts(r, f.record)), None)  # fmt: skip
        add(LISTED, "foreign", f.record, why or f"foreign {f.record.type} at {mask(f.record.name, zone)}", f)
    return plan
