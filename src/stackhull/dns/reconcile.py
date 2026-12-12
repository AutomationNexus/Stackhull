"""The DNS reconcile (ADR-085, D24): plan, guard, back up, apply what is safe, queue the rest for review.

``run`` makes no Cloudflare call in ``off`` mode, without ``edge.domain`` or without the token. The token is read
from the secret store inside ``run``/``apply_pending`` only and never leaves the client. Logs, activity and
``dns_state`` carry types, counts and masked labels (first label + ``.<zone>``): never the zone, an address or
the token. A foreign record (no owner comment) is written only by ``apply_pending``, after operator review.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from stackhull.core import activity
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobConflict, JobContext, JobEvent, register_kind
from stackhull.dns import desired as D
from stackhull.dns import extras as X
from stackhull.dns import facts as F
from stackhull.dns import guard, lan, mail, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError, LiveRecord
from stackhull.dns.model import Record, comment_for, fqdn, normalize_content
from stackhull.dns.plan import (AUTO, DKIM_GONE, DKIM_PREFIX, REVIEW, Plan, PlanItem, build_plan, mask,
                                      record_dict, restamp_drift)  # fmt: skip

log = logging.getLogger(__name__)

KIND = "dns.reconcile"
EVERY_S = 6 * 3600
OFFSET_S = 1800  # the first run starts half an hour after the forward check's (same interval)
TRIGGERS = ("app.install", "app.remove", "app.redeploy", "edge.apply", "edge.set_app", "edge.recover_move",
            "net.forward_check", "cert.issue")  # fmt: skip
RECONCILED, PENDING_APPLIED = "dns.reconciled", "dns.pending_applied"
_PLAN_FALLBACK_ACTIONS = (PENDING_APPLIED, "dns.restored")  # an apply or restore has no plan of its own
ZONE_ID, ZONE_KEY, LAST_PLAN, LAST_RUN = "zone_id", "zone_key", "last_plan", "last_run"
ZONE_NAME, PREVIOUS_ZONE = "zone_name", "previous_zone"  # the cached zone's name; the zone left by a domain change
HEALTH, HOST_V6 = "health", "host_v6"  # WP-203: what the doctor reads (counts and masked labels; the v6 apart)
REJECTED, REJECTED_KEEP = "rejected", 200  # plan item ids the operator rejected; the id encodes the content
LOCK_WAIT_S = 30  # an approval waits this long for a running reconcile, then reports busy
_LOCK = threading.Lock()  # one run (or one approval) at a time: two never interleave their writes
_FINISHED = ("succeeded", "failed", "cancelled", "interrupted")
_LAST: dict[str, Any] = {}  # the last run's full plan, in memory only (dns_state never holds names or addresses)


@dataclass
class RunResult:
    """The outcome of a run: ``skipped`` | ``ok`` | ``partial`` | ``failed`` | ``refused`` (restore over the cap)."""

    status: str
    reason: str = ""
    applied: int = 0
    failed: int = 0
    skipped: int = 0
    queued: int = 0
    dropped: int = 0
    backup_id: int | None = None
    counts: dict[str, Any] = field(default_factory=dict)
    plan: Plan | None = None
    survey: Survey | None = None  # the zone run's survey, for the LAN rewrites (WP-202)
    lan: Any = None  # the ``lan.LanResult`` of the run's LAN step
    rows: list[dict[str, str]] = field(default_factory=list)  # a queue apply: per item, its outcome and why

    def summary(self) -> dict[str, Any]:
        """Return the counts recorded in activity and ``dns_state``."""
        return {"status": self.status, "reason": self.reason, "applied": self.applied, "failed": self.failed,
                "skipped": self.skipped, "queued": self.queued, "dropped": self.dropped, "plan": self.counts}  # fmt: skip


class _Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class WriteRefused(RuntimeError):
    """A write checked right before it is sent and not made; the item is skipped and stays queued."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class DnsUnavailable(RuntimeError):
    """A preview or import that cannot start (no domain, no token, zone not found, a run in progress)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _why(exc: BaseException) -> str:
    if isinstance(exc, CloudflareError):
        return f"cloudflare {exc.status} (code {exc.code})"  # never CF's message: it may quote content
    return type(exc).__name__


def _zone_key(zone: str) -> str:
    return hashlib.sha256(zone.encode()).hexdigest()[:16]


def _open(rt: Any, client: CloudflareClient | None) -> tuple[str, CloudflareClient]:
    """Return ``(zone, client)`` or raise ``_Skip`` (off, no domain, no token): before any call.

    ``off`` makes no Cloudflare call at all (WP-214).
    """
    if rt.settings.dns.mode == "off":
        raise _Skip("dns is off")
    zone = fqdn(rt.settings.edge.domain or "")
    if not zone:
        raise _Skip("no domain")
    if client is None:
        if not rt.secrets.exists(TOKEN_SECRET):
            raise _Skip("no token")
        client = CloudflareClient(rt.secrets.get(TOKEN_SECRET).reveal())
    return zone, client


def zone_known(rt: Any) -> bool:
    """Whether the zone id is cached for the current ``edge.domain``."""
    zone = fqdn(rt.settings.edge.domain or "")
    return bool(zone and store.get_state(rt.db, ZONE_ID) and store.get_state(rt.db, ZONE_KEY) == _zone_key(zone))


def _zone_id(rt: Any, client: CloudflareClient, zone: str, *, fresh: bool = False) -> str:
    cached = store.get_state(rt.db, ZONE_ID)
    key = _zone_key(zone)
    if not fresh and cached and store.get_state(rt.db, ZONE_KEY) == key:
        if store.get_state(rt.db, ZONE_NAME) != zone:  # an id cached before the name was kept: no call needed
            store.set_state(rt.db, ZONE_NAME, zone)
        return cached
    zid = client.zone_id(zone)
    if zid is None:
        raise _Skip("zone not found")
    changes: dict[str, str | None] = {ZONE_ID: zid, ZONE_KEY: key, ZONE_NAME: zone}
    if store.get_state(rt.db, ZONE_KEY) != key:
        changes[LAST_PLAN] = None  # a domain change: the old zone's counts no longer apply
        changes.update(_previous_zone_change(rt, zone, cached))
    store.set_states(rt.db, changes)  # one transaction: the id, the name and the note never disagree
    return zid


def previous_zone(rt: Any) -> dict[str, str] | None:
    """Return the remembered ``{"zone", "id", "at"}`` note, or ``None`` (absent or unreadable)."""
    try:
        got = json.loads(store.get_state(rt.db, PREVIOUS_ZONE) or "null")
    except ValueError:
        return None
    return got if isinstance(got, dict) and got.get("zone") and got.get("id") else None


def _previous_zone_change(rt: Any, new_zone: str, old_id: str | None) -> dict[str, str | None]:
    """Return the ``dns_state`` change that notes the zone a domain change leaves (name, id, time).

    ``dns old-zone`` lists what that zone still holds. Only when the old name is known: a host that changed domain
    before the name was kept has nothing to remember. Moving back to the remembered zone clears its note (that
    zone is managed again); the zone just left is noted in its place.
    """
    out: dict[str, str | None] = {}
    if (note := previous_zone(rt)) and note["zone"] == new_zone:
        out[PREVIOUS_ZONE] = None
    old_name = store.get_state(rt.db, ZONE_NAME)
    if old_name and old_id and old_name != new_zone:
        out[PREVIOUS_ZONE] = json.dumps({"zone": old_name, "id": old_id, "at": now_iso()})
    return out


def _list(rt: Any, client: CloudflareClient, zone: str) -> tuple[str, list[LiveRecord]]:
    zid = _zone_id(rt, client, zone)
    try:
        return zid, client.list_records(zid)
    except CloudflareError:  # a stale cached id (the zone moved): look it up once more
        zid = _zone_id(rt, client, zone, fresh=True)
        return zid, client.list_records(zid)


def _dnssec(rt: Any, client: CloudflareClient, zid: str) -> str:
    """Read the zone's DNSSEC status and store it in ``dns_state`` (``dnssec``); a failed read is ``unknown``.

    ``unknown`` never activates TLSA and never deletes a Stackhull TLSA (WP-201): the pins stay as they are.
    """
    try:
        status = X.dnssec_known(client.dnssec_status(zid))
    except (CloudflareError, AttributeError, TypeError, ValueError) as exc:
        log.info("dns: the DNSSEC status read failed (%s)", type(exc).__name__)
        status = "unknown"
    store.set_state(rt.db, "dnssec", status)
    return status


def _note_pins(rt: Any, zone: str, live: list[LiveRecord]) -> None:
    """Record which ``3 1 1`` pins are live at ``_25._tcp.mail.<zone>`` (and since when) for the rollover."""
    from stackhull.certs import tlsa_keys

    name = X.tlsa_name(zone)
    tlsa_keys.record_live(rt, [h for lv in live if lv.record.name == name and (h := X.pin_of(lv.record))])


def _prepare_next_key(rt: Any, dnssec: str) -> None:
    """While TLSA is active, make sure the mail certificate has a next key (its pin is then desired)."""
    from stackhull.certs import tlsa_keys

    if rt.settings.dns.tlsa and dnssec == "active" and (name := tlsa_keys.mail_cert(rt)) is not None:
        try:
            tlsa_keys.ensure_next(rt, name)
        except OSError as exc:  # no next key: only the current pin is published this run
            log.warning("dns: the TLSA next key could not be stored (%s)", type(exc).__name__)


def _relist_pins(rt: Any, client: CloudflareClient, zone: str, zid: str) -> None:
    """After a TLSA write, list again so the rollover clock starts from a pin really seen live."""
    try:
        _note_pins(rt, zone, client.list_records(zid))
    except Exception as exc:  # the next run lists again
        log.info("dns: the TLSA re-list failed (%s)", type(exc).__name__)


def _tlsa_delete_refusal(rt: Any, rec: Record, *, all_pins: bool = False) -> str | None:
    """Why an approved TLSA delete must not run (WP-201), else ``None``.

    Refused while the DNSSEC status is unknown, and for a pin of the served or the next key: a sender that
    validates DANE would refuse mail without it. A failed lookup refuses too (fail closed): an unreadable
    served or next key, or Stalwart's certificate not found while Stalwart is installed. A key that simply
    does not exist (no version yet, no next key) protects nothing.

    Once TLSA is off (``settings.dns.tlsa`` false or DNSSEC known and not ``active``) an explicit approval
    that deletes every Stackhull pin at the name together (``all_pins``) is honoured (WP-203): with no pin left, a
    DANE sender falls back to plain STARTTLS, while a lone old pin left behind would make it refuse mail.
    """
    from stackhull.certs import tlsa_keys

    if rec.type != "TLSA":
        return None
    if tlsa_keys.dnssec(rt) == "unknown":
        return "the DNSSEC status is unknown; the TLSA record is kept"
    if all_pins and not tlsa_keys.active(rt):
        return None
    try:
        cert = tlsa_keys.mail_cert(rt, strict=D._stalwart(rt))
        protected = tlsa_keys.protected_pins(rt, cert) if cert is not None else set()
    except tlsa_keys.TlsaKeyError as exc:
        return f"{exc}; the TLSA record is kept"
    if X.pin_of(rec) in protected:
        if not tlsa_keys.active(rt):
            return "this TLSA pins the served or the next mail key; approve the delete of every pin together"
        return "this TLSA pins the served or the next mail key; it is kept"
    return None


@dataclass
class Survey:
    """One read-only look at the zone: facts, the desired set, the live records and the guarded plan."""

    zone: str
    zid: str
    facts: F.Facts
    want: D.DesiredSet
    live: list[LiveRecord]
    plan: Plan
    dkim: mail.DkimRead | None = None


def _survey(rt: Any, client: CloudflareClient, zone: str, fetch: Callable[[str], str] | None, prober: Any,
            count: bool, fresh: bool = False) -> Survey:  # fmt: skip
    """``fresh`` (a reconcile run) reads DKIM again; a preview reuses a refusal younger than ``EVERY_S``."""
    facts = F.gather(rt, D.all_ports(rt), fetch, prober, count=count)
    zid, live = _list(rt, client, zone)
    dnssec = _dnssec(rt, client, zid)
    _note_pins(rt, zone, live)
    _prepare_next_key(rt, dnssec)
    dkim = D.read_dkim(rt, fresh=fresh, max_age_s=EVERY_S)
    want = D.desired_records(rt, facts, dkim, dnssec)
    plan = guard.apply(build_plan(want, live, facts=facts, zone=zone), settings=rt.settings.dns, facts=facts)
    return Survey(zone, zid, facts, want, live, plan, dkim)


def _health(rt: Any, s: Survey, failed: dict[str, int], forbidden: int) -> dict[str, Any]:
    """Return what the doctor reads of this run (WP-203): counts and masked labels, never an address.

    ``unreachable``: a name with no AAAA this run and no proven A (neither family). ``held``: auto items a
    rail moved to review (stale facts, family wipe, the write cap), by type; the mode's own hold is not drift.
    ``foreign_mx``: live MX records at the apex that do not point at ``mail.<zone>`` (foreign or manual).
    """
    zone, mode = s.zone, rt.settings.dns.mode
    v6_at = {r.name for r in s.want.records if r.type == "AAAA"}
    held: dict[str, int] = {}
    for i in s.plan.items:
        if i.cls == REVIEW and "; held: " in i.reason and not i.reason.endswith(f"held: {mode} mode"):
            held[i.record.type] = held.get(i.record.type, 0) + 1
    mx = f"mail.{zone}"
    foreign_mx = sum(lv.record.type == "MX" and lv.record.name == zone
                     and normalize_content("MX", lv.record.content).rstrip(".").lower() != mx for lv in s.live)  # fmt: skip
    return {
        "unknown_a": sorted(mask(n, zone) for n in s.want.unknown_a),
        "v6_only": sorted(mask(n, zone) for n in s.want.v6_only),
        "unreachable": sorted(mask(n, zone) for n in (s.want.unknown_a | s.want.v6_only) if n not in v6_at),
        "held": held, "failed": failed, "forbidden": forbidden, "foreign_mx": foreign_mx,
        "dkim": None if s.dkim is None else {"status": s.dkim.status, "reason": s.dkim.reason},
    }


def survey(rt: Any, *, client: CloudflareClient | None = None, fetch: Callable[[str], str] | None = None,
           prober: Any = None) -> Survey:  # fmt: skip
    """Compute a fresh plan without any write (Cloudflare GETs only); raises ``DnsUnavailable`` (``dns is off`` too).

    A triggered-style run: it never counts toward the A-false streak.
    """
    try:
        zone, client = _open(rt, client)  # WP-214: off makes no Cloudflare call, not even a read
        return _survey(rt, client, zone, fetch, prober, False, fresh=False)
    except _Skip as skip:
        raise DnsUnavailable(skip.reason) from None


def last_plan() -> dict[str, Any]:
    """Return the last run's full plan (``at`` and ``items``) from memory, or ``{}`` after a restart."""
    return dict(_LAST)


def _live_dict(lv: LiveRecord | None) -> dict[str, Any] | None:
    if lv is None:
        return None
    return {"id": lv.id, "comment": lv.comment, **record_dict(lv.record)}


def _backup(rt: Any, live: list[LiveRecord], reason: str = "pre-apply") -> int:
    payload = json.dumps([_live_dict(lv) for lv in live], sort_keys=True)
    return store.add_backup(rt.db, reason=reason, record_count=len(live), payload=payload)


def _pending_json(item: PlanItem) -> str:
    body = {"item": item.id, "record": record_dict(item.record), "live": _live_dict(item.live)}
    if item.restamp:  # only then, so every other queued row keeps its stored body (and its queue id)
        body["restamp"] = True
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _pending_item(p: store.Pending) -> str | None:
    try:
        return json.loads(p.record_json).get("item")
    except (ValueError, AttributeError):
        return None


def rejected(rt: Any) -> list[str]:
    """Return the rejected plan item ids, oldest first."""
    try:
        got = json.loads(store.get_state(rt.db, REJECTED) or "[]")
    except ValueError:
        return []
    return [str(i) for i in got] if isinstance(got, list) else []


def queue_item(rt: Any, item: PlanItem) -> bool:
    """Queue one review item unless the operator rejected it; ``False`` when not queued."""
    if item.id in set(rejected(rt)):
        return False
    return store.queue_pending(rt.db, action=item.action, record_json=_pending_json(item), reason=item.reason,
                               live_id=item.live_id)  # fmt: skip


def sync_queue(rt: Any, plan: Plan) -> tuple[int, int]:
    """Queue the plan's review items and drop queued ones the plan no longer has; return ``(queued, dropped)``.

    A queued item whose id is still planned with the same record and live snapshot keeps its queue row. A
    rejected id is never queued again; a changed record has a new id, so it comes back.
    """
    no = set(rejected(rt))
    want = {i.id: (i.action, _pending_json(i), i) for i in plan.items if i.cls == REVIEW and i.id not in no}
    dropped = 0
    have: set[tuple[str, str]] = set()
    for p in store.list_pending(rt.db):
        w = want.get(_pending_item(p) or "")
        if w is None or (w[0], w[1]) != (p.action, p.record_json):
            dropped += store.drop_pending(rt.db, p.id)
        else:
            have.add((p.action, p.record_json))
    queued = 0
    for action, body, item in want.values():
        if (action, body) not in have:
            queued += store.queue_pending(rt.db, action=action, record_json=body, reason=item.reason,
                                          live_id=item.live_id)  # fmt: skip
    return queued, dropped


def reject_pending(rt: Any, ids: Iterable[int], *, actor: str = "operator") -> int:
    """Drop queue rows (by queue id) and remember their item ids (newest ``REJECTED_KEEP``); return the count."""
    wanted = {int(i) for i in ids}
    if not _LOCK.acquire(timeout=LOCK_WAIT_S):
        raise DnsUnavailable("a DNS run is in progress, try again")
    try:
        keep = rejected(rt)
        n = 0
        for p in store.list_pending(rt.db):
            if p.id not in wanted:
                continue
            item = _pending_item(p)
            if item and item not in keep:
                keep.append(item)
            n += store.drop_pending(rt.db, p.id)
        store.set_state(rt.db, REJECTED, json.dumps(keep[-REJECTED_KEEP:]))
    finally:
        _LOCK.release()
    if n:
        activity.record(rt.db, actor=actor, action="dns.pending_rejected", target="dns", detail={"rejected": n})
    return n


def _last_plan_counts(rt: Any) -> dict[str, Any]:
    """Return the counts of the last zone plan, for an apply or restore that has none of its own."""
    try:
        got = json.loads(store.get_state(rt.db, LAST_PLAN) or "{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def _finish(rt: Any, res: RunResult, actor: str, action: str, log_line: Callable[[str], None]) -> RunResult:
    summary = res.summary()
    fallback = (not summary["plan"] and action in _PLAN_FALLBACK_ACTIONS
                and res.status in ("ok", "partial"))  # fmt: skip
    recorded = {**summary, "plan": _last_plan_counts(rt)} if fallback else summary
    store.set_state(rt.db, LAST_RUN, json.dumps({"at": now_iso(), **recorded}, sort_keys=True))
    activity.record(rt.db, actor=actor, action=action, target="dns", detail=summary)
    log_line(f"dns {action.split('.', 1)[1]}: {res.status}" + (f" ({res.reason})" if res.reason else "")
             + f", {res.applied} applied, {res.failed} failed, {res.skipped} skipped, {res.queued} queued, "
             f"{res.dropped} dropped")  # fmt: skip
    return res


def _write(client: CloudflareClient, zid: str, action: str, rec: Record, live_id: str | None,
           live: LiveRecord | None = None, *, restamp: bool = False) -> None:  # fmt: skip
    """Apply one approved or automatic item; an update keeps the live record's proxied state.

    ``restamp`` (an adopt flagged by the plan): the fresh live record must still be an exact copy under a
    previous owner's note, else ``WriteRefused``; the PATCH then carries the new note alone (no content, TTL,
    priority or proxied state), so only the note changes and a concurrent edit is never overwritten.
    """
    if action == "create":
        client.create(zid, rec)
    elif action == "adopt" and restamp:
        if (why := restamp_drift(rec, live)) is not None or live is None:
            raise WriteRefused(why or "the live record is unknown")
        ours = replace(live.record, owner="cs", source=rec.source, proxied=None)
        client.set_comment(zid, str(live_id), comment_for(ours))
    elif action in ("update", "adopt"):  # adopt: the owner comment and the desired content
        client.update(zid, str(live_id), rec, proxied=None if live is None else live.record.proxied)
    elif action == "delete":
        client.delete(zid, str(live_id))
    else:
        raise ValueError("unknown action")


def run(
    rt: Any, *, client: CloudflareClient | None = None, prober: Any = None, fetch: Callable[[str], str] | None = None,
    count: bool = True, actor: str = "system", log_line: Callable[[str], None] = log.info,
) -> RunResult:
    """Reconcile the zone once, then AdGuard's LAN rewrites (WP-202).

    ``count=False`` (a triggered run) never counts toward the A-false streak. The LAN step runs after the zone
    part in its own guard: it never fails the run. Without a survey (skipped, failed) it only does the
    switch-off clean-up, so in ``off`` mode it removes Stackhull's rewrites without a Cloudflare call.
    """
    with _LOCK:
        res = _run_zone(rt, client, prober, fetch, count, actor, log_line)
        res.lan = lan.sync_rewrites(rt, ctx=SimpleNamespace(runtime=rt, log=log_line), survey=res.survey)
        if res.lan.status not in ("skipped",):
            log_line(f"dns lan: {res.lan.status}, {res.lan.added} added, {res.lan.removed} removed, "
                     f"{res.lan.failed} failed, {len(res.lan.conflicts)} conflict(s)")  # fmt: skip
        return res


def _run_zone(rt: Any, client: CloudflareClient | None, prober: Any, fetch: Callable[[str], str] | None,
              count: bool, actor: str, log_line: Callable[[str], None]) -> RunResult:  # fmt: skip
    """Run the zone part of ``run`` (under its lock)."""
    try:
        zone, client = _open(rt, client)
    except _Skip as skip:
        return RunResult("skipped", skip.reason)
    try:
        s = _survey(rt, client, zone, fetch, prober, count, fresh=True)
        plan, zid, live = s.plan, s.zid, s.live
        res = RunResult("ok", counts=plan.counts(), plan=plan, survey=s)
        store.set_state(rt.db, LAST_PLAN, json.dumps(res.counts, sort_keys=True))
        _LAST.clear()
        _LAST.update(at=now_iso(), items=[i.as_dict() for i in plan.items], kept=[i.as_dict() for i in plan.in_sync])
        auto = sorted((i for i in plan.items if i.cls == AUTO), key=lambda i: i.action != "create")
        if auto:
            res.backup_id = _backup(rt, live)  # before the first write
    except _Skip as skip:
        return _finish(rt, RunResult("failed", skip.reason), actor, RECONCILED, log_line)
    except Exception as exc:  # nothing was written; the next run tries again
        return _finish(rt, RunResult("failed", _why(exc)), actor, RECONCILED, log_line)
    failed: dict[str, int] = {}
    forbidden = 0
    for item in auto:
        try:
            _write(client, zid, item.action, item.record, item.live_id, item.live)
            res.applied += 1
        except Exception as exc:  # one failed record never stops the rest
            res.failed += 1
            failed[item.record.type] = failed.get(item.record.type, 0) + 1
            forbidden += isinstance(exc, CloudflareError) and exc.status == 403  # the token lacks DNS:Edit
            log_line(f"dns reconcile: {item.action} {item.record.type} at {mask(item.record.name, zone)} "
                     f"failed: {_why(exc)}")  # fmt: skip
    try:
        res.queued, res.dropped = sync_queue(rt, plan)
    except Exception as exc:  # the writes stand; the run still ends with an activity row
        res.status, res.reason = "failed", f"review queue: {_why(exc)}"
        return _finish(rt, res, actor, RECONCILED, log_line)
    if any(i.record.type == "TLSA" for i in auto):
        _relist_pins(rt, client, zone, zid)
    try:
        store.set_state(rt.db, HEALTH, json.dumps({"at": now_iso(), **_health(rt, s, failed, forbidden)},
                                                  sort_keys=True))  # fmt: skip
        store.set_state(rt.db, HOST_V6, None if s.facts.host_v6 is None else str(s.facts.host_v6))
    except Exception as exc:  # the doctor's view only; the run itself stands
        log_line(f"dns reconcile: the doctor state could not be stored ({_why(exc)})")
    if res.failed:
        res.status = "failed" if not res.applied else "partial"
    if plan.kept:
        log_line(f"dns reconcile: {plan.kept} A record(s) kept (the IPv4 proof is unknown)")
    return _finish(rt, res, actor, RECONCILED, log_line)


def apply_pending(
    rt: Any, ids: Iterable[str | int], *, client: CloudflareClient | None = None, actor: str = "operator",
    log_line: Callable[[str], None] = log.info,
) -> RunResult:
    """Execute approved review items (plan item ids, or queue ids) after a fresh listing and a backup.

    An item whose live record changed or vanished since it was queued (or, for a create, whose record already
    exists) is skipped (``changed since review``) and stays queued for the next run to refresh. A row whose action
    is no longer supported (a legacy ``update_foreign``) is removed from the queue unwritten and reported and
    counted as skipped, its reason starting ``dropped:``; the next run plans that record again.
    """
    wanted = {str(i) for i in ids}
    if not _LOCK.acquire(timeout=LOCK_WAIT_S):
        return RunResult("skipped", "a DNS run is in progress, try again")
    try:
        return _apply_locked(rt, wanted, client, actor, log_line)
    finally:
        _LOCK.release()


def restamp_pending(
    rt: Any, items: Iterable[str], *, client: CloudflareClient | None = None, actor: str = "operator",
    log_line: Callable[[str], None] = log.info,
) -> RunResult:
    """Approve re-stamp rows by their plan item key only (never a queue id) and refuse any row that is not one.

    A queue id can be reused after a row is dropped, so the key (over the action, the wanted record and the live
    target) is what the operator saw. A key no longer queued is skipped (``rows`` says why); a queued row under
    the key that is not a re-stamp adopt is refused unwritten, except a row whose action is no longer supported,
    which is removed from the queue as in the ordinary apply. Everything else is the ordinary queue apply.
    """
    wanted = {str(i) for i in items}
    if not _LOCK.acquire(timeout=LOCK_WAIT_S):
        return RunResult("skipped", "a DNS run is in progress, try again")
    try:
        return _apply_locked(rt, wanted, client, actor, log_line, restamp_only=True)
    finally:
        _LOCK.release()


def _is_restamp(p: store.Pending, body: dict[str, Any]) -> bool:
    return p.action == "adopt" and body.get("restamp") is True


def _apply_locked(rt: Any, wanted: set[str], client: Any, actor: str, log_line: Callable[[str], None], *,
                  restamp_only: bool = False) -> RunResult:  # fmt: skip
    try:
        zone, client = _open(rt, client)
    except _Skip as skip:
        return RunResult("skipped", skip.reason)
    if restamp_only:  # by item key only: a reused queue id never matches
        chosen = [p for p in store.list_pending(rt.db) if (_pending_item(p) or "") in wanted]
    else:
        chosen = [p for p in store.list_pending(rt.db) if str(p.id) in wanted or (_pending_item(p) or "") in wanted]
    gone_keys = sorted(wanted - {_pending_item(p) for p in chosen}) if restamp_only else []
    lost = [{"item": k, "status": "skipped", "reason": "no longer queued: the record or the plan changed since "
             "the list"} for k in gone_keys]  # fmt: skip
    if gone_keys:
        log_line(f"dns restamp: {len(gone_keys)} approved item(s) no longer queued, skipped")
    if not chosen:
        return RunResult("ok", "nothing approved", skipped=len(lost), rows=lost)
    try:
        zid, live = _list(rt, client, zone)
    except Exception as exc:
        reason = exc.reason if isinstance(exc, _Skip) else _why(exc)
        return _finish(rt, RunResult("failed", reason), actor, PENDING_APPLIED, log_line)
    by_id = {lv.id: lv for lv in live}
    res = RunResult("ok", skipped=len(lost), rows=lost)

    def row(p: store.Pending, status: str, reason: str = "") -> None:
        res.rows.append({"item": _pending_item(p) or "", "status": status, "reason": reason})

    gone = {str(p.live_id) for p in chosen if p.action == "delete"}
    pin_ids = {lv.id for lv in live if lv.record.type == "TLSA" and lv.record.owner != "foreign"
               and lv.record.name == X.tlsa_name(zone)}  # fmt: skip
    all_pins = bool(pin_ids) and pin_ids <= gone  # the approval removes every Stackhull pin at once (WP-203)
    ready: list[tuple[store.Pending, Record, bool]] = []  # the row, its record, whether it is a re-stamp
    for p in chosen:
        if p.action not in store.PENDING_ACTIONS:  # a legacy row (``update_foreign``) no handler writes any more
            store.drop_pending(rt.db, p.id)  # settled once: it would fail every apply; the next run re-plans it
            res.skipped += 1  # nothing was written; the approval counts show it beside its row
            why = (f"dropped: the queued action {p.action!r} is no longer supported; the next DNS run plans "
                   "this record again")  # fmt: skip
            log_line(f"dns apply: queue row {p.id} {why}")
            row(p, "skipped", why)
            continue
        try:
            body = json.loads(p.record_json)
            rec = Record(**body["record"])
        except (ValueError, TypeError, KeyError):
            res.skipped += 1
            log_line(f"dns apply: queue row {p.id} is unreadable, skipped")
            row(p, "skipped", "the queue row is unreadable")
            continue
        if restamp_only and not _is_restamp(p, body):  # defence in depth: this path writes a note, nothing else
            res.skipped += 1
            why = f"refused: the queued {p.action} is not a re-stamp; review it on its own (`cs dns pending`)"
            log_line(f"dns restamp: {p.action} {rec.type} at {mask(rec.name, zone)} {why}")
            row(p, "skipped", why)
            continue
        if p.action == "delete" and rec.source.startswith(DKIM_PREFIX):  # WP-200: never by an approval
            res.skipped += 1
            log_line(f"dns apply: delete {rec.type} at {mask(rec.name, zone)} refused: "
                     + DKIM_GONE.format(mask(rec.name, zone)))  # fmt: skip
            row(p, "skipped", "refused: " + DKIM_GONE.format(mask(rec.name, zone)))
            continue
        if p.action == "delete" and (why := _tlsa_delete_refusal(rt, rec, all_pins=all_pins)):
            res.skipped += 1
            log_line(f"dns apply: delete {rec.type} at {mask(rec.name, zone)} refused: {why}")
            row(p, "skipped", f"refused: {why}")
            continue
        if p.action == "create":
            stale = any(lv.record.type == rec.type and lv.record.name == rec.name
                        and lv.record.content == normalize_content(rec.type, rec.content) for lv in live)  # fmt: skip
        else:
            got = by_id.get(str(p.live_id))
            stale = got is None or _snapshot(_live_dict(got)) != _snapshot(body.get("live"))
        if stale:
            res.skipped += 1
            log_line(f"dns apply: {p.action} {rec.type} at {mask(rec.name, zone)} skipped: changed since review")
            row(p, "skipped", "changed since review")
            continue
        ready.append((p, rec, _is_restamp(p, body)))
    ready.sort(key=lambda pr: pr[0].action != "delete")  # a delete frees the name a create needs (CNAME)
    if ready:
        try:
            res.backup_id = _backup(rt, live)
        except Exception as exc:  # no backup, no write
            return _finish(rt, RunResult("failed", f"backup: {_why(exc)}"), actor, PENDING_APPLIED, log_line)
    for p, rec, restamp in ready:
        try:
            _write(client, zid, p.action, rec, p.live_id, by_id.get(str(p.live_id)), restamp=restamp)
            store.drop_pending(rt.db, p.id)
            res.applied += 1
            row(p, "applied")
        except WriteRefused as exc:  # nothing was sent; the row stays queued for the next run to refresh
            res.skipped += 1
            log_line(f"dns apply: {p.action} {rec.type} at {mask(rec.name, zone)} skipped: {exc.reason}")
            row(p, "skipped", exc.reason)
        except Exception as exc:
            res.failed += 1
            log_line(f"dns apply: {p.action} {rec.type} at {mask(rec.name, zone)} failed: {_why(exc)}")
            row(p, "failed", _why(exc))
    if any(rec.type == "TLSA" for _, rec, _r in ready):
        _relist_pins(rt, client, zone, zid)
    if res.failed:
        res.status = "failed" if not res.applied else "partial"
    return _finish(rt, res, actor, PENDING_APPLIED, log_line)


def _snapshot(d: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return the live snapshot for a staleness check; ``proxied`` is left out (an apply uses the fresh value)."""
    if d is None:
        return None
    base = {k: v for k, v in d.items() if k != "proxied"}
    return {**base, "content": normalize_content(d["type"], d["content"])}


# -- job, schedule, triggers ---------------------------------------------------------------------------------


class DnsReconcileError(RuntimeError):
    """A run that reached no plan, or whose every write failed (the job is marked failed)."""


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    try:  # WP-214: a failed MTA-STS redeploy is retried by a later run (bounded); never fails the reconcile
        sts_retry(ctx.runtime, log_line=ctx.log)
    except Exception:
        log.debug("dns mta-sts retry skipped", exc_info=True)
    res = run(ctx.runtime, count=params.get("source") != "trigger", log_line=ctx.log)
    if res.status == "skipped":
        ctx.log(f"dns reconcile skipped: {res.reason}")
    elif res.status == "failed":  # no plan, or every write failed: the job shows it (nothing else depends on it)
        raise DnsReconcileError(f"dns reconcile failed: {res.reason or 'every write failed'}")


def _after(rt: Any) -> Callable[[JobEvent], None]:
    """Return the trigger listener.

    A trigger that lands while a reconcile is queued or running marks it dirty, and one more run is submitted
    when that reconcile ends (a change during a run is never lost).
    """
    dirty = threading.Event()

    def submit() -> None:
        try:
            rt.runner.submit(KIND, {"source": "trigger"}, actor="system")  # never counts toward A false
        except JobConflict:
            dirty.set()

    def listener(event: JobEvent) -> None:
        status = event.data.get("status")
        if event.type != "status" or status not in _FINISHED:
            return
        try:
            job = rt.runner.get(event.job_id)
            kind = job.kind
            if getattr(job, "app_id", None) == mail.APP:
                try:  # before the reconcile it triggers: that run names the policy now served
                    if status == "succeeded" and kind in STALWART_CONFIGURES:
                        new = _configured(rt)
                        if kind == RESTORE_KIND:
                            if new is None:  # no configure ran (Stalwart left stopped): the restored policy is
                                mail.forget_served(rt)  # unknown until the next configure records it (R4b)
                            if rt.settings.dns.mode != "off":
                                submit()  # a restore is no trigger itself; its DKIM keys and policy may differ
                    _settle_sts(rt, event.job_id, status)
                    _follow_up(rt)
                except Exception:
                    log.debug("dns stalwart configure bookkeeping skipped", exc_info=True)
            if kind == KIND:
                if dirty.is_set():
                    dirty.clear()
                    if rt.settings.dns.mode != "off":
                        submit()
            elif status == "succeeded" and kind in TRIGGERS and rt.settings.dns.mode != "off":
                submit()
        except Exception:
            log.debug("dns reconcile trigger skipped", exc_info=True)

    return listener


RESTORE_KIND = "backup.restore"  # re-runs the configure hook of an app that was running (WP-205 R4)
STALWART_CONFIGURES = ("app.install", "app.redeploy", RESTORE_KIND)  # the jobs that run Stalwart's configure hook


STS_REQUEUE = "mta_sts_requeue"  # dns_state: a mode change met a pending Stalwart job; redeploy once after it
STS_RETRY_GAP_S = 600  # a failed MTA-STS redeploy is retried by a DNS run at least this long after it ended


def _configured(rt: Any) -> str | None:
    """After a Stalwart install, redeploy or restore: record the rendered MTA-STS mode, drop a DKIM refusal.

    Return the mode when it is newly served, else ``None``.
    """
    new = mail.record_served(rt)
    mail.forget_dkim(rt)
    return new


def _follow_up(rt: Any) -> None:
    """Redeploy Stalwart once more after its job ended, if a mode change met that job and served is not the setting.

    Bounded: the flag is set only by a ``JobConflict``, and cleared here before the one submit.
    """
    if rt.db is None or not store.get_state(rt.db, STS_REQUEUE):
        return
    store.set_state(rt.db, STS_REQUEUE, None)
    if mail.served_mode(rt) != rt.settings.dns.mta_sts_mode:
        _reconfigure_stalwart(rt, attempt=None)


def _settle_sts(rt: Any, job_id: int, status: str) -> None:
    """After a Stalwart job: clear the tracked MTA-STS redeploy once the setting is served, else mark it failed.

    Any Stalwart configure that serves the setting (a redeploy by hand too) clears it; only the tracked job's
    end without it marks it ``failed`` for a later ``dns.reconcile`` to retry (WP-214).
    """
    track = mail.sts_retry(rt)
    if track is None:
        return
    if mail.served_mode(rt) == rt.settings.dns.mta_sts_mode:
        mail.set_sts_retry(rt, None)
    elif track["state"] == "running" and track.get("job") == job_id:
        mail.set_sts_retry(rt, {**track, "state": "failed", "status": status, "at": now_iso()})


def _age_s(at: Any) -> float:
    try:
        then = datetime.fromisoformat(str(at))
    except ValueError:
        return float("inf")
    return (datetime.now(UTC) - (then if then.tzinfo else then.replace(tzinfo=UTC))).total_seconds()


def sts_retry(rt: Any, *, log_line: Callable[[str], None] | None = None) -> str | None:
    """Retry a failed MTA-STS redeploy (WP-214); return what was done (``retried``, ``gave_up``) or ``None``.

    A tracked redeploy that ended without serving the setting is queued again by a DNS run at least
    ``STS_RETRY_GAP_S`` after it ended, at most ``mail.STS_RETRY_MAX`` times; then DNS gives up (doctor
    ``dns.mail`` says to redeploy by hand). A served setting, DNS off or Stalwart gone ends the tracking.
    """
    track = mail.sts_retry(rt)
    if track is None or rt.db is None:
        return None
    want = rt.settings.dns.mta_sts_mode
    if rt.settings.dns.mode == "off" or not _stalwart_installed(rt) or mail.served_mode(rt) == want:
        mail.set_sts_retry(rt, None)
        return None
    if track["state"] == "running" and track.get("job") is None and store.get_state(rt.db, STS_REQUEUE):
        return None  # a counted retry met a pending Stalwart job: the follow-up after it redeploys
    if track["state"] == "running":  # its end was missed (a restart): read the job itself
        try:
            job = rt.runner.get(int(track["job"]))
        except (KeyError, TypeError, ValueError):
            job = None
        if job is not None and job.status not in _FINISHED:
            return None
        track = {**track, "state": "failed", "status": getattr(job, "status", "unknown"), "at": now_iso()}
        mail.set_sts_retry(rt, track)
    if track["state"] != "failed" or _age_s(track.get("at")) < STS_RETRY_GAP_S:
        return None
    attempt = int(track.get("attempt") or 0)
    detail = {"want": want, "attempt": attempt, "max": mail.STS_RETRY_MAX}
    if attempt >= mail.STS_RETRY_MAX:
        mail.set_sts_retry(rt, {**track, "state": "gave_up", "at": now_iso()})
        activity.record(rt.db, actor="system", action="dns.mta_sts_gave_up", target=mail.APP, detail=detail)
        if log_line:
            log_line(f"mta-sts: Stalwart's redeploy failed {attempt + 1} times; redeploy it by hand")
        return "gave_up"
    if not _reconfigure_stalwart(rt, attempt=attempt + 1):
        if not store.get_state(rt.db, STS_REQUEUE):
            return None  # Stalwart went away meanwhile: nothing was queued, nothing to follow up
        # a Stalwart job is pending: the follow-up after it redeploys (STS_REQUEUE); the attempt still counts, so
        # the follow-up's redeploy is this retry and STS_RETRY_MAX stays strict (WP-214 review S3)
        mail.set_sts_retry(rt, {**track, "want": want, "attempt": attempt + 1, "job": None, "state": "running",
                                "at": now_iso()})  # fmt: skip
    activity.record(rt.db, actor="system", action="dns.mta_sts_retry", target=mail.APP,
                    detail={**detail, "attempt": attempt + 1})  # fmt: skip
    if log_line:
        log_line(f"mta-sts: retrying Stalwart's redeploy ({attempt + 1}/{mail.STS_RETRY_MAX})")
    return "retried"


def _stalwart_installed(rt: Any) -> bool:
    from stackhull.lifecycle import records  # late: the lifecycle imports the dns layer's peers

    rec = records.get_app(rt.db, mail.APP) if rt.db is not None else None
    return rec is not None and rec.installed


def _reconfigure_stalwart(rt: Any, *, attempt: int | None = 0) -> bool:
    """``mta_sts_mode`` changed: queue Stalwart's redeploy, whose configure hook writes the policy (WP-203).

    The DNS run that follows the redeploy (a trigger) publishes the new ``_mta-sts`` id; until then every run
    keeps the id of the policy Stalwart still serves (``mail.served_mode``). The queued job is tracked for the
    bounded retry (WP-214): ``attempt`` 0 is an operator change, ``None`` keeps the tracked count (a follow-up).
    Return whether a job was queued.
    """
    if not _stalwart_installed(rt):
        return False
    try:
        job_id = rt.runner.submit("app.redeploy", {"app": mail.APP}, app_id=mail.APP, actor="system")
    except JobConflict:  # a Stalwart job is queued or running: it may render the old mode, so follow it up
        store.set_state(rt.db, STS_REQUEUE, "1")
        return False
    want = rt.settings.dns.mta_sts_mode
    if attempt is None:
        prev = mail.sts_retry(rt) or {}
        attempt = int(prev.get("attempt") or 0) if prev.get("want") == want else 0
    mail.set_sts_retry(rt, {"want": want, "attempt": attempt, "job": job_id, "state": "running", "at": now_iso()})
    return True


def _sts_due(rt: Any, changed: list[str]) -> bool:
    """Say whether a ``dns`` change needs Stalwart's configure: the policy mode, or DNS turned on (WP-205).

    Stalwart's configure writes the MTA-STS policy only while ``dns.mode`` is not ``off``; turning it on
    redeploys Stalwart when the mode it serves is not the setting (never recorded: it was off since install).
    """
    if rt.settings.dns.mode == "off":
        return False
    if "mta_sts_mode" in changed:
        return True
    return "mode" in changed and mail.served_mode(rt) != rt.settings.dns.mta_sts_mode


def _on_settings(rt: Any) -> Callable[[str, list[str], str], None]:
    """Return the settings listener: switching the LAN rewrites off (or DNS ``off``) submits one clean-up run.

    The run removes Stackhull's rewrites and scoped rules from AdGuard (WP-202, WP-229); in ``off`` mode it makes no Cloudflare call.
    An ``mta_sts_mode`` change queues Stalwart's redeploy (WP-203).
    """

    def listener(group: str, changed: list[str], actor: str) -> None:
        if group == "dns" and _sts_due(rt, changed or []):
            try:
                _reconfigure_stalwart(rt)
            except Exception:
                log.debug("dns mta-sts reconfigure trigger skipped", exc_info=True)
        if group != "dns" or not {"mode", "lan_rewrites"} & set(changed or []):
            return
        try:
            s = rt.settings.dns
            if (s.mode == "off" or not s.lan_rewrites) and (lan.ledger(rt) or lan.rules_state(rt)):
                rt.runner.submit(KIND, {"source": "trigger"}, actor="system")
        except JobConflict:
            pass  # a queued run reads the new settings; a running one is followed by the next trigger or schedule
        except Exception:
            log.debug("dns lan clean-up trigger skipped", exc_info=True)

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: reconcile after an install, remove, redeploy, edge apply, forward check or cert issue.

    An adguard install or redeploy is one of them, so its LAN rewrites follow (WP-202); a DNS settings change
    that switches the LAN rewrites off submits the clean-up run.
    """
    rt.runner.add_listener(_after(rt))
    if (add := getattr(getattr(rt, "store", None), "add_listener", None)) is not None:
        add(_on_settings(rt))
    try:  # an install from before WP-203 has no served mode: its last configure wrote the current setting,
        # unless DNS is off: then configure leaves the policy alone and nothing is served by Stackhull (WP-205)
        # (WP-214 R4b) only when never recorded: a value a stopped restore cleared stays cleared
        if rt.settings.dns.mode != "off" and not mail.served_recorded(rt) and _stalwart_installed(rt):
            mail.mark_served(rt, rt.settings.dns.mta_sts_mode)
    except Exception:
        log.debug("dns mta-sts served mode not seeded", exc_info=True)


def _scheduled(rt: Any) -> int | None:
    if rt.settings.dns.mode == "off":
        return None  # no job, no call
    return rt.runner.submit(KIND, {}, actor="scheduler")


def register_schedule(scheduler: Any) -> None:
    """Every six hours, the first run half an hour after the forward check's; the actor is ``scheduler``."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S, jitter=300, offset=OFFSET_S), _scheduled)


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
