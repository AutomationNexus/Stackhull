"""Restore a DNS backup: put StackHull-tagged records back as the backup had them.

Only StackHull-tagged records (the owner comment) are written: one missing live is re-created, one whose content
differs is reset (PATCH), one live but not in the backup is deleted, unless an approval could not delete it
either (a DKIM record, a TLSA pin the apply path keeps: skipped, with a reason). A foreign record is never touched; a foreign
record now sitting where a backup record was makes that record skipped, with a reason. A fresh ``pre-restore``
backup is taken before the first write. More writes than ``dns.write_cap`` is refused unless ``force`` (the API
offers it only after a recent re-auth). Same lock as the reconcile; logs carry counts and masked labels only.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from stackhull.dns import extras as X
from stackhull.dns import reconcile as R
from stackhull.dns import store
from stackhull.dns.cloudflare import CloudflareClient, LiveRecord
from stackhull.dns.model import Record, is_ours, key
from stackhull.dns.plan import DKIM_GONE, DKIM_PREFIX, conflicts, mask, same
from stackhull.core import naming

log = logging.getLogger(__name__)

RESTORED = "dns.restored"
_FIELDS = ("type", "name", "content", "ttl", "priority", "data", "source")


def _record(d: dict[str, Any]) -> Record:
    return Record(**{k: d.get(k) for k in _FIELDS}, owner=naming.DNS_OWNER)  # type: ignore[arg-type]


def _pool(rec: Record, have: Record) -> bool:
    """Whether ``have`` is the live record ``rec`` restores: the same identity; a TLSA pin by its content.

    TLSA sources are always ``tlsa:current``/``tlsa:next``, so after a key rollover the same identity holds
    another pin: matching it would PATCH the old pin over the live one past the delete refusal.
    Like the plan's TLSA pool, a pin matches only the same pin at the name; any other is a create plus a delete.
    """
    if rec.type == "TLSA":
        return have.type == "TLSA" and have.name == rec.name and same(rec, have)
    return key(have) == key(rec)


def _differs(want: Record, have: Record) -> bool:
    return not same(want, have) or want.ttl != have.ttl or (want.type == "SRV" and want.priority != have.priority)


def plan_restore(backup: list[dict[str, Any]], live: list[LiveRecord],
                 zone: str) -> tuple[list[tuple[str, Record, str | None]], list[str]]:  # fmt: skip
    """Return ``(writes, skipped reasons)``; a write is ``(create | update | delete, record, live id)``."""
    mine = [lv for lv in live if is_ours(lv.record.owner)]
    foreign = [lv for lv in live if not is_ours(lv.record.owner)]
    wanted = [(d.get("id"), _record(d)) for d in backup if is_ours(d.get("owner"))]
    free = {lv.id: lv for lv in mine}
    writes: list[tuple[str, Record, str | None]] = []
    skipped: list[str] = []
    rest: list[Record] = []
    for bid, rec in wanted:  # first pass: the same Cloudflare id
        lv = free.get(str(bid)) if bid else None
        if lv is None or (rec.type == "TLSA" and not _pool(rec, lv.record)):
            rest.append(rec)
            continue
        free.pop(lv.id)
        if _differs(rec, lv.record):
            writes.append(("update", rec, lv.id))
    for rec in rest:  # second pass: the same identity under a new id, the same content first
        cands = sorted((lv for lv in free.values() if _pool(rec, lv.record)),
                       key=lambda lv: (not same(rec, lv.record), lv.id))  # fmt: skip
        if cands:
            lv = free.pop(cands[0].id)
            if _differs(rec, lv.record):
                writes.append(("update", rec, lv.id))
            continue
        if any(conflicts(rec, f.record) or (f.record.type == rec.type and f.record.name == rec.name)
               for f in foreign):  # fmt: skip
            skipped.append(f"{rec.type} at {mask(rec.name, zone)}: a foreign record sits there now")
            continue
        writes.append(("create", rec, None))
    writes.extend(("delete", lv.record, lv.id) for lv in sorted(free.values(), key=lambda lv: lv.id))
    order = {"delete": 0, "update": 1, "create": 2}  # a delete frees the name a create needs (CNAME)
    writes.sort(key=lambda w: order[w[0]])
    return writes, skipped


def refuse_deletes(rt: Any, writes: list[tuple[str, Record, str | None]], live: list[LiveRecord],
                   zone: str) -> tuple[list[tuple[str, Record, str | None]], list[str]]:  # fmt: skip
    """Drop the deletes an approval could not make either; return ``(writes, skipped reasons)``.

    A DKIM record is never deleted by a restore, and a TLSA delete follows the apply path's refusal: kept
    while the DNSSEC status is unknown and for a pin of the served or the next mail key.
    """
    gone = {lid for action, _, lid in writes if action == "delete"}
    pin_ids = {lv.id for lv in live if lv.record.type == "TLSA" and lv.record.owner != "foreign"
               and lv.record.name == X.tlsa_name(zone)}  # fmt: skip
    all_pins = bool(pin_ids) and pin_ids <= gone
    kept: list[tuple[str, Record, str | None]] = []
    skipped: list[str] = []
    for action, rec, lid in writes:
        at = f"{rec.type} at {mask(rec.name, zone)}"
        if action == "delete" and (rec.source or "").startswith(DKIM_PREFIX):
            skipped.append(f"{at}: delete refused: {DKIM_GONE.format(mask(rec.name, zone))}")
        elif action == "delete" and (why := R._tlsa_delete_refusal(rt, rec, all_pins=all_pins)):
            skipped.append(f"{at}: delete refused: {why}")
        else:
            kept.append((action, rec, lid))
    return kept, skipped


def restore(rt: Any, backup_id: int, *, client: CloudflareClient | None = None, force: bool = False,
            actor: str = "operator", log_line: Callable[[str], None] = log.info) -> R.RunResult:  # fmt: skip
    """Restore the StackHull records of one backup; ``refused`` over the write cap without ``force``."""
    if not R._LOCK.acquire(timeout=R.LOCK_WAIT_S):
        return R.RunResult("skipped", "a DNS run is in progress, try again")
    try:
        return _locked(rt, backup_id, client, force, actor, log_line)
    finally:
        R._LOCK.release()


def _locked(rt: Any, backup_id: int, client: Any, force: bool, actor: str,
            log_line: Callable[[str], None]) -> R.RunResult:  # fmt: skip
    try:
        zone, client = R._open(rt, client)
    except R._Skip as skip:
        return R.RunResult("skipped", skip.reason)
    got = store.get_backup(rt.db, backup_id)  # read before the pre-restore backup can prune it
    if got is None:
        return R.RunResult("failed", "no such backup")
    try:
        payload = json.loads(got.payload)
        if not isinstance(payload, list):
            raise ValueError
    except ValueError:
        return R._finish(rt, R.RunResult("failed", "the backup is unreadable"), actor, RESTORED, log_line)
    try:
        zid, live = R._list(rt, client, zone)
        by_id = {lv.id: lv for lv in live}
        writes, skipped = plan_restore(payload, live, zone)
        writes, refused = refuse_deletes(rt, writes, live, zone)
        skipped += refused
    except Exception as exc:  # nothing was written
        reason = exc.reason if isinstance(exc, R._Skip) else R._why(exc)
        return R._finish(rt, R.RunResult("failed", reason), actor, RESTORED, log_line)
    res = R.RunResult("ok", skipped=len(skipped))
    for why in skipped:
        log_line(f"dns restore: skipped {why}")
    cap = rt.settings.dns.write_cap
    if len(writes) > cap and not force:
        res.status = "refused"
        res.reason = f"the restore needs {len(writes)} writes, over the write cap of {cap}; repeat it with force"
        return R._finish(rt, res, actor, RESTORED, log_line)
    if writes:
        try:
            res.backup_id = R._backup(rt, live, reason="pre-restore")
        except Exception as exc:  # no backup, no write
            return R._finish(rt, R.RunResult("failed", f"backup: {R._why(exc)}"), actor, RESTORED, log_line)
    for action, rec, live_id in writes:
        try:
            R._write(client, zid, action, rec, live_id, None if live_id is None else by_id.get(live_id))
            res.applied += 1
        except Exception as exc:  # one failed record never stops the rest
            res.failed += 1
            log_line(f"dns restore: {action} {rec.type} at {mask(rec.name, zone)} failed: {R._why(exc)}")
    if res.failed:
        res.status = "failed" if not res.applied else "partial"
    return R._finish(rt, res, actor, RESTORED, log_line)
