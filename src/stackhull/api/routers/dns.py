"""DNS routes (WP-199, ADR-085, D24): status, plan, review queue, manual rows, import, backups, run, token check.

Admin session and CSRF like every router. Approving review items and restoring a backup write the zone, so both
need a recent re-auth (SECURITY S8). The admin sees the zone's names and addresses (their own host); they are
never logged, and no answer carries the Cloudflare token. Settings stay in the settings router (``dns`` group).
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, Field

from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode, field_errors
from stackhull.api.routers.apps import JobAccepted, accepted
from stackhull.dns import desired as D
from stackhull.dns import extras
from stackhull.dns import facts as F
from stackhull.dns import importer, live, reconcile, restore, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError
from stackhull.dns.model import fqdn

router = APIRouter(prefix="/api/dns")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
_SENSITIVE: dict[str, Any] = {"dependencies": [Depends(require_recent_reauth)], "openapi_extra": {"x-sensitive": True}}


class DnsLastRun(BaseModel):
    """The last reconcile, apply or restore: counts only."""

    status: str
    at: str | None = None
    reason: str = ""
    counts: dict[str, int] = {}


class DnsPublicV4(BaseModel):
    """The NAT's public IPv4 as last learned (D23); ``stale``: the last fetch failed."""

    value: str | None
    fresh: bool
    stale: bool
    at: str | None


class DnsNat4(BaseModel):
    """The v4 forward proof of one port: ok | no | unknown."""

    port: int
    proto: str
    state: str


class DnsFacts(BaseModel):
    """The facts the desired records are built from."""

    public_v4: DnsPublicV4
    host_v6: str | None
    host_v6_prefix: str | None = None  # the /64 of ``host_v6``, e.g. 2001:db8:1:2::/64
    dnssec: Literal["active", "inactive", "unknown"] = "unknown"  # the zone fact the last run read (cached)
    nat4: list[DnsNat4]


class DnsStatus(BaseModel):
    """The DNS status page."""

    mode: str
    domain_set: bool
    zone_known: bool
    cloudflare_configured: bool  # the token is stored; no "token" in the key: the CLI output redactor masks it
    last_run: DnsLastRun | None
    facts: DnsFacts
    pending: int


class DnsVerify(BaseModel):
    """A live DNSSEC and DANE verification through a public validating resolver (read-only)."""

    dnssec: Literal["secure", "unsigned", "ds-missing", "bogus", "unknown"] = "unknown"
    tlsa: Literal["ok", "unvalidated", "absent", "bogus", "unknown"] = "unknown"
    tlsa_records: int = 0  # the ``3 1 1`` records served at the mail TLSA name
    current_pin_live: bool | None = None  # None: no certificate or no next key to compare with yet
    next_pin_live: bool | None = None


class DnsRecordOut(BaseModel):
    """One record (desired or live)."""

    type: str
    name: str
    content: str
    ttl: int
    priority: int | None = None
    data: dict[str, Any] | None = None
    owner: str
    source: str
    proxied: bool | None = None  # the live orange-cloud state (A/AAAA/CNAME); a desired record is never proxied


class DnsLiveOut(DnsRecordOut):
    """A live record with its Cloudflare id."""

    id: str
    comment: str | None = None


class DnsPlanItemOut(BaseModel):
    """One planned change; ``class`` is auto | review | listed."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    cls: str = Field(alias="class")
    action: str
    record: DnsRecordOut
    live_id: str | None
    proxied: bool | None = None  # the proxied state of the record this item acts on, when known
    reason: str


class DnsPlan(BaseModel):
    """A plan: ``fresh`` computed now (no write), else the last run's (``items`` empty after a restart)."""

    fresh: bool
    at: str | None
    counts: dict[str, Any]
    items: list[DnsPlanItemOut]
    notes: list[str] = []


class DnsPendingOut(BaseModel):
    """One review-queue row; approve or reject it by ``id`` (the queue id)."""

    id: int
    action: str
    item: str | None
    record: DnsRecordOut | None
    live: DnsLiveOut | None
    reason: str
    created_at: str


class DnsIds(BaseModel):
    """Queue ids."""

    model_config = ConfigDict(extra="forbid")
    ids: list[int]


class DnsSuggestionIds(BaseModel):
    """Import suggestion ids."""

    model_config = ConfigDict(extra="forbid")
    ids: list[str]


class DnsRunOut(BaseModel):
    """The outcome of an apply or a restore: counts only."""

    status: str
    reason: str
    applied: int
    failed: int
    skipped: int
    backup_id: int | None


class DnsItemKeys(BaseModel):
    """Plan item keys (a queue row's ``item``): an approval that never moves to a row queued since under a reused id."""

    model_config = ConfigDict(extra="forbid")
    items: list[Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]]


class DnsRowOut(BaseModel):
    """One approved item's outcome: applied | skipped | failed, with the reason when it was not applied."""

    item: str
    status: Literal["applied", "skipped", "failed"]
    reason: str = ""


class DnsRestampOut(DnsRunOut):
    """A re-stamp approval: the counts plus each approved item's outcome."""

    rows: list[DnsRowOut]


class DnsRejected(BaseModel):
    """How many queue rows were rejected."""

    rejected: int


class DnsManualOut(BaseModel):
    """One manual row."""

    id: int
    name: str
    kind: str
    v6_suffix: str | None
    v4_mode: str
    v4_fixed: str | None
    lan_addr: str | None
    value: str | None
    priority: int | None
    enabled: bool
    created_at: str
    updated_at: str


Kind = Literal["host", "cname", "txt", "mx", "srv", "caa"]


class DnsManualCreate(BaseModel):
    """``POST`` body. srv value: ``<weight> <port> <target>`` (priority separate); caa: ``<flags> <tag> "<value>"``."""

    model_config = ConfigDict(extra="forbid")
    name: str
    kind: Kind
    v6_suffix: str | None = None
    v4_mode: Literal["nat", "none", "fixed"] = "none"
    v4_fixed: str | None = None
    lan_addr: str | None = None
    value: str | None = None
    priority: int | None = None
    enabled: bool = True


class DnsManualUpdate(BaseModel):
    """``PUT`` body: only the fields to change (``null`` clears an optional field)."""

    model_config = ConfigDict(extra="forbid")
    name: str | None = None
    kind: Kind | None = None
    v6_suffix: str | None = None
    v4_mode: Literal["nat", "none", "fixed"] | None = None
    v4_fixed: str | None = None
    lan_addr: str | None = None
    value: str | None = None
    priority: int | None = None
    enabled: bool | None = None


class DnsSuggestion(BaseModel):
    """A manual row the import proposes; ``accept`` creates it."""

    id: str
    name: str
    kind: str
    v6_suffix: str | None = None
    v4_mode: str | None = None
    v4_fixed: str | None = None
    value: str | None = None
    priority: int | None = None
    note: str | None = None
    live_ids: list[str] = []


class DnsImportOut(BaseModel):
    """The import: queued adopts, suggestions, counts by owner and type, every live record."""

    adopt: list[DnsPlanItemOut]
    queued: int
    suggestions: list[DnsSuggestion]
    counts: dict[str, dict[str, int]]
    records: list[DnsLiveOut]
    notes: list[str]


class DnsBackupOut(BaseModel):
    """A zone backup, without its payload."""

    id: int
    taken_at: str
    reason: str
    record_count: int


class DnsRestoreBody(BaseModel):
    """``force`` lifts the write cap."""

    model_config = ConfigDict(extra="forbid")
    force: bool = False


class DnsTokenCheck(BaseModel):
    """The token check: never the token, never Cloudflare's message."""

    valid: bool
    zone_found: bool


DNS_OFF = "DNS management is off: switch it to review first (Settings → DNS), then try again"


def _require_on(rt: Any) -> None:
    """409 ``dns_off`` before any Cloudflare call while ``dns.mode`` is ``off`` (WP-214)."""
    if rt.settings.dns.mode == "off":
        raise ApiError(ErrorCode.DNS_OFF, DNS_OFF)


def _unavailable(reason: str) -> ApiError:
    return ApiError(ErrorCode.CONFLICT, f"dns: {reason}")


def _cf(exc: CloudflareError) -> ApiError:
    return ApiError(ErrorCode.UNAVAILABLE, f"cloudflare answered {exc.status} (code {exc.code})")


def _item(d: dict[str, Any]) -> dict[str, Any]:
    return d  # ``PlanItem.as_dict`` already carries ``class`` (the alias of ``cls``)


def _run_out(res: reconcile.RunResult) -> dict[str, Any]:
    return {"status": res.status, "reason": res.reason, "applied": res.applied, "failed": res.failed,
            "skipped": res.skipped, "backup_id": res.backup_id}  # fmt: skip


def _nat4(rt: Any) -> list[dict[str, Any]]:
    out = []
    for port, proto in sorted(D.all_ports(rt)):
        name = f"{port}/{proto}"
        if F._valid(store.get_state(rt.db, f"nat4:{name}")):
            state = "ok"
        elif int(store.get_state(rt.db, f"nat4_fails:{name}") or 0) >= F.STREAK:
            state = "no"
        else:
            state = "unknown"
        out.append({"port": port, "proto": proto, "state": state})
    return out


def _dnssec_state(rt: Any) -> str:
    """Return the cached zone DNSSEC fact (no Cloudflare call): ``active``, ``inactive`` or ``unknown``."""
    raw = store.get_state(rt.db, "dnssec")
    if raw is None or raw == "unknown":
        return "unknown"
    return "active" if raw == "active" else "inactive"


@router.get("/status", response_model=DnsStatus)
def dns_status(rt: Runtime) -> dict[str, Any]:
    """Mode, zone and token presence, the last run, the facts as last learned, and the pending count."""
    last = None
    try:
        raw = json.loads(store.get_state(rt.db, reconcile.LAST_RUN) or "null")
    except ValueError:
        raw = None
    if isinstance(raw, dict):
        counts = (raw.get("plan") or {}).get("class") or {}
        last = {"status": str(raw.get("status")), "at": raw.get("at"), "reason": str(raw.get("reason") or ""),
                "counts": {k: int(v) for k, v in counts.items()}}  # fmt: skip
    value = store.get_state(rt.db, "public_v4")
    stale = store.get_state(rt.db, "public_v4_stale") == "1"
    v6 = F.host_v6(rt)
    return {
        "mode": rt.settings.dns.mode, "domain_set": bool(fqdn(rt.settings.edge.domain or "")),
        "zone_known": reconcile.zone_known(rt), "cloudflare_configured": rt.secrets.exists(TOKEN_SECRET),
        "last_run": last,
        "facts": {"public_v4": {"value": value, "fresh": value is not None and not stale, "stale": stale,
                                "at": store.get_state(rt.db, "public_v4_at")},
                  "host_v6": str(v6) if v6 is not None else None,
                  "host_v6_prefix": str(F.prefix64(v6)) if v6 is not None else None,
                  "dnssec": _dnssec_state(rt), "nat4": _nat4(rt)},
        "pending": len(store.list_pending(rt.db)),
    }  # fmt: skip


@router.get("/verify", response_model=DnsVerify)
def dns_verify(rt: Runtime) -> dict[str, Any]:
    """Validate the zone's DNSSEC chain and read the mail TLSA records live (public resolver, no write).

    Read-only and independent of Cloudflare: ``ds-missing`` catches a signed zone whose registrar DS is missing,
    and ``tlsa`` reports whether the served mail key's pin and the next rotation pin are served and validated.
    """
    zone = fqdn(rt.settings.edge.domain or "")
    if not zone:
        return {"dnssec": "unknown", "tlsa": "unknown"}
    cur = nxt = None
    try:
        from stackhull.certs import tlsa_keys  # late: certs imports the lifecycle

        name = tlsa_keys.mail_cert(rt)
        if name:
            cur, nxt = tlsa_keys.current_spki(rt, name), tlsa_keys.next_spki(rt, name)
    except Exception:  # a key lookup never fails the verification
        pass
    state, records = live.tlsa_records(extras.tlsa_name(zone))
    hexes = {h for (usage, sel, match, h) in records if (usage, sel, match) == (3, 1, 1)}
    return {"dnssec": live.dnssec_status(zone), "tlsa": state, "tlsa_records": len(hexes),
            "current_pin_live": None if cur is None else cur in hexes,
            "next_pin_live": None if nxt is None else nxt in hexes}  # fmt: skip


@router.get("/plan", response_model=DnsPlan)
def dns_plan(rt: Runtime, fresh: bool = False, include_kept: bool = False) -> dict[str, Any]:
    """Return the last run's plan; ``fresh=true`` computes one now (Cloudflare GETs only, no write; 409 ``dns_off``).

    ``include_kept=true`` adds the in-sync records (class ``kept``, action ``keep``) to ``items``.
    """
    if fresh:
        _require_on(rt)
        try:
            s = reconcile.survey(rt)
        except reconcile.DnsUnavailable as exc:
            raise _unavailable(exc.reason) from None
        except CloudflareError as exc:
            raise _cf(exc) from None
        shown = s.plan.items + (s.plan.in_sync if include_kept else [])
        return {"fresh": True, "at": None, "counts": s.plan.counts(), "notes": s.want.notes,
                "items": [_item(i.as_dict()) for i in shown]}  # fmt: skip
    mem = reconcile.last_plan()
    try:
        counts = json.loads(store.get_state(rt.db, reconcile.LAST_PLAN) or "{}")
    except ValueError:
        counts = {}
    return {"fresh": False, "at": mem.get("at"), "counts": counts, "items": [_item(i) for i in mem.get("items", []) + (mem.get("kept", []) if include_kept else [])]}


def _pending_out(p: store.Pending) -> dict[str, Any]:
    try:
        body = json.loads(p.record_json)
    except ValueError:
        body = {}
    return {"id": p.id, "action": p.action, "item": body.get("item"), "record": body.get("record"),
            "live": body.get("live"), "reason": p.reason, "created_at": p.created_at}  # fmt: skip


@router.get("/pending", response_model=list[DnsPendingOut])
def dns_pending(rt: Runtime) -> list[dict[str, Any]]:
    """Return the review queue, oldest first."""
    return [_pending_out(p) for p in store.list_pending(rt.db)]


@router.post("/pending/apply", response_model=DnsRunOut, **_SENSITIVE)
def dns_pending_apply(body: DnsIds, rt: Runtime) -> dict[str, Any]:
    """Approve queue rows by queue id (a row re-queued since is refused by its id); needs a recent re-auth."""
    res = reconcile.apply_pending(rt, [int(i) for i in body.ids])
    if res.status == "skipped" and "in progress" in res.reason:
        raise _unavailable(res.reason)
    return _run_out(res)


@router.post("/pending/restamp", response_model=DnsRestampOut, **_SENSITIVE)
def dns_pending_restamp(body: DnsItemKeys, rt: Runtime) -> dict[str, Any]:
    """Approve re-stamp rows by item key (never a queue id); any other row under a key is refused unwritten.

    Each row is checked like ``/pending/apply`` (a backup first, the live record re-read) and only its note is
    written. ``rows`` gives every approved key's outcome. Needs a recent re-auth.
    """
    res = reconcile.restamp_pending(rt, body.items)
    if res.status == "skipped" and "in progress" in res.reason:
        raise _unavailable(res.reason)
    return {**_run_out(res), "rows": res.rows}


@router.post("/pending/reject", response_model=DnsRejected)
def dns_pending_reject(body: DnsIds, rt: Runtime) -> dict[str, int]:
    """Drop queue rows; the next run does not queue them again unless their content changes."""
    try:
        return {"rejected": reconcile.reject_pending(rt, body.ids)}
    except reconcile.DnsUnavailable as exc:
        raise _unavailable(exc.reason) from None


def _manual_out(row: store.ManualRow) -> dict[str, Any]:
    return dict(row.__dict__)


def _invalid(exc: store.DnsStoreError) -> ApiError:
    """Map a store refusal: a duplicate row is a 409 (WP-205 R7), any other a 422 field error."""
    if isinstance(exc, store.DnsDuplicate):
        return ApiError(ErrorCode.CONFLICT, str(exc), {"field": exc.field or "name"})
    return field_errors({f"body.{exc.field or 'name'}": [str(exc)]}, "invalid manual DNS row")


@router.get("/manual", response_model=list[DnsManualOut])
def dns_manual_list(rt: Runtime) -> list[dict[str, Any]]:
    """Every manual row."""
    return [_manual_out(r) for r in store.list_manual(rt.db)]


@router.post("/manual", response_model=DnsManualOut, status_code=201, **_SENSITIVE)  # WP-205 S2
def dns_manual_create(body: DnsManualCreate, rt: Runtime) -> dict[str, Any]:
    """Add a manual row (validated like the store: a bad field is a 422 field error)."""
    try:
        return _manual_out(store.add_manual(rt.db, **body.model_dump()))
    except store.DnsStoreError as exc:
        raise _invalid(exc) from None


@router.put("/manual/{row_id}", response_model=DnsManualOut, **_SENSITIVE)
def dns_manual_update(row_id: int, body: DnsManualUpdate, rt: Runtime) -> dict[str, Any]:
    """Change a manual row; only the fields sent change."""
    try:
        return _manual_out(store.update_manual(rt.db, row_id, **body.model_dump(exclude_unset=True)))
    except KeyError:
        raise ApiError(ErrorCode.NOT_FOUND, "no such manual row") from None
    except store.DnsStoreError as exc:
        raise _invalid(exc) from None


@router.delete("/manual/{row_id}", status_code=204, **_SENSITIVE)
def dns_manual_delete(row_id: int, rt: Runtime) -> Response:
    """Remove a manual row (the next run plans the delete of its records, in review)."""
    if not store.remove_manual(rt.db, row_id):
        raise ApiError(ErrorCode.NOT_FOUND, "no such manual row")
    return Response(status_code=204)


@router.post("/import", response_model=DnsImportOut, **_SENSITIVE)
def dns_import(rt: Runtime) -> dict[str, Any]:
    """Read the zone (no write), queue exact-match adopts, store manual-row suggestions; 409 ``dns_off`` when off."""
    _require_on(rt)
    try:
        res = importer.import_zone(rt)
    except reconcile.DnsUnavailable as exc:
        raise _unavailable(exc.reason) from None
    except CloudflareError as exc:
        raise _cf(exc) from None
    out = res.as_dict()
    out["adopt"] = [_item(i) for i in out["adopt"]]
    return out


@router.post("/import/accept", response_model=list[DnsManualOut], **_SENSITIVE)
def dns_import_accept(body: DnsSuggestionIds, rt: Runtime) -> list[dict[str, Any]]:
    """Create manual rows from suggestions; the next run's adopt of the matching record is still in review."""
    try:
        return [_manual_out(r) for r in importer.accept_suggestions(rt, body.ids)]
    except store.DnsStoreError as exc:
        raise _invalid(exc) from None


@router.get("/backups", response_model=list[DnsBackupOut])
def dns_backups(rt: Runtime) -> list[dict[str, Any]]:
    """Zone backups, newest first, without their payload."""
    return [{"id": b.id, "taken_at": b.taken_at, "reason": b.reason, "record_count": b.record_count}
            for b in store.list_backups(rt.db)]  # fmt: skip


@router.post("/backups/{backup_id}/restore", response_model=DnsRunOut, **_SENSITIVE)
def dns_restore(backup_id: int, rt: Runtime, body: DnsRestoreBody | None = None) -> dict[str, Any]:
    """Restore the Stackhull records of a backup; needs a recent re-auth. Over the write cap is a 409 unless ``force``."""
    if store.get_backup(rt.db, backup_id) is None:
        raise ApiError(ErrorCode.NOT_FOUND, "no such DNS backup")
    res = restore.restore(rt, backup_id, force=bool(body and body.force))
    if res.status in ("refused", "skipped"):
        raise ApiError(ErrorCode.CONFLICT, f"dns: {res.reason}", {"status": res.status})
    return _run_out(res)


@router.post("/run", response_model=JobAccepted, status_code=202)
def dns_run(rt: Runtime, response: Response) -> dict[str, int]:
    """Queue a ``dns.reconcile`` job (409 while one is queued or running, or when DNS is off)."""
    if rt.settings.dns.mode == "off":
        raise _unavailable("dns is off; set dns.mode to review or auto first")
    return accepted(response, rt.runner.submit(reconcile.KIND, {}, actor="operator"))


@router.get("/token/verify", response_model=DnsTokenCheck)
def dns_token_verify(rt: Runtime) -> dict[str, bool]:
    """Check the stored token and look the zone up; answers booleans only (409 ``dns_off`` when off, no call)."""
    _require_on(rt)
    if not rt.secrets.exists(TOKEN_SECRET):
        return {"valid": False, "zone_found": False}
    client = CloudflareClient(rt.secrets.get(TOKEN_SECRET).reveal())
    try:
        valid = (client.verify_token() or {}).get("status") == "active"
    except CloudflareError:
        return {"valid": False, "zone_found": False}
    zone = fqdn(rt.settings.edge.domain or "")
    try:
        found = bool(zone) and client.zone_id(zone) is not None
    except CloudflareError:
        found = False
    return {"valid": valid, "zone_found": found}
