"""The ``dns.*`` doctor checks (WP-203): the truth about DNS management, from the last ``dns.reconcile`` run.

Every check but ``dns.mode`` and ``dns.token_scope`` (an ``ok`` saying it was not checked, no call) is silent
(``None``) while ``dns.mode`` is ``off``. They read what the last run
stored in ``dns_state`` (``last_run``, ``last_plan``, ``health``, ``dnssec``, ``tlsa_live``, ``lan_last``,
``dkim_read``, ``mta_sts_served``) and the review queue. ``dns.dnssec`` and ``dns.tlsa`` also probe the live
DNS: a validating resolver's AD bit proves the DNSSEC chain, and a TLSA query proves the DANE pins are served
(a missing registrar DS or a zone that stopped validating shows here even while Cloudflare reads ``active``).
``dns.token_scope`` calls Cloudflare (the token verify and the zone lookup, two GETs with a timeout) and
``dns.ptr`` resolves (two reverse lookups, each in a daemon thread with a timeout). A probe error is a ``warn``
"could not check", never a raise. Summaries, hints and data carry key names, counts and masked labels
(``<label>.<zone>``) only: never the token, an address or the zone (the doctor output ends up in support pastes).
"""

from __future__ import annotations

import json
import socket
import threading
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.dns import extras, lan, live, mail, old_zone, reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient, CloudflareError
from stackhull.dns.model import fqdn

MODE, TOKEN, DRIFT, PENDING, V4 = "dns.mode", "dns.token_scope", "dns.drift", "dns.pending_review", "dns.v4_unproven"
PTR, DNSSEC, TLSA, LAN, MAIL = "dns.ptr", "dns.dnssec", "dns.tlsa", "dns.lan_rewrites", "dns.mail"
OLD_ZONE = "dns.old_zone"
STALE_S = 2 * reconcile.EVERY_S
PROBE_TIMEOUT = 10.0  # the token check's per-call timeout (s)
PTR_TIMEOUT = 5.0
LIVE_TIMEOUT = 3.0  # the live DNS probes' per-resolver timeout (s)
TOKEN_FIX = ("a Cloudflare API token with Zone:Read and DNS:Edit for the zone "
             "(DNS Read/Edit also covers the DNSSEC status read used by TLSA)")  # fmt: skip
TOKEN_SET = "store it with `cs cert cloudflare-token` (reads stdin) or under Networking → Domain & certs"  # WP-205
PENDING_FIX = "review them with `cs dns pending` or under Settings → DNS"
DS_FIX = "check the DS record at your registrar (Cloudflare's DNSSEC page shows what to publish)"
MODES = {"off": "DNS management off (Stackhull does not touch the zone)", "review": "review (Stackhull plans, never writes)",
         "auto": "auto (Stackhull writes its own records)"}  # fmt: skip


# ------------------------------------------------------------------ shared readers


def _on(ctx: CheckContext) -> bool:
    dns = getattr(ctx.settings, "dns", None)
    return ctx.db is not None and dns is not None and dns.mode != "off"


def _json(ctx: CheckContext, key: str) -> Any:
    try:
        return json.loads(store.get_state(ctx.db, key) or "null")
    except ValueError:
        return None


def _age_s(stamp: Any) -> float | None:
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(str(stamp))).total_seconds()
    except (TypeError, ValueError):
        return None


def _age_text(seconds: float) -> str:
    hours = int(seconds // 3600)
    return f"{hours // 24}d {hours % 24}h" if hours >= 24 else f"{hours}h"


def _stale(ctx: CheckContext, check: str) -> CheckResult | None:
    """Return the drift-type checks' common warn: no last run yet, or one older than 2 x the job interval."""
    last = _json(ctx, reconcile.LAST_RUN)
    age = _age_s(last.get("at")) if isinstance(last, dict) else None
    if age is None:
        return CheckResult(check, "warn", "DNS has not run yet, nothing to check",
                           "wait for the next `dns.reconcile` run or start one with `cs dns apply`")  # fmt: skip
    if age > STALE_S:
        return CheckResult(check, "warn", f"the last DNS run is stale ({_age_text(age)})",
                           "see the Jobs page for dns.reconcile or run `cs dns status`; the scheduler runs it every 6 hours",
                           {"age_s": int(age)})  # fmt: skip
    return None


def _health(ctx: CheckContext) -> dict[str, Any]:
    got = _json(ctx, reconcile.HEALTH)
    return got if isinstance(got, dict) else {}


def _installed(ctx: CheckContext, app: str) -> bool:
    from stackhull.lifecycle import records  # late: the lifecycle imports the dns layer's peers

    rec = records.get_app(ctx.db, app)
    return rec is not None and rec.installed


def _view(ctx: CheckContext) -> Any:
    """Return a runtime-shaped view for the certificate and TLSA helpers (read-only)."""
    return SimpleNamespace(db=ctx.db, settings=ctx.settings, registry=ctx.registry, secrets=ctx.secrets,
                           paths=ctx.paths or SimpleNamespace(root=Path()))  # fmt: skip


def _counts(d: Any) -> str:
    return ", ".join(f"{n} {k}" for k, n in sorted(d.items()) if n) if isinstance(d, dict) else ""


# ------------------------------------------------------------------ 1-4: mode, token, drift, review


def check_mode(ctx: CheckContext) -> CheckResult | None:
    """``dns.mode``: always ``ok``; says the mode and the last run's status and time."""
    dns = getattr(ctx.settings, "dns", None)
    if dns is None:
        return None
    last = _json(ctx, reconcile.LAST_RUN) if ctx.db is not None else None
    data: dict[str, Any] = {"mode": dns.mode}
    if isinstance(last, dict):
        data["last_run"] = {"status": last.get("status"), "at": last.get("at")}
    return CheckResult(MODE, "ok", MODES.get(dns.mode, dns.mode), data=data)


def _probe_token(ctx: CheckContext, zone: str) -> tuple[str, str]:
    """Return ``(status, why)``: ``ok``, ``invalid``, ``zone`` (not found) or ``error`` (could not check)."""
    client = CloudflareClient(ctx.secrets.get(TOKEN_SECRET).reveal(), timeout=PROBE_TIMEOUT, backoff=0)
    try:
        got = client.verify_token()
    except CloudflareError as exc:
        if exc.status in (400, 401, 403):
            return "invalid", f"cloudflare {exc.status}"
        return "error", f"cloudflare {exc.status}"
    if str(got.get("status") or "") != "active":
        return "invalid", "token not active"
    try:
        zid = client.zone_id(zone)
    except CloudflareError as exc:
        if exc.status in (401, 403):
            return "zone", f"cloudflare {exc.status}"
        return "error", f"cloudflare {exc.status}"
    return ("ok", "") if zid else ("zone", "not found")


def check_token_scope(ctx: CheckContext) -> CheckResult | None:
    """``dns.token_scope``: the stored token is valid and sees the zone; a 403 on a write in the last run warns.

    While ``dns.mode`` is ``off`` it makes no Cloudflare call and says so (WP-214).
    """
    dns = getattr(ctx.settings, "dns", None)
    if dns is not None and dns.mode == "off":
        return CheckResult(TOKEN, "ok", "DNS management is off: the Cloudflare token is not checked",
                           "switch DNS to review to check it", {"probe": "off"})  # fmt: skip
    if not _on(ctx):
        return None
    zone = fqdn(getattr(ctx.settings.edge, "domain", None) or "")
    if not zone:
        return CheckResult(TOKEN, "warn", "no domain is set (edge.domain): DNS management has no zone",
                           "set the domain under Settings → Edge")  # fmt: skip
    if ctx.secrets is None or not ctx.secrets.exists(TOKEN_SECRET):
        return CheckResult(TOKEN, "fail", f"no Cloudflare token is stored ({TOKEN_SECRET})",
                           f"{TOKEN_SET}: {TOKEN_FIX}", {"secret": TOKEN_SECRET})  # fmt: skip
    try:
        status, why = _probe_token(ctx, zone)
    except Exception as exc:  # a probe error never fails the check
        status, why = "error", type(exc).__name__
    data = {"secret": TOKEN_SECRET, "probe": status}
    if status == "error":
        return CheckResult(TOKEN, "warn", f"could not check the Cloudflare token ({why})",
                           "try again later; Cloudflare may be unreachable", data)  # fmt: skip
    if status == "invalid":
        return CheckResult(TOKEN, "fail", f"the Cloudflare token is not valid ({why})",
                           f"{TOKEN_SET}: {TOKEN_FIX}", data)  # fmt: skip
    if status == "zone":
        return CheckResult(TOKEN, "fail", "the token does not see the zone (Zone:Read missing, or the domain is wrong)",
                           f"{TOKEN_SET}: {TOKEN_FIX}", data)  # fmt: skip
    forbidden = int(_health(ctx).get("forbidden") or 0)
    if forbidden:
        return CheckResult(TOKEN, "warn", f"{forbidden} write(s) were refused with 403 in the last run (DNS:Edit missing)",
                           f"{TOKEN_SET}: {TOKEN_FIX}", {**data, "forbidden": forbidden})  # fmt: skip
    return CheckResult(TOKEN, "ok", "the Cloudflare token is valid and sees the zone", data=data)


def check_drift(ctx: CheckContext) -> CheckResult | None:
    """``dns.drift``: ``ok`` when the last run left no auto item unapplied; warns on failed or held writes."""
    if not _on(ctx):
        return None
    if stale := _stale(ctx, DRIFT):
        return stale
    last = _json(ctx, reconcile.LAST_RUN) or {}
    h = _health(ctx)
    failed, held = h.get("failed") or {}, h.get("held") or {}
    data = {"failed": failed, "held": held, "last_status": last.get("status")}
    if last.get("status") == "failed" and not failed:
        return CheckResult(DRIFT, "warn", f"the last DNS run failed ({last.get('reason') or 'no plan'})",
                           "see the dns.reconcile job log on the Jobs page, or run `cs dns status`", data)  # fmt: skip
    if failed or held:
        parts = [f"{_counts(failed)} write(s) failed" if failed else "",
                 f"{_counts(held)} held for review (stale facts, a family move or the write cap)" if held else ""]
        return CheckResult(DRIFT, "warn", "the zone drifts from the plan: " + "; ".join(p for p in parts if p),
                           f"see the dns.reconcile job log; held items wait under pending review ({PENDING_FIX})",
                           data)  # fmt: skip
    return CheckResult(DRIFT, "ok", "the last DNS run applied every automatic change", data=data)


def check_pending(ctx: CheckContext) -> CheckResult | None:
    """``dns.pending_review``: the review queue, by action."""
    if not _on(ctx):
        return None
    rows = store.list_pending(ctx.db)
    by: dict[str, int] = {}
    for p in rows:
        by[p.action] = by.get(p.action, 0) + 1
    if rows:
        return CheckResult(PENDING, "warn", f"{len(rows)} DNS change(s) wait for review ({_counts(by)})",
                           PENDING_FIX, {"pending": by})  # fmt: skip
    return CheckResult(PENDING, "ok", "no DNS change waits for review", data={"pending": {}})


# ------------------------------------------------------------------ 5-7: v4, PTR, DNSSEC


def check_v4_unproven(ctx: CheckContext) -> CheckResult | None:
    """``dns.v4_unproven``: names without a proven IPv4 forward; a name with neither family fails."""
    if not _on(ctx):
        return None
    if stale := _stale(ctx, V4):
        return stale
    h = _health(ctx)
    unknown, v6_only, dead = (sorted(h.get(k) or []) for k in ("unknown_a", "v6_only", "unreachable"))
    data = {"unknown_a": unknown, "v6_only": v6_only, "unreachable": dead}
    fix = "check the IPv4 port forwards with `cs forwards list`"
    if dead:
        return CheckResult(V4, "fail", f"unreachable (no IPv6 and no proven IPv4): {', '.join(dead)}", fix, data)
    if unknown or v6_only:
        parts = [f"IPv6 only, the IPv4 forward is not proven: {', '.join(unknown)}" if unknown else "",
                 f"the IPv4 forward failed: {', '.join(v6_only)}" if v6_only else ""]
        return CheckResult(V4, "warn", "; ".join(p for p in parts if p), fix, data)
    return CheckResult(V4, "ok", "every name has a proven IPv4 forward or none is needed", data=data)


def _reverse(addr: str) -> str | None:
    """Return the PTR name of ``addr`` (``None`` when there is none); raises ``TimeoutError`` after ``PTR_TIMEOUT``.

    The lookup runs in a daemon thread: a resolver call that hangs is abandoned at the bound and never keeps the
    process from exiting (an executor's worker is joined at exit).
    """
    out: list[Any] = []

    def work() -> None:
        try:
            out.append(("ok", socket.gethostbyaddr(addr)[0]))
        except BaseException as exc:  # handed to the caller below
            out.append(("err", exc))

    t = threading.Thread(target=work, name="dns-ptr", daemon=True)
    t.start()
    t.join(PTR_TIMEOUT)
    if not out:
        raise TimeoutError("ptr lookup")
    kind, val = out[0]
    if kind == "ok":
        return fqdn(val)
    if isinstance(val, (socket.herror, socket.gaierror)):
        return None
    raise val


def check_ptr(ctx: CheckContext) -> CheckResult | None:
    """``dns.ptr``: with Stalwart installed, the host v6 and the public v4 reverse to ``mail.<zone>``."""
    if not _on(ctx) or not _installed(ctx, mail.APP):
        return None
    zone = fqdn(getattr(ctx.settings.edge, "domain", None) or "")
    if not zone:
        return None
    want = f"mail.{zone}"
    addrs = {"IPv6": store.get_state(ctx.db, reconcile.HOST_V6), "IPv4": store.get_state(ctx.db, "public_v4")}
    wrong, seen = [], {}
    try:
        for fam, addr in addrs.items():
            if not addr:
                continue
            got = _reverse(addr)
            seen[fam] = "match" if got == want else ("none" if got is None else "other")
            if got != want:
                wrong.append(fam)
    except Exception as exc:  # a lookup error never fails the check
        return CheckResult(PTR, "warn", f"could not check the PTR records ({type(exc).__name__})", data={"ptr": seen})
    if not seen:
        return CheckResult(PTR, "warn", "could not check the PTR records (no address is known yet)", data={"ptr": seen})
    if wrong:
        return CheckResult(PTR, "warn", f"the PTR of the {'/'.join(wrong)} is not mail.<zone>",
                           "set it at your provider (it cannot be set in Cloudflare)", {"ptr": seen})  # fmt: skip
    return CheckResult(PTR, "ok", "the PTR records name mail.<zone>", data={"ptr": seen})


def check_dnssec(ctx: CheckContext) -> CheckResult | None:
    """``dns.dnssec``: the zone's DNSSEC chain, validated live through a public resolver.

    ``secure`` is the resolver's AD bit on a DNSKEY answer; ``ds-missing`` is a signed zone the parent does not
    validate (a missing or stale DS at the registrar, the failure Cloudflare's own status cannot see) and
    ``bogus`` is a chain a validating resolver refuses outright. An unanswered probe falls back to the zone fact
    the last run stored.
    """
    if not _on(ctx):
        return None
    tlsa_on = bool(ctx.settings.dns.tlsa)
    zone = fqdn(getattr(ctx.settings.edge, "domain", None) or "")
    state = live.dnssec_status(zone, timeout=LIVE_TIMEOUT) if zone else "unknown"
    if state == "secure":
        return CheckResult(DNSSEC, "ok", "DNSSEC validates live (the resolver set the AD bit)",
                           data={"dnssec": "secure", "tlsa": tlsa_on})  # fmt: skip
    if state in ("ds-missing", "bogus"):
        what = ("the zone is signed but DNSSEC does not validate live: the DS record at the registrar is "
                "missing or stale" if state == "ds-missing" else
                "a validating resolver rejects the zone (bogus): DNSSEC-validating clients cannot resolve it")
        return CheckResult(DNSSEC, "fail" if tlsa_on else "warn", what, DS_FIX,
                           {"dnssec": state, "tlsa": tlsa_on})  # fmt: skip
    if state == "unsigned":
        if tlsa_on:
            return CheckResult(DNSSEC, "warn", "DNSSEC is not active (the zone is unsigned): TLSA (DANE) stays unpublished",
                               "enable DNSSEC for the zone in Cloudflare (DS record at the registrar)",
                               {"dnssec": "inactive", "tlsa": True})  # fmt: skip
        return CheckResult(DNSSEC, "ok", "DNSSEC is not active (the zone is unsigned; TLSA off)",
                           data={"dnssec": "inactive", "tlsa": False})  # fmt: skip
    if stale := _stale(ctx, DNSSEC):  # the live probe could not answer: report the cached fact
        return stale
    status = store.get_state(ctx.db, "dnssec") or "unknown"
    data = {"dnssec": status, "tlsa": tlsa_on}
    if status == "active":
        return CheckResult(DNSSEC, "ok", "DNSSEC is active", data=data)
    if tlsa_on:
        return CheckResult(DNSSEC, "warn", f"DNSSEC is not active ({status}): TLSA (DANE) stays unpublished",
                           "enable DNSSEC for the zone in Cloudflare (DS record at the registrar)", data)  # fmt: skip
    return CheckResult(DNSSEC, "ok", f"DNSSEC is not active ({status}; TLSA off)", data=data)


# ------------------------------------------------------------------ 8-10: TLSA, LAN, mail


def _hold_since_swap(ctx: CheckContext, cert: str) -> bool:
    from stackhull.certs import tlsa_keys

    conn = ctx.db.connection()
    hold = conn.execute("SELECT MAX(id) AS n FROM activity WHERE action = ? AND target = ?",
                        (tlsa_keys.HOLD_KIND, cert)).fetchone()["n"]  # fmt: skip
    swap = conn.execute("SELECT MAX(id) AS n FROM activity WHERE action = 'cert.swapped' AND target = ?",
                        (cert,)).fetchone()["n"]  # fmt: skip
    return hold is not None and (swap is None or hold > swap)


def check_tlsa(ctx: CheckContext) -> CheckResult | None:
    """``dns.tlsa``: with Stalwart installed, the live TLSA set covers the served key and the next one.

    The records are read from a public resolver, not from the last run's listing: the served mail key's SPKI must
    be published (else DANE senders refuse mail), the zone must validate (the AD bit), and the next rotation pin
    must already be live (else the next renewal holds). Pins left behind after TLSA was switched off still warn.
    """
    from stackhull.certs import tlsa_keys

    if not _on(ctx) or not _installed(ctx, mail.APP):
        return None
    view = _view(ctx)
    pinned = tlsa_keys.live_pins(view)
    zone = fqdn(getattr(ctx.settings.edge, "domain", None) or "")
    state, records = (live.tlsa_records(extras.tlsa_name(zone), timeout=LIVE_TIMEOUT) if zone
                      else ("unknown", ()))  # fmt: skip
    hexes = {h for (usage, sel, match, h) in records if (usage, sel, match) == (3, 1, 1)}
    if not tlsa_keys.active(view):
        known = state in ("ok", "unvalidated")
        count = len(hexes) if known else (0 if state in ("absent", "bogus") else len(pinned))
        if count:
            return CheckResult(TLSA, "warn", f"TLSA is off but {count} pin record(s) are still published; "
                               "approve their delete under pending review",
                               f"approve every pin delete together ({PENDING_FIX})", {"live_pins": count})  # fmt: skip
        return None
    if state == "unknown":  # the probe answered nothing: report the last run's view
        if stale := _stale(ctx, TLSA):
            return stale
        hexes = set(pinned)
    try:
        cert = tlsa_keys.mail_cert(view, strict=True)
        cur = tlsa_keys.current_spki(view, cert) if cert else None
    except Exception as exc:  # a lookup error never fails the check
        return CheckResult(TLSA, "warn", f"could not check the TLSA pins ({type(exc).__name__})")
    data = {"live_pins": len(hexes), "live_state": state, "served": cur is not None}
    if state == "absent":
        return CheckResult(TLSA, "fail", "no TLSA record is served at the mail TLSA name: DANE senders refuse mail",
                           "run `cs dns apply` now (publish the pins); check that no DNS run removed them", data)  # fmt: skip
    if state == "bogus":
        return CheckResult(TLSA, "fail", "the mail TLSA name fails DNSSEC validation (bogus): DANE senders refuse mail",
                           "see dns.dnssec, a validating resolver rejects the zone's DNSSEC chain", data)  # fmt: skip
    if cert is None or cur is None:
        return CheckResult(TLSA, "warn", "could not check the TLSA pins (no served mail certificate yet)", data=data)
    if state == "unvalidated":
        return CheckResult(TLSA, "warn", "TLSA records are served but DNSSEC does not validate: DANE senders refuse mail",
                           "see dns.dnssec, the zone's DNSSEC chain must validate at a public resolver", data)  # fmt: skip
    if cur not in hexes:
        return CheckResult(TLSA, "fail", "no published TLSA pin matches the served mail key: DANE senders refuse mail",
                           "run `cs dns apply` now (publish the pin) or roll the mail certificate back", data)  # fmt: skip
    nxt = tlsa_keys.next_spki(view, cert)
    if state == "ok" and nxt and nxt not in hexes:
        return CheckResult(TLSA, "warn", "the next rotation pin is not published: the next mail certificate renewal will hold",
                           "run `cs dns apply` now (publish the next pin)", data)  # fmt: skip
    if _hold_since_swap(ctx, cert):
        return CheckResult(TLSA, "warn", "a mail key change is held until its TLSA pin is live (dns.tlsa_hold)",
                           "wait for the next DNS run to publish the next pin, then issue again", data)  # fmt: skip
    return CheckResult(TLSA, "ok", "the published TLSA pins match the served mail key and the next key", data=data)


def check_lan_rewrites(ctx: CheckContext) -> CheckResult | None:
    """``dns.lan_rewrites``: AdGuard's LAN rules from ``lan_last`` (counts, masked conflicts, reason class).

    Warns while unscoped legacy rewrites (the pre WP-229 ledger) exist, and when the feature is on but the LAN
    subnet is unknown so no scoped rule can be written.

    The wildcard is never a LAN rewrite by design (it would shadow every non-Stackhull name), so it is never warned on.
    """
    if not _on(ctx) or not _installed(ctx, lan.APP):
        return None
    legacy = lan.ledger(_view(ctx))
    if legacy:  # WP-229: plain rewrites answer remote DoT/DoQ/DoH clients too; the next DNS run removes them
        return CheckResult(LAN, "warn", f"{len(legacy)} unscoped AdGuard rewrite(s) from Stackhull still exist: they "
                           "answer remote clients with private LAN addresses",
                           "wait for the next DNS run (or run `cs dns apply`), it removes them", {"legacy": len(legacy)})  # fmt: skip
    if not ctx.settings.dns.lan_rewrites:
        return None
    if stale := _stale(ctx, LAN):
        return stale
    last = _json(ctx, lan.LAST)
    if not isinstance(last, dict):
        return CheckResult(LAN, "warn", "the LAN rewrites have not been synced yet", "wait for the next DNS run")
    if last.get("status") == "skipped" and "subnet" in str(last.get("reason") or ""):
        return CheckResult(LAN, "warn", "LAN rewrites are on but the host's LAN subnet is unknown, so no scoped "
                           "rule is written (AdGuard would otherwise answer remote clients too)",
                           "check the host's default route and its interface address")  # fmt: skip
    conflicts = [c for c in last.get("conflicts") or [] if not str(c).startswith("*.")]
    failed, status = int(last.get("failed") or 0), str(last.get("status") or "")
    reason = str(last.get("reason") or "").split(":", 1)[0][:60]
    data = {"status": status, "failed": failed, "conflicts": conflicts, "desired": last.get("desired")}
    if conflicts or failed or status in ("failed", "partial"):
        parts = [f"{len(conflicts)} conflict(s) with a foreign rewrite at a Stackhull name ({', '.join(conflicts)})"
                 if conflicts else "", f"{failed} rewrite write(s) failed" if failed else "",
                 f"the last sync was {status}" + (f" ({reason})" if reason else "")
                 if status in ("failed", "partial") else ""]  # fmt: skip
        return CheckResult(LAN, "warn", "; ".join(p for p in parts if p),
                           "check AdGuard's DNS rewrites; remove a foreign rewrite at a Stackhull name", data)  # fmt: skip
    return CheckResult(LAN, "ok", f"the LAN rewrites are in sync ({last.get('desired') or 0} desired)", data=data)


def check_old_zone(ctx: CheckContext) -> CheckResult | None:
    """``dns.old_zone``: a domain change left a zone behind (silent until one is remembered, and while ``dns.mode`` is ``off``; no Cloudflare call).

    The zone is not named (the doctor output ends up in support pastes); ``cs dns old-zone`` lists its records.
    """
    if not _on(ctx) or (note := old_zone.note(ctx)) is None:
        return None
    return CheckResult(OLD_ZONE, "warn", "the previous DNS zone may still hold Stackhull records after the domain change",
                       "list them with `cs dns old-zone`, remove what you no longer want in Cloudflare, "
                       "then run `cs dns old-zone --forget`", {"since": note.get("at")})  # fmt: skip


def check_mail(ctx: CheckContext) -> CheckResult | None:
    """``dns.mail``: with Stalwart installed: the DKIM read, a second apex MX and the served MTA-STS mode."""
    if not _on(ctx) or not _installed(ctx, mail.APP):
        return None
    if stale := _stale(ctx, MAIL):
        return stale
    h = _health(ctx)
    dkim = h.get("dkim") or mail.last_dkim(_view(ctx)) or {}
    served, want = mail.served_mode(_view(ctx)), ctx.settings.dns.mta_sts_mode
    foreign_mx = int(h.get("foreign_mx") or 0)
    track = mail.sts_retry(_view(ctx))
    retry = {k: track.get(k) for k in ("want", "attempt", "state")} if track else None
    data = {"dkim": {"status": dkim.get("status"), "reason": dkim.get("reason")}, "foreign_mx": foreign_mx,
            "mta_sts": {"setting": want, "served": served, "retry": retry}}  # fmt: skip
    warns = []
    if dkim.get("status") == "unknown":
        warns.append(f"DKIM could not be read from Stalwart ({dkim.get('reason') or 'unknown'}), "
                     "the published DKIM records are kept")  # fmt: skip
    if foreign_mx:
        warns.append(f"{foreign_mx} other MX at the apex outside the MTA-STS policy (Stackhull never removes it): "
                     "policy-compliant senders fail on it")  # fmt: skip
    if served is not None and served != want:
        warns.append(f"Stalwart still serves the MTA-STS mode {served}, the setting is {want}")
    if retry and retry["state"] == "failed":  # WP-214: the redeploy that renders the policy failed
        warns.append(f"Stalwart's redeploy for the MTA-STS mode {retry['want']} failed "
                     f"(retried {retry['attempt']} of {mail.STS_RETRY_MAX}; a later DNS run tries again)")  # fmt: skip
    elif retry and retry["state"] == "gave_up":
        warns.append(f"Stalwart's redeploy for the MTA-STS mode {retry['want']} failed after "
                     f"{mail.STS_RETRY_MAX} retries: redeploy Stalwart by hand")  # fmt: skip
    if warns:
        return CheckResult(MAIL, "warn", "; ".join(warns),
                           "check Stalwart's admin (Credentials), remove a stray apex MX by hand, "
                           "or redeploy Stalwart (`cs redeploy stalwart`)", data)  # fmt: skip
    return CheckResult(MAIL, "ok", "the mail records follow Stalwart", data=data)


register_check(MODE, check_mode, order=73, phases=["doctor"])
register_check(TOKEN, check_token_scope, order=74, phases=["doctor"])
register_check(DRIFT, check_drift, order=75, phases=["doctor"])
register_check(PENDING, check_pending, order=76, phases=["doctor"])
register_check(V4, check_v4_unproven, order=77, phases=["doctor"])
register_check(PTR, check_ptr, order=78, phases=["doctor"])
register_check(DNSSEC, check_dnssec, order=79, phases=["doctor"])
register_check(TLSA, check_tlsa, order=80, phases=["doctor"])
register_check(LAN, check_lan_rewrites, order=81, phases=["doctor"])
register_check(MAIL, check_mail, order=82, phases=["doctor"])
register_check(OLD_ZONE, check_old_zone, order=83, phases=["doctor"])
