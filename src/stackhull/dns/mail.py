"""The mail record set StackHull publishes while Stalwart is installed.

``mail_records`` is pure. ``read_dkim`` is the one call (generation 1 reads the domain zone file over JMAP):
Stalwart's own recommended records
(``GET /api/dns/records/<zone>``, Stalwart v0.15.5 ``crates/http/src/management/dns.rs``), read through the
stalwart ``dkim_records`` hook (``ctx.http`` on the bridge, Basic as the managed fallback admin), of which
only the ``<selector>._domainkey.<zone>`` TXT entries are taken. Any doubt is ``unknown``: the plan then
neither creates nor deletes a ``mail:dkim:*`` record (``DesiredSet.keep_sources``). Stalwart answers an
unknown domain with no DKIM entry rather than an error, so a read without one DKIM entry is ``unknown``
too: a successful read never deletes the last DKIM record.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Literal

from stackhull.core.db import now_iso
from stackhull.dns import store
from stackhull.dns.model import MAX_SOURCE, Record, fqdn, normalize_content
from stackhull.links.mail_policy import mta_sts_policy

log = logging.getLogger(__name__)

APP = "stalwart"
PHASE = "dkim_records"
MAIL_ALIASES = ("autodiscover", "autoconfig", "mta-sts")  # CNAMEs to ``mail``; they get no A/AAAA
SOURCE, DKIM_SOURCE, SRV_SOURCE, CNAME_SOURCE = "mail", "mail:dkim:", "mail:srv", "mail:cname"
SRV = (("_submissions._tcp", 465), ("_imaps._tcp", 993), ("_jmap._tcp", 443))  # priority 0, weight 1
SRV_G1 = (("_autodiscover._tcp", 443),)  # generation 1 (Stalwart 1.2+) serves Exchange autodiscover on 443
_SELECTOR = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?")
_DKIM_VALUE = re.compile(r"v=dkim1;[ -~]*", re.I)  # printable ASCII only, no quote (checked apart)
_REPORT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
DKIM_STATE = "dkim_read"  # dns_state: the last reconcile's DKIM read, {"status", "reason", "at"}
DKIM_REFUSED = ("no admin stored", "http 401", "http 403", "request failed", "hook failed", "hook timeout",
                "fallback admin not managed", "config unreadable")  # a refusal: cached until the next run
STS_ROW = "hook.stalwart.mta_sts"  # activity: the mode Stalwart's configure rendered (apps/stalwart/hooks.py)
STS_SEEN = "mta_sts_row"  # dns_state: the id of the last STS_ROW taken into STS_SERVED
STS_SERVED = "mta_sts_served"  # dns_state: the MTA-STS mode Stalwart's configure last wrote
STS_RETRY = "mta_sts_retry"  # dns_state: the redeploy DNS queued to serve a mode, {want, attempt, job, state, at}
STS_RETRY_MAX = 3  # retries of a failed MTA-STS redeploy before DNS gives up


@dataclass(frozen=True)
class DkimRead:
    """``ok`` with ``(selector, value)`` pairs, or ``unknown`` with a reason keyword (never a value)."""

    status: Literal["ok", "unknown"]
    records: list[tuple[str, str]] = field(default_factory=list)
    reason: str = ""


def unknown(reason: str) -> DkimRead:
    """Return an ``unknown`` read."""
    return DkimRead("unknown", [], reason)


def report_address(rt: Any, zone: str, notes: list[str] | None = None) -> str:
    """Return ``settings.dns.report_address`` or ``postmaster@<zone>``.

    A value that does not fit a plain ``rua=mailto:`` address (``;``, ``,``, ``!`` or spaces would change
    the DMARC/TLS-RPT record) falls back to ``postmaster@<zone>`` with a note.
    """
    addr = rt.settings.dns.report_address
    if addr and _REPORT.fullmatch(addr):
        return addr
    if addr and notes is not None:
        notes.append("mail: the report address does not fit a DMARC record, postmaster@<zone> is used")
    return f"postmaster@{zone}"


def mta_sts_id(zone: str, mode: str | None = None) -> str:
    """Return the first 16 hex chars of a SHA-256 over the policy StackHull keeps in Stalwart (mode included)."""
    return hashlib.sha256(mta_sts_policy(zone, mode).encode()).hexdigest()[:16]


def mail_records(rt: Any, zone: str, mail_host_fqdn: str, *, dkim: DkimRead,
                 notes: list[str] | None = None, sts_mode: str | None = None) -> list[Record]:  # fmt: skip
    """Return the mail set of ``zone``: MX, SPF, DMARC, TLS-RPT, MTA-STS, SRV, the CNAMEs and DKIM.

    ``sts_mode`` is the MTA-STS mode Stalwart serves (``served_mode``); ``None`` uses the setting. The id
    then never names a policy Stalwart does not serve yet.
    """
    ttl, mx, rep = rt.settings.dns.ttl, mail_host_fqdn, report_address(rt, zone, notes)
    sts = mta_sts_id(zone, sts_mode or rt.settings.dns.mta_sts_mode)

    def rec(type_: str, name: str, content: str, source: str = SOURCE, **kw: Any) -> Record:
        return Record(type_, name, normalize_content(type_, content), ttl, source=source, **kw)  # type: ignore[arg-type]

    out = [
        rec("MX", zone, mx, priority=10),
        rec("TXT", zone, "v=spf1 mx -all"),
        rec("TXT", mx, "v=spf1 a -all"),
        rec("TXT", f"_dmarc.{zone}", f"v=DMARC1; p=reject; rua=mailto:{rep}; adkim=s; aspf=s"),
        rec("TXT", f"_smtp._tls.{zone}", f"v=TLSRPTv1; rua=mailto:{rep}"),
        rec("TXT", f"_mta-sts.{zone}", f"v=STSv1; id={sts}"),
    ]
    for label, port in (*SRV, *(SRV_G1 if generation_of(rt) >= 1 else ())):
        content, data = store.structured("srv", f"1 {port} {mx}", 0)
        out.append(rec("SRV", f"{label}.{zone}", content, SRV_SOURCE, priority=0, data=data))
    out += [rec("CNAME", f"{alias}.{zone}", mx, CNAME_SOURCE) for alias in MAIL_ALIASES]
    if dkim.status == "ok":
        out += [rec("TXT", f"{sel}._domainkey.{zone}", value, DKIM_SOURCE + sel) for sel, value in dkim.records]
    return out


def parse_dkim(data: Any, zone: str) -> DkimRead:
    """Take the ``*._domainkey.<zone>`` TXT entries of Stalwart's ``data`` list; anything odd is ``unknown``."""
    if not isinstance(data, list):
        return unknown("unexpected shape")
    suffix, found = f"._domainkey.{zone}", {}
    for item in data:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in ("type", "name", "content")):
            return unknown("unexpected shape")
        name = fqdn(item["name"])
        if item["type"].upper() != "TXT" or not name.endswith(suffix):
            continue
        sel, value = name[: -len(suffix)], normalize_content("TXT", item["content"])
        if (not _SELECTOR.fullmatch(sel) or len(DKIM_SOURCE + sel) > MAX_SOURCE
                or not _DKIM_VALUE.fullmatch(value) or '"' in value or sel in found):  # fmt: skip
            return unknown("unexpected dkim entry")
        found[sel] = value
    if not found:
        return unknown("no dkim key for the zone")
    return DkimRead("ok", sorted(found.items()))


_ZONE_LINE = re.compile(r"(\S+)\s+(?:\d+\s+)?(?:IN\s+)?TXT\s+(.+)", re.I)


def _zone_records(text: str) -> tuple[list[str], bool]:
    """Join a zone file's physical lines into records; the flag says whether one record was left open.

    Stalwart wraps a long TXT record in ``(`` ... ``)`` across lines (the RSA ``_domainkey`` entry), so a
    record ends at a newline once no parenthesis is open and no quoted string waits for its end; a ``(`` that
    opens on the next line, or a line that stops right after ``TXT``, keeps the record going. Text after a
    ``;`` that starts a word (at a line start, after whitespace or after a closing quote) is a comment and
    is dropped wherever it appears, and the parentheses of a wrapped record go with it; a ``;`` inside a
    word, a comment or a parenthesis inside a quoted value, is an ordinary character. A record left open
    at the end of the file is reported instead of parsed, so a truncated value is never taken as a key.
    """
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    escape = False

    def flush() -> None:
        record = "".join(buf).strip()
        if record:
            out.append(record)
        buf.clear()

    for raw in text.splitlines():
        prev = " "  # a line starts a word, so a leading ``;`` comments out the line
        for ch in raw:
            if in_quote:
                buf.append(ch)
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_quote = False
                prev = ch
                continue
            if ch == ";" and (prev.isspace() or prev == '"'):
                break
            if ch == '"':
                in_quote = True
            elif ch == "(":
                depth += 1
                prev = ch
                continue
            elif ch == ")":
                depth = max(depth - 1, 0)
                prev = ch
                continue
            buf.append(ch)
            prev = ch
        tokens = "".join(buf).split()
        if in_quote or depth > 0 or (tokens and tokens[-1].upper() == "TXT"):
            buf.append(" ")
        else:
            flush()
    return out, bool("".join(buf).strip())


def parse_dkim_zonefile(text: str, zone: str) -> DkimRead:
    """Take the DKIM TXT records of a Stalwart 1.x domain zone file (``Domain.dnsZoneFile``); anything odd is ``unknown``.

    A record is ``<owner> [<ttl>] [IN] TXT "<part>" ["<part>"...]``, wrapped in ``(`` ... ``)`` when it is
    long; comments (``;``) and records that do not mention ``_domainkey`` are skipped. A ``_domainkey`` record
    that does not read as a TXT record is ``unknown``, a record still open at the end of the file is
    ``unterminated record``, and the entries then go through ``parse_dkim`` (the same selector and value
    checks as generation 0).
    """
    if not isinstance(text, str):
        return unknown("unexpected shape")
    lines, left_open = _zone_records(text)
    if left_open:
        return unknown("unterminated record")
    data = []
    for line in lines:
        if "_domainkey" not in line.split(None, 1)[0].lower():
            continue
        m = _ZONE_LINE.fullmatch(line)
        if m is None:
            return unknown("unexpected dkim entry")
        rest = m.group(2).strip()
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', rest)
        data.append({"type": "TXT", "name": m.group(1), "content": "".join(parts) if parts else rest})
    return parse_dkim(data, zone)


def generation_of(rt: Any) -> int:
    """Return the Stalwart manifest generation this host runs (0 without a database row)."""
    from stackhull.apps.generations import installed_generation  # late: apps import the dns layer's peers

    return installed_generation(rt.db, APP)


def read_dkim(rt: Any, zone: str | None = None) -> DkimRead:
    """Read the zone's DKIM keys from the running Stalwart; ``unknown`` on any failure (logged, no value).

    Generation 0 reads the REST records (``data``), generation 1 the domain zone file (``zone_file``); the hook
    answers in the shape of its generation; a reply of the other shape is ``unknown`` (reason ``hook ok``).
    """
    from stackhull.lifecycle import records  # late: the lifecycle imports the dns layer's peers
    from stackhull.lifecycle.hookctx import run_phase

    zone = fqdn(zone if zone is not None else rt.settings.edge.domain or "")
    if not zone or rt.db is None:
        return unknown("no zone")
    rec = records.get_app(rt.db, APP)
    if rec is None or not rec.installed:
        return unknown("not installed")
    res = run_phase(SimpleNamespace(runtime=rt, log=lambda _m: None), APP, PHASE, zone)
    value = res.value if res.ok and res.status == "ok" else None
    key = "zone_file" if generation_of(rt) >= 1 else "data"
    if not isinstance(value, dict) or key not in value:
        reason = value.get("reason") if isinstance(value, dict) else None
        out = unknown(reason if isinstance(reason, str) else f"hook {res.status}")
    elif key == "zone_file":
        out = parse_dkim_zonefile(value["zone_file"], zone)
    else:
        out = parse_dkim(value["data"], zone)
    if out.status != "ok":
        log.info("dns: the DKIM read is unknown (%s); DKIM records are kept as they are", out.reason)
    return out


def served_mode(rt: Any) -> str | None:
    """Return the MTA-STS mode Stalwart's configure last wrote, or ``None`` (not recorded yet)."""
    got = store.get_state(rt.db, STS_SERVED) if rt.db is not None else None
    return got if got in ("testing", "enforce") else None


def served_recorded(rt: Any) -> bool:
    """Say whether a served mode was ever recorded; a value a stopped restore cleared counts.

    A corrupt value (neither a mode nor cleared) counts as not recorded, so startup seeds it again.
    """
    if rt.db is None or not store.has_state(rt.db, STS_SERVED):
        return False
    return store.get_state(rt.db, STS_SERVED) in (None, "testing", "enforce")


def sts_retry(rt: Any) -> dict[str, Any] | None:
    """Return the tracked MTA-STS redeploy (``want``, ``attempt``, ``job``, ``state``, ``at``), or ``None``.

    ``state`` is ``running`` (queued), ``failed`` (ended without serving ``want``: a later DNS run retries) or
    ``gave_up`` (``STS_RETRY_MAX`` retries failed: redeploy Stalwart by hand).
    """
    raw = store.get_state(rt.db, STS_RETRY) if rt.db is not None else None
    try:
        got = json.loads(raw) if raw else None
    except ValueError:
        return None
    return got if isinstance(got, dict) and got.get("state") in ("running", "failed", "gave_up") else None


def set_sts_retry(rt: Any, value: dict[str, Any] | None) -> None:
    """Store (or with ``None`` clear) the tracked MTA-STS redeploy."""
    if rt.db is not None:
        store.set_state(rt.db, STS_RETRY, json.dumps(value, sort_keys=True) if value is not None else None)


def mark_served(rt: Any, mode: str | None) -> None:
    """Record the MTA-STS mode a Stalwart configure wrote (after its install or redeploy succeeded)."""
    if rt.db is not None and mode in ("testing", "enforce"):
        store.set_state(rt.db, STS_SERVED, mode)


def forget_served(rt: Any) -> None:
    """Drop the recorded MTA-STS mode: a restore put back a policy no configure rendered.

    Until the next configure records one, a DNS run names the setting's policy (``served_mode`` is ``None``).
    """
    if rt.db is not None:
        store.set_state(rt.db, STS_SERVED, None)


def record_served(rt: Any) -> str | None:
    """Take the mode of the newest ``hook.stalwart.mta_sts`` row into the served mode; return it if it is new.

    The row is written by the configure hook with the mode it rendered, so a setting changed while the job ran
    never counts as served. No new row (no domain, a dry run) leaves the served mode as it was.
    """
    from stackhull.core import activity  # late: activity is a core peer, mail stays import-light

    if rt.db is None:
        return None
    rows = activity.list_recent(rt.db, 1, action=STS_ROW, target=APP)
    seen = store.get_state(rt.db, STS_SEEN)
    if not rows or (seen is not None and seen.isdigit() and rows[0].id <= int(seen)):
        return None
    mode = rows[0].detail.get("mode")
    store.set_state(rt.db, STS_SEEN, str(rows[0].id))
    if mode not in ("testing", "enforce"):
        return None
    mark_served(rt, mode)
    return mode


def last_dkim(rt: Any) -> dict[str, Any]:
    """Return the stored DKIM read of the last reconcile (``status``, ``reason``, ``at``), or ``{}``."""
    try:
        got = json.loads(store.get_state(rt.db, DKIM_STATE) or "{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def forget_dkim(rt: Any) -> None:
    """Drop a cached refusal (a Stalwart configure ran): the next preview reads again."""
    if rt.db is not None and last_dkim(rt):
        store.set_state(rt.db, DKIM_STATE, None)


def read_dkim_cached(rt: Any, *, fresh: bool, max_age_s: float) -> DkimRead:
    """Read DKIM, but reuse a refusal stored by the last reconcile while it is younger than ``max_age_s``.

    ``fresh`` (a ``dns.reconcile`` run) always reads and stores the outcome (status and reason keyword, no
    value). A preview (``fresh=False``) reuses a stored refusal (401/403, an unreachable admin API) instead of
    asking Stalwart again on every page load inside the same reconcile interval.
    """
    from datetime import UTC, datetime

    if not fresh:
        last = last_dkim(rt)
        if last.get("status") == "unknown" and last.get("reason") in DKIM_REFUSED:
            try:
                age = (datetime.now(UTC) - datetime.fromisoformat(str(last.get("at")))).total_seconds()
            except (TypeError, ValueError):
                age = None
            if age is not None and age < max_age_s:
                return unknown(str(last["reason"]))
    out = read_dkim(rt)
    if fresh and rt.db is not None:
        store.set_state(rt.db, DKIM_STATE, json.dumps({"status": out.status, "reason": out.reason, "at": now_iso()},
                                                      sort_keys=True))  # fmt: skip
    return out
