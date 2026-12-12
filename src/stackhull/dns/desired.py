"""The records StackHull wants in the zone: computed from facts, never written here."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core.settings import TRAEFIK_DASHBOARD_HOST
from stackhull.dns import facts as F
from stackhull.dns import extras, mail, store
from stackhull.dns.families import families_for, required_ports
from stackhull.dns.model import Record, fqdn, normalize_content
from stackhull.lifecycle import records as app_records
from stackhull.lifecycle.external_routes import list_routes
from stackhull.lifecycle.switch_names import group_hosts
from stackhull.net import forward
from stackhull.render.traefik import app_hosts

from stackhull.links.mail_policy import mail_host

MAIL_ALIASES = mail.MAIL_ALIASES  # the one list: these are CNAMEs to ``mail``


@dataclass
class DesiredSet:
    """``unknown_a``: names whose A is unknown (none created, a live one kept); ``v6_only``: A proven absent.

    ``keep_sources``: source prefixes whose live StackHull records stay exactly as they are (no create, no delete),
    such as ``mail:dkim:`` while the DKIM read is unknown.
    """

    records: list[Record] = field(default_factory=list)
    unknown_a: set[str] = field(default_factory=set)
    v6_only: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    keep_sources: set[str] = field(default_factory=set)


def _in_zone(name: str, zone: str) -> bool:
    return name == zone or name.endswith("." + zone)


def _names(rt: Any, zone: str, notes: list[str]) -> list[tuple[str, str, str]]:
    """Return ``(name, source, kind)`` for every A/AAAA name StackHull wants; kind is http | mail | wildcard."""
    from stackhull.lifecycle.edge import TRAEFIK, app_fqdn  # edge imports install, which imports forward

    out = [(f"{rt.settings.edge.panel_host}.{zone}", "panel", "http")]
    if getattr(rt.settings.edge, "traefik_dashboard", False):  # its own name (no wildcard by default)
        out.append((f"{TRAEFIK_DASHBOARD_HOST}.{zone}", "dashboard", "http"))
    client_host: str | None = None  # adguard's host: DoT/DoQ clients connect as <clientid>.<host>
    for app_id in app_records.installed_apps(rt.db):
        rec = app_records.get_app(rt.db, app_id)
        # A shared-VPN member keeps its name: cs-vpn-gluetun carries its alias on the edge network, so
        # Traefik still serves it on the host's addresses. Only its own port forwards are moot.
        if rec is None or rec.exposure == "internal" or app_id == TRAEFIK:
            continue
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        host = app_fqdn(rt, m)
        if not host:
            continue
        if app_id == "adguard" and rec.exposure == "domain":  # matches the cert's nested-SAN gate
            client_host = host
        base = host.split(".", 1)[1]
        for label in app_hosts(m):
            name = f"{label}.{base}"
            if app_id == "stalwart" and label in MAIL_ALIASES:
                continue
            if not _in_zone(name, zone):
                notes.append(f"{app_id}: a host is outside the zone and was skipped")
                continue
            out.append((name, f"app:{app_id}", "mail" if app_id == "stalwart" and label == "mail" else "http"))
        gid = m.switch.group if m.switch is not None else ""
        for label in group_hosts(rt, app_id):
            name = f"{label}.{base}"
            if _in_zone(name, zone):
                out.append((name, f"group:{gid}", "http"))
    for r in list_routes(rt.db):
        if r.enabled:
            out.append((f"{r.host}.{zone}", f"route:{r.host}", "http"))
    if any(t.app == "adguard" and t.probe == "tls" for t in forward.targets(rt)):
        out.append((f"*.{zone}", "wildcard", "wildcard"))
        # DoT/DoQ clients connect as <clientid>.<adguard host>; the nested wildcard shares the
        # flat record's proof, and the flat record stays (an existing client name keeps resolving).
        if client_host and _in_zone(client_host, zone) and client_host.count(".") == zone.count(".") + 1:
            out.append((f"*.{client_host}", "wildcard", "wildcard"))
    return out


def _manual(rt: Any, zone: str, f: F.Facts, ttl: int, notes: list[str]) -> list[Record]:
    out: list[Record] = []
    for row in store.list_manual(rt.db):
        if not row.enabled:
            continue
        name = zone if row.name == "@" else f"{row.name}.{zone}"
        src = f"manual:{row.id}"

        def rec(type_: str, content: str, *, _name: str = name, _src: str = src, **kw: Any) -> None:
            out.append(Record(type_, _name, normalize_content(type_, content), ttl, owner="manual", source=_src, **kw))  # type: ignore[arg-type]

        if row.kind == "host":
            if row.v6_suffix and f.host_v6 is not None:
                rec("AAAA", str(F.from_suffix(f.host_v6, row.v6_suffix)))
            if row.v4_mode == "fixed" and row.v4_fixed:
                rec("A", row.v4_fixed)
            elif row.v4_mode == "nat":
                if f.public_v4.value:  # not proof-gated: the operator states the NAT path of another host
                    rec("A", f.public_v4.value)
                    if f.public_v4.stale:
                        notes.append(f"{src}: A uses the cached public IPv4 (the last fetch failed)")
                else:
                    notes.append(f"{src}: the public IPv4 is not known yet, no A record")
        elif row.kind in ("srv", "caa"):  # Cloudflare rejects these without the structured data form
            try:
                content, data = store.structured(row.kind, row.value, row.priority)
            except store.DnsStoreError:
                notes.append(f"{src}: the {row.kind} value is not valid, no record")
                continue
            rec(row.kind.upper(), content, priority=row.priority if row.kind == "srv" else None, data=data)
        else:
            rec(row.kind.upper(), row.value or "", priority=row.priority)
    return out


def _txt_tag(content: str) -> str:
    """Return the lowercase ``v=...`` tag of a TXT (``""`` for an empty one or one that starts with ``;``)."""
    parts = content.split(";", 1)[0].split(None, 1)
    return parts[0].lower() if parts else ""


def _manual_blocks(r: Record, manual: list[Record]) -> bool:
    """Whether a manual row at the same name owns the place of mail record ``r`` (the manual row wins)."""
    for m in manual:
        if m.name != r.name:
            continue
        if "CNAME" in (m.type, r.type) or (m.type == r.type and (r.type != "TXT" or _txt_tag(m.content) == _txt_tag(r.content))):
            return True
    return False


def _stalwart(rt: Any) -> bool:
    return "stalwart" in app_records.installed_apps(rt.db)


def desired_records(rt: Any, facts: F.Facts, dkim: mail.DkimRead | None = None,
                    dnssec: str | None = None) -> DesiredSet:  # fmt: skip
    """Compute the full desired record set (nothing is written, no call is made).

    With Stalwart installed the mail set is added; ``dkim`` is the result of ``mail.read_dkim``,
    and ``None`` (not read) counts as unknown: the DKIM records are then kept as they are. The apex CAA set
    and the SMTP TLSA pins follow; ``dnssec`` is the zone's DNSSEC status as read this pass, and
    ``None`` (not read) counts as unknown: the StackHull TLSA records are then kept as they are.
    """
    zone = fqdn(rt.settings.edge.domain or "")
    res = DesiredSet()
    if not zone or rt.db is None:
        return res
    ttl = rt.settings.dns.ttl
    manual = _manual(rt, zone, facts, ttl, res.notes)
    taken = {(r.type, r.name) for r in manual}
    taken |= {(t, r.name) for r in manual if r.type in ("CNAME", "A", "AAAA") for t in ("A", "AAAA")}
    seen: set[tuple[str, str]] = set()

    def add(type_: str, name: str, content: str, source: str) -> None:
        if (type_, name) in taken:
            res.notes.append(f"{source}: a manual {type_} row owns this name, the manual row wins")
        elif (type_, name) not in seen:
            seen.add((type_, name))
            res.records.append(Record(type_, name, content, ttl, source=source))  # type: ignore[arg-type]

    for name, source, kind in _names(rt, zone, res.notes):
        fam = families_for(required_ports(rt, kind), facts)
        if fam["AAAA"]:
            add("AAAA", name, str(facts.host_v6), source)
        if fam["A"] is True and facts.public_v4.value:
            add("A", name, str(ipaddress.IPv4Address(facts.public_v4.value)), source)
        elif fam["A"] is False:
            res.v6_only.add(name)
        elif fam["A"] is None:
            res.unknown_a.add(name)
    if _stalwart(rt):
        _add_mail(rt, zone, res, manual, dkim)
    _add_extras(rt, zone, res, manual, dnssec)
    res.records.extend(manual)
    res.records.sort(key=lambda r: (r.name, r.type, r.source, r.content))
    return res


def _add_extras(rt: Any, zone: str, res: DesiredSet, manual: list[Record], dnssec: str | None) -> None:
    """Add the CAA set (a manual CAA at the apex wins over all of it) and the TLSA pins.

    The StackHull TLSA pins are kept exactly as they are live (``keep_sources`` ``tlsa:``) while the DNSSEC status is
    unknown, while ``mail.<zone>`` has no address this run, or while the served key is not readable: a failed
    read never deletes a pin that a DANE sender may rely on.
    """
    caa = extras.caa_records(rt, zone, res.notes)
    if caa and any(m.type == "CAA" and m.name == zone for m in manual):
        res.notes.append("caa: a manual CAA row owns the apex, the manual row wins")
    else:
        res.records.extend(caa)
    if not _stalwart(rt):
        return
    from stackhull.certs import tlsa_keys

    relevant = rt.settings.dns.tlsa or bool(tlsa_keys.live_pins(rt))  # no setting and no pin: nothing to keep
    if dnssec in (None, "unknown"):
        if relevant:
            res.keep_sources.add(extras.TLSA_PREFIX)
            res.notes.append("tlsa: the DNSSEC status is unknown, the TLSA records are kept as they are")
        return
    if mail.SOURCE in res.keep_sources:  # mail.<zone> has no address in this run
        if relevant:
            res.keep_sources.add(extras.TLSA_PREFIX)
        return
    tlsa = extras.tlsa_records(rt, zone, dnssec, res.notes)
    if tlsa is None:
        res.keep_sources.add(extras.TLSA_PREFIX)
    elif tlsa and any(m.type == "TLSA" and m.name == extras.tlsa_name(zone) for m in manual):
        res.notes.append("tlsa: a manual TLSA row owns the name, the manual row wins")
    else:
        res.records.extend(tlsa)


def _add_mail(rt: Any, zone: str, res: DesiredSet, manual: list[Record], dkim: mail.DkimRead | None) -> None:
    """Add the mail set, only while ``mail.<zone>`` has a desired A or AAAA in this pass.

    Without one (no v4 proof and no v6 yet) nothing is emitted and every ``mail`` source is kept as it is
    live: a missing address proof never deletes the mail records.
    """
    host = mail_host(zone)
    if not any(r.name == host and r.type in ("A", "AAAA") for r in (*res.records, *manual)):
        res.keep_sources.add(mail.SOURCE)  # "mail", "mail:dkim:*", "mail:srv", "mail:cname"
        res.notes.append("mail: mail.<zone> has no address in this run, the mail records are kept as they are")
        return
    dk = dkim or mail.unknown("not read")
    if dk.status != "ok":
        res.keep_sources.add(mail.DKIM_SOURCE)
    for r in mail.mail_records(rt, zone, host, dkim=dk, notes=res.notes, sts_mode=mail.served_mode(rt)):
        if _manual_blocks(r, manual):
            res.notes.append(f"{r.source}: a manual {r.type} row owns this name, the manual row wins")
        else:
            res.records.append(r)


def all_ports(rt: Any) -> set[F.PortKey]:
    """Return every port the A proof covers (http, mail and wildcard names)."""
    return {p for kind in ("http", "mail", "wildcard") for p in required_ports(rt, kind)}


def collect(
    rt: Any, fetch: Callable[[str], str] | None = None, prober: Any = None, *, count: bool = True
) -> DesiredSet:
    """Gather the facts (public v4, host v6, v4 proof) and compute the desired set."""
    facts = F.gather(rt, all_ports(rt), fetch, prober, count=count)
    return desired_records(rt, facts, read_dkim(rt))


def read_dkim(rt: Any, *, fresh: bool = True, max_age_s: float = 0) -> mail.DkimRead | None:
    """Read Stalwart's DKIM keys when it is installed (the one app call of a survey), else ``None``.

    ``fresh=False`` (a preview) reuses a refusal the last reconcile stored, younger than ``max_age_s``.
    """
    if rt.db is None or not _stalwart(rt):
        return None
    return mail.read_dkim_cached(rt, fresh=fresh, max_age_s=max_age_s)
