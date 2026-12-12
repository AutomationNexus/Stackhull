"""DNS extras: CAA for Let's Encrypt and DANE-EE TLSA for SMTP on ``mail.<zone>``.

Pure record builders, like ``dns.mail``: no call and no write. A TLSA record is emitted only while TLSA is
active (``settings.dns.tlsa`` and the zone's DNSSEC status ``active``); the key handling and the rollover
decision live in ``certs.tlsa_keys``.
"""

from __future__ import annotations

import hashlib
from typing import Any

from stackhull.dns import mail
from stackhull.dns.model import Record, normalize_content

CAA_SOURCE = "caa"
TLSA_PREFIX = "tlsa:"  # tlsa:current and tlsa:next; one pool at the name in the plan
TLSA_CURRENT, TLSA_NEXT = "tlsa:current", "tlsa:next"
CA_DOMAIN = "letsencrypt.org"
DNSSEC_STATUSES = ("active", "pending", "disabled", "pending-disabled", "error")


def tlsa_name(zone: str) -> str:
    """Return the SMTP TLSA owner name ``_25._tcp.mail.<zone>``."""
    return f"_25._tcp.mail.{zone}"


def spki_sha256(public_key: Any) -> str:
    """Return the SHA-256 (lowercase hex) of the DER SubjectPublicKeyInfo of ``public_key`` (TLSA ``3 1 1``)."""
    from cryptography.hazmat.primitives import serialization

    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def caa_records(rt: Any, zone: str, notes: list[str] | None = None) -> list[Record]:
    """Return the apex CAA set (issue, issuewild, iodef), or ``[]``.

    Emitted only when ``settings.dns.caa`` is on and StackHull issues from Let's Encrypt (production or staging):
    a CAA for another CA, or with no StackHull issuer at all, could block a certificate the operator gets elsewhere.
    """
    from stackhull.certs.lego import LE_SERVERS, acme_server

    if not rt.settings.dns.caa:
        return []
    if acme_server(rt) not in LE_SERVERS:
        if notes is not None:
            notes.append("caa: StackHull issues no Let's Encrypt certificate, no CAA is published")
        return []
    ttl = rt.settings.dns.ttl
    rows = [("issue", CA_DOMAIN), ("issuewild", CA_DOMAIN), ("iodef", f"mailto:{mail.report_address(rt, zone)}")]
    return [Record("CAA", zone, normalize_content("CAA", f'0 {tag} "{value}"'), ttl, source=CAA_SOURCE,
                   data={"flags": 0, "tag": tag, "value": value}) for tag, value in rows]  # fmt: skip


def dnssec_known(status: str | None) -> str:
    """Map a Cloudflare DNSSEC status to a known value, else ``unknown``."""
    return status if status in DNSSEC_STATUSES else "unknown"


def tlsa_record(zone: str, hexd: str, source: str, ttl: int) -> Record:
    """Return one ``3 1 1`` TLSA at ``_25._tcp.mail.<zone>`` in the CF ``data`` form."""
    hexd = hexd.lower()
    return Record("TLSA", tlsa_name(zone), f"3 1 1 {hexd}", ttl, source=source,
                  data={"usage": 3, "selector": 1, "matching_type": 1, "certificate": hexd})  # fmt: skip


def pin_of(r: Record) -> str | None:
    """Return the SPKI hex of a ``3 1 1`` TLSA record, else ``None``."""
    bits = normalize_content("TLSA", r.content).split()
    return bits[3] if r.type == "TLSA" and len(bits) == 4 and bits[:3] == ["3", "1", "1"] else None


def tlsa_records(rt: Any, zone: str, dnssec: str | None, notes: list[str] | None = None) -> list[Record] | None:
    """Return the current and next TLSA pins, ``[]`` when TLSA is not active, or ``None`` (keep the live ones).

    Active means ``settings.dns.tlsa`` and DNSSEC ``active``. ``None`` is returned when the served key is not
    readable yet: no pin is created and none is deleted. Nothing is written here (the next key is made by the
    DNS run before this).
    """
    from stackhull.certs import tlsa_keys

    if not (rt.settings.dns.tlsa and dnssec == "active"):
        return []
    name = tlsa_keys.mail_cert(rt)
    if name is None:
        if notes is not None:
            notes.append("tlsa: Stalwart does not use a StackHull certificate, no TLSA is published")
        return []
    cur, nxt = tlsa_keys.current_spki(rt, name), tlsa_keys.next_spki(rt, name)
    if cur is None:
        if notes is not None:
            notes.append("tlsa: the mail certificate has no served key yet, the TLSA records are kept")
        return None
    ttl = rt.settings.dns.ttl
    out = [tlsa_record(zone, cur, TLSA_CURRENT, ttl)]
    if nxt is not None and nxt != cur:
        out.append(tlsa_record(zone, nxt, TLSA_NEXT, ttl))
    return out
