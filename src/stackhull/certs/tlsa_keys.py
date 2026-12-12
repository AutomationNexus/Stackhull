"""The DANE key rollover for the certificate that serves ``mail.<zone>``.

TLSA ``3 1 1`` pins the served key, and lego makes a new key at every issue, so while TLSA is active the
issue is driven by a CSR from a key StackHull holds:

- ``current``: the key of the active version. Reusing it keeps the served key, and the published pin, valid.
- ``next``: an RSA2048 key StackHull generates ahead of time. Its pin is published next to the current one; the
  issue only moves to it once that pin has been seen live for ``max(2 x ttl, 3600)`` s, so resolvers that
  cached the old TLSA set already know it. After that swap the next key becomes current and a fresh next
  key is made; the old current pin is then a StackHull record no longer wanted (a delete in review).

The next key lives in ``acme/tlsa/<cert>/next.pem`` (directory 0700, file 0600, root only), outside
``certs/<cert>``: Stalwart mounts that directory, and a key it does not serve yet has no business there.
No key material is ever logged or put in activity.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from stackhull.certs.store import CertStore
from stackhull.core import activity
from stackhull.dns import store as dns_store
from stackhull.dns.extras import spki_sha256

log = logging.getLogger(__name__)

MAIL_APP = "stalwart"
NEXT_FILE = "next.pem"
LIVE_STATE = "tlsa_live"  # dns_state: {spki hex: first seen live (ISO)} at _25._tcp.mail.<zone>
MIN_LIVE_S = 3600
HOLD_KIND = "dns.tlsa_hold"


def _now() -> datetime:
    """Return the time now (a test fakes it)."""
    return datetime.now(UTC)


# ------------------------------------------------------------------ which certificate, which state


class TlsaKeyError(RuntimeError):
    """A lookup TLSA depends on failed: a key file is there but unreadable, or Stalwart's cert is unknown.

    The message is safe (names only, never key material).
    """


def mail_cert(rt: Any, *, strict: bool = False) -> str | None:
    """Return the cert name Stalwart's ``certs`` mount uses, or ``None`` (not a consumer, or no registry app).

    With ``strict`` a failed lookup (registry or render error) raises ``TlsaKeyError`` instead.
    """
    from stackhull.apps.registry import RegistryError
    from stackhull.certs import swap  # swap imports lifecycle, which reaches back here
    from stackhull.render.files import RenderError

    try:
        return swap.cert_for(rt, rt.registry.get(MAIL_APP))
    except (RegistryError, KeyError, RenderError) as exc:
        if strict:
            raise TlsaKeyError(f"the certificate Stalwart uses could not be looked up ({type(exc).__name__})") from None
        return None


def dnssec(rt: Any) -> str:
    """Return the DNSSEC status the last DNS run stored, or ``unknown``."""
    return dns_store.get_state(rt.db, "dnssec") or "unknown"


def active(rt: Any) -> bool:
    """Whether TLSA is active: ``settings.dns.tlsa`` on and the zone's DNSSEC status ``active``."""
    return bool(rt.settings.dns.tlsa) and dnssec(rt) == "active"


def live_pins(rt: Any) -> dict[str, str]:
    """Return ``{spki hex: first seen live}`` for every ``3 1 1`` TLSA at ``_25._tcp.mail.<zone>``."""
    try:
        data = json.loads(dns_store.get_state(rt.db, LIVE_STATE) or "{}")
    except ValueError:
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def record_live(rt: Any, hexes: Iterable[str]) -> None:
    """Store the pins a fresh listing saw: a known one keeps its first-seen time, a gone one is dropped."""
    seen, now = live_pins(rt), _now().isoformat()
    pins = {h: seen.get(h, now) for h in sorted({h.lower() for h in hexes})}
    if pins != seen:
        dns_store.set_state(rt.db, LIVE_STATE, json.dumps(pins, sort_keys=True))


def ripe(rt: Any, hexd: str | None) -> bool:
    """Whether pin ``hexd`` has been live for at least ``max(2 x ttl, 3600)`` s."""
    first = live_pins(rt).get((hexd or "").lower())
    if not first:
        return False
    try:
        since = datetime.fromisoformat(first)
    except ValueError:
        return False
    wait = max(2 * int(rt.settings.dns.ttl), MIN_LIVE_S)
    return since + timedelta(seconds=wait) <= _now()


def guarded(rt: Any) -> bool:
    """Whether a key change must match a pin: TLSA active, or StackHull pins still live on a zone not known unsigned."""
    return active(rt) or (bool(live_pins(rt)) and dnssec(rt) != "disabled")


# ------------------------------------------------------------------ the keys


def key_dir(rt: Any, name: str) -> Path:
    """Return ``acme/tlsa/<name>`` (the next key's directory)."""
    return rt.paths.root / "acme" / "tlsa" / name


def _private_dir(path: Path) -> None:
    for d in (path.parent, path):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)


def _load(pem: bytes) -> Any:
    return serialization.load_pem_private_key(pem, password=None)


def _shred(path: Path) -> None:
    """Overwrite then delete ``path``; the overwrite is best effort, the delete is not (it raises)."""
    try:
        if path.exists():
            os.chmod(path, 0o600)
            path.write_bytes(b"\0" * path.stat().st_size)
    except OSError:
        pass
    path.unlink(missing_ok=True)


def stored_next(rt: Any, name: str) -> Any | None:
    """Return the stored next key, ``None`` without one; raises ``TlsaKeyError`` when it is there but unreadable."""
    path = key_dir(rt, name) / NEXT_FILE
    try:
        pem = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        raise TlsaKeyError(f"the next TLSA key of certificate {name} is not readable") from None
    try:
        return _load(pem)
    except (ValueError, TypeError):
        raise TlsaKeyError(f"the next TLSA key of certificate {name} is not readable") from None


def next_key(rt: Any, name: str) -> Any | None:
    """Return the stored next key, or ``None`` (none, or unreadable)."""
    try:
        return stored_next(rt, name)
    except TlsaKeyError:
        return None


def ensure_next(rt: Any, name: str) -> Any:
    """Return the next key, generating and storing it (0600, exclusive create) when there is none.

    A next key equal to the served one is stale (a swap to it ran but ``rotate`` did not: a failed consumer
    check, or a crash): the store holds that key, so it is shredded and a fresh one is made. Without that the
    next pin would never differ from the current one and the rollover would stop for good.
    """
    if (key := next_key(rt, name)) is not None:
        cur = current_spki(rt, name)
        if cur is None or _spki(key) != cur:
            return key
        log.info("tlsa: the next key of certificate %s is already served, a fresh one is made", name)
    d = key_dir(rt, name)
    _private_dir(d)
    path = d / NEXT_FILE
    _shred(path)  # an unreadable leftover, or a stale (already served) key
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())  # fmt: skip
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # a concurrent run won: use its key
        return next_key(rt, name) or key
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    os.chmod(path, 0o600)
    log.info("tlsa: a next key was generated for certificate %s", name)
    return key


def served_key(rt: Any, name: str) -> Any | None:
    """Return the private key of the active version, ``None`` without one.

    Raises ``TlsaKeyError`` when there is an active version but its ``privkey.pem`` is unreadable or corrupt:
    that is not "nothing served yet", and a guard must not treat it so.
    """
    store = CertStore(rt)
    n = store.active(name)
    if n is None:
        return None
    try:
        return _load((store.version_dir(name, n) / "privkey.pem").read_bytes())
    except (OSError, ValueError, TypeError):
        raise TlsaKeyError(f"the served key of certificate {name} (v{n}) is not readable") from None


def current_key(rt: Any, name: str) -> Any | None:
    """Return the private key of the active version, or ``None`` (none, or unreadable)."""
    try:
        return served_key(rt, name)
    except TlsaKeyError:
        return None


def _spki(key: Any | None) -> str | None:
    return spki_sha256(key.public_key()) if key is not None else None


def current_spki(rt: Any, name: str) -> str | None:
    """Return the SPKI SHA-256 of the served key, or ``None``."""
    return _spki(current_key(rt, name))


def next_spki(rt: Any, name: str) -> str | None:
    """Return the SPKI SHA-256 of the next key, or ``None``."""
    return _spki(next_key(rt, name))


def protected_pins(rt: Any, name: str) -> set[str]:
    """Return the pins of the served and the next key; raises ``TlsaKeyError`` when either key is unreadable."""
    return {h for h in (_spki(served_key(rt, name)), _spki(stored_next(rt, name))) if h}


def pins(rt: Any, name: str) -> tuple[str | None, str | None]:
    """Return ``(current, next)`` SPKI hashes for the TLSA records; the next key is made when missing."""
    cur = current_spki(rt, name)
    nxt = spki_sha256(ensure_next(rt, name).public_key())
    return cur, nxt


def rotate(rt: Any, name: str) -> None:
    """After a swap to the next key: drop ``next.pem`` (the store holds the key now) and make a fresh one."""
    _shred(key_dir(rt, name) / NEXT_FILE)
    ensure_next(rt, name)


# ------------------------------------------------------------------ the issue and the swap


def _hold(rt: Any, name: str, why: str) -> None:
    activity.record(rt.db, actor="system", action=HOLD_KIND, target=name, detail={"reason": why})
    raise TlsaHold(why)


def _guarded_mail_cert(rt: Any, name: str) -> str | None:
    """Return the mail cert while the guard is on; a failed lookup with Stalwart installed holds (fail closed).

    A catalog or render error must not let a fresh key past the pins: the hold fails the job (renewals start
    about 30 days before expiry, and the doctor surfaces ``dns.tlsa_hold``). Called only while guarded.
    """
    from stackhull.lifecycle import records as app_records

    try:
        return mail_cert(rt, strict=MAIL_APP in app_records.installed_apps(rt.db))
    except TlsaKeyError as exc:
        _hold(rt, name, f"mail cert lookup failed ({exc}); the served certificate is kept")
    return None  # pragma: no cover - _hold raises


def issue_key(rt: Any, cert_name: str) -> str | None:
    """Return ``next``, ``current`` or ``None`` (lego's own fresh key, today's behaviour) for an issue.

    Raises ``TlsaHold`` (before any ACME order) when the guard is on and the served key is unreadable: a
    fresh key would match no pin, and the served one cannot be reused.
    """
    if not guarded(rt) or cert_name != _guarded_mail_cert(rt, cert_name):
        return None
    try:
        cur = _spki(served_key(rt, cert_name))
    except TlsaKeyError as exc:
        _hold(rt, cert_name, f"{exc}; TLSA pins it, so no certificate is requested")
    if active(rt):
        nxt = next_spki(rt, cert_name)
        if nxt is not None and nxt != cur and ripe(rt, nxt):
            return "next"
    return "current" if cur is not None else None


def key_for(rt: Any, cert_name: str, choice: str) -> Any | None:
    """Return the private key for ``choice`` (``next`` or ``current``)."""
    return next_key(rt, cert_name) if choice == "next" else current_key(rt, cert_name)


def key_pem(key: Any) -> bytes:
    """Return ``key`` as an unencrypted PKCS#8 PEM (the store's ``privkey.pem``)."""
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())  # fmt: skip


CN_MAX = 64  # RFC 5280 ub-common-name


def build_csr(key: Any, names: tuple[str, ...]) -> bytes:
    """Return a PEM CSR for ``key`` with every name as a SAN; the first is also the CN unless it is too long.

    A first name over 64 characters gets an empty subject (SAN only; ACME needs no CN). Raises
    ``ValueError`` for a name x509 cannot hold.
    """
    cn = [x509.NameAttribute(NameOID.COMMON_NAME, names[0])] if names and len(names[0]) <= CN_MAX else []
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(cn))
    builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


class TlsaHold(RuntimeError):
    """A new key matches no pin published long enough: the old version stays (the message is safe)."""


def check_swap(rt: Any, name: str, key: bytes) -> None:
    """Raise ``TlsaHold`` (after a ``dns.tlsa_hold`` activity) when ``key`` must not reach Stalwart.

    Allowed: TLSA not guarded, another certificate, no served version yet, the same key as now, or a key
    whose pin has been live for long enough. Held: anything else, an unreadable served key and a malformed
    new key included.
    """
    if not guarded(rt) or name != _guarded_mail_cert(rt, name):
        return
    try:
        cur = _spki(served_key(rt, name))
    except TlsaKeyError as exc:  # unreadable is not "nothing served yet": the pins still cover that key
        _hold(rt, name, f"{exc}; the served certificate is kept")
    try:
        new = _spki(_load(key))
    except (ValueError, TypeError):
        _hold(rt, name, "the new key is not a readable private key; the served certificate is kept")
    if cur is None or new == cur or (new in live_pins(rt) and ripe(rt, new)):
        return
    _hold(rt, name, "the new key matches no TLSA record published long enough; the served certificate is kept")
