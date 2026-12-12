"""The TLS handshake check: is the leaf served on an endpoint the one we expect.

Trust is deliberately off (staging certificates are not trusted): the question is "is this **our**
new certificate", answered by the SHA-256 of the leaf DER. Messages carry serials in hex only.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import time
from dataclasses import dataclass

from cryptography import x509

POLL = 0.5


@dataclass(frozen=True)
class Leaf:
    """The leaf a server presented."""

    serial: str
    sha256: str
    not_after: str


@dataclass(frozen=True)
class VerifyResult:
    """The outcome of waiting for an expected leaf."""

    ok: bool
    served_serial: str | None
    expected_serial: str
    error: str | None = None


def leaf_of(der: bytes) -> Leaf:
    """Describe a DER certificate."""
    cert = x509.load_der_x509_certificate(der)
    return Leaf(f"{cert.serial_number:x}", hashlib.sha256(der).hexdigest(),
                cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"))  # fmt: skip


def fetch_leaf(address: str, port: int, *, sni: str, timeout: float = 5.0) -> Leaf:
    """Handshake with ``address:port`` sending ``sni`` and return the served leaf (raises OSError/SSLError)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501 - identity is the leaf fingerprint, not a CA chain
    with socket.create_connection((address, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("no certificate presented")
    return leaf_of(der)


def wait_for_leaf(address: str, port: int, *, sni: str, expected: Leaf, deadline: float,
                  interval: float = POLL) -> VerifyResult:  # fmt: skip
    """Poll until the served leaf matches ``expected`` or ``deadline`` seconds pass (refusals are "not yet")."""
    end = time.monotonic() + deadline
    served: str | None = None
    error: str | None = None
    while True:
        try:
            got = fetch_leaf(address, port, sni=sni, timeout=min(5.0, max(deadline, 1.0)))
            served, error = got.serial, None
            if got.sha256 == expected.sha256:
                return VerifyResult(True, served, expected.serial)
            error = f"serves serial {got.serial}, expected {expected.serial}"
        except (OSError, ssl.SSLError) as exc:
            error = f"unreachable: {type(exc).__name__}"
        if time.monotonic() >= end:
            return VerifyResult(False, served, expected.serial, error)
        time.sleep(max(0.0, min(interval, end - time.monotonic())))
