"""The handshake check against TLS stubs on 127.0.0.1."""

from __future__ import annotations

import socket
import threading
import time

from _swap_helpers import TlsStub, throwaway_bundle

from stackhull.certs.verify import fetch_leaf, leaf_of, wait_for_leaf
from stackhull.certs.store import parse_bundle
from cryptography import x509
from cryptography.hazmat.primitives import serialization

NAMES = ("a.example.com",)


def der(fullchain: bytes) -> bytes:
    return x509.load_pem_x509_certificates(fullchain)[0].public_bytes(serialization.Encoding.DER)


def test_the_leaf_serial_is_hex_and_matches_the_bundle():
    crt, key = throwaway_bundle(NAMES)
    leaf = leaf_of(der(crt))
    assert leaf.serial == parse_bundle(crt, key).serial and len(leaf.sha256) == 64


def test_fetch_returns_the_served_leaf_and_sends_the_sni(tmp_path):
    stub = TlsStub(tmp_path)
    try:
        crt, key = throwaway_bundle(NAMES)
        stub.serve(crt, key)
        got = fetch_leaf("127.0.0.1", stub.port, sni="a.example.com")
        assert got == leaf_of(der(crt)) and stub.seen == ["a.example.com"]
    finally:
        stub.close()


def test_wait_succeeds_once_the_served_certificate_changes(tmp_path):
    stub = TlsStub(tmp_path)
    try:
        old, new = throwaway_bundle(NAMES), throwaway_bundle(NAMES)
        stub.serve(*old)
        threading.Timer(0.4, stub.serve, args=new).start()
        res = wait_for_leaf("127.0.0.1", stub.port, sni="a.example.com", expected=leaf_of(der(new[0])),
                            deadline=5, interval=0.1)
        assert res.ok and res.served_serial == res.expected_serial
    finally:
        stub.close()


def test_a_wrong_leaf_fails_at_the_deadline_naming_both_serials(tmp_path):
    stub = TlsStub(tmp_path)
    try:
        old, new = throwaway_bundle(NAMES), throwaway_bundle(NAMES)
        stub.serve(*old)
        t0 = time.monotonic()
        res = wait_for_leaf("127.0.0.1", stub.port, sni="x", expected=leaf_of(der(new[0])), deadline=0.5, interval=0.1)
        assert not res.ok and time.monotonic() - t0 >= 0.5
        assert res.served_serial != res.expected_serial and "serves serial" in res.error
    finally:
        stub.close()


def test_a_refused_connection_is_unreachable_not_an_exception():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    crt, _ = throwaway_bundle(NAMES)
    res = wait_for_leaf("127.0.0.1", port, sni="x", expected=leaf_of(der(crt)), deadline=0.3, interval=0.1)
    assert not res.ok and res.served_serial is None and res.error.startswith("unreachable")
