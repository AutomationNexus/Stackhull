"""The Exchange probe tool (``tests/gate/stalwart_exchange.py``) and the ``stalwart_g1.py exchange`` OP, offline.

The tool is imported by path. Local ``http.server`` instances stand in for the gate's endpoints; ``_connect`` (the one
seam) is patched to route a (scheme, host) pair to them, so the production guards (https-only credentials) stay live.
"""

from __future__ import annotations

import base64
import http.client
import importlib.util
import os
import pathlib
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

GATE = pathlib.Path(__file__).resolve().parents[2] / "tests" / "gate"
PW = "s3cr3t-PW-xyz"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"_gate_{name}", GATE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SE = _load("stalwart_exchange")
G1 = _load("stalwart_g1")

POX = (b'<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/'
       b'responseschema/2006"><Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/'
       b'2006a"><Account><AccountType>email</AccountType><Action>settings</Action><Protocol><Type>EXCH</Type>'
       b'<Server>mail.example.com</Server></Protocol><Protocol><Type>WEB</Type><Url>https://mail.example.com/EWS/'
       b'Exchange.asmx</Url><ASUrl>https://mail.example.com/EWS/Exchange.asmx</ASUrl></Protocol></Account></Response>'
       b'</Autodiscover>')
SOAP_OK = (b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetFolderResponse xmlns:m='
           b'"http://schemas.microsoft.com/exchange/services/2006/messages"><m:ResponseMessages><m:GetFolderResponse'
           b'Message ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode></m:GetFolderResponseMessage>'
           b'</m:ResponseMessages></m:GetFolderResponse></s:Body></s:Envelope>')


def _s(tok: int, text: str) -> bytes:
    """One hand-assembled WBXML string element: tag with content, STR_I, END."""
    return bytes([tok | 0x40, 0x03]) + text.encode() + b"\x00\x01"


def _folder(sid: str, name: str, typ: str) -> bytes:
    return b"\x4f" + _s(0x08, sid) + _s(0x09, "0") + _s(0x07, name) + _s(0x0A, typ) + b"\x01"


HEAD = bytes.fromhex("03016a00")
FS_ANSWER = (HEAD + b"\x00\x07\x56" + _s(0x0C, "1") + _s(0x12, "1") + b"\x4e" + _s(0x17, "3")
             + _folder("5", "Inbox", "2") + _folder("6", "Drafts", "3") + _folder("7", "Sent", "5") + b"\x01\x01")
SYNC_ANSWER = HEAD + b"\x45\x5c\x4f" + _s(0x0B, "1") + _s(0x12, "5") + _s(0x0E, "1") + b"\x01\x01\x01"
PING_ANSWER = HEAD + b"\x00\x0d\x45" + _s(0x07, "1") + b"\x01"


# ---- local servers ------------------------------------------------------------------------------------------------


class Srv:
    """A loopback HTTP server running ``fn(handler)`` per request; ``seen`` keeps what it received."""

    def __init__(self, fn):
        seen = self.seen = []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def handle_any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
                try:
                    fn(self, body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = do_POST = do_OPTIONS = handle_any

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def reply(h, code=200, body=b"", headers=None):
    h.send_response(code)
    for k, v in (headers or {}).items():
        h.send_header(k, v)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


@pytest.fixture
def serve():
    made = []

    def make(fn):
        s = Srv(fn)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


def dead_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _is_loopback(address) -> bool:
    return isinstance(address, tuple) and address[0] in ("127.0.0.1", "localhost", "::1")


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch):
    """No test in this file may reach a non-loopback host over TCP (create_connection) or UDP (connect/sendto)."""
    real = socket.create_connection
    real_connect, real_sendto = socket.socket.connect, socket.socket.sendto

    def guard(address, *a, **k):
        if address[0] not in ("127.0.0.1", "localhost", "::1"):
            raise ConnectionRefusedError("the real network is blocked in tests")
        return real(address, *a, **k)

    def udp_connect(self, address):
        if self.type == socket.SOCK_DGRAM and not _is_loopback(address):
            raise ConnectionRefusedError("the real network is blocked in tests")
        return real_connect(self, address)

    def udp_sendto(self, data, *args):
        if self.type == socket.SOCK_DGRAM and not _is_loopback(args[-1]):
            raise ConnectionRefusedError("the real network is blocked in tests")
        return real_sendto(self, data, *args)

    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setattr(socket.socket, "connect", udp_connect)
    monkeypatch.setattr(socket.socket, "sendto", udp_sendto)


def test_the_network_guard_blocks_a_non_loopback_udp_socket():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        with pytest.raises(ConnectionRefusedError, match="blocked in tests"):
            s.connect(("192.0.2.1", 53))
        with pytest.raises(ConnectionRefusedError, match="blocked in tests"):
            s.sendto(b"x", ("192.0.2.1", 53))


@pytest.fixture
def route(monkeypatch):
    """``route({("https", "host"): port})``: every connection goes to loopback plain HTTP on that port."""

    def install(table):
        def fake(scheme, host, port, timeout):
            return http.client.HTTPConnection("127.0.0.1", table[(scheme, host)], timeout=timeout)

        monkeypatch.setattr(SE, "_connect", fake)

    return install


@pytest.fixture
def pwfile(tmp_path):
    p = tmp_path / "pw"
    p.write_text(PW, encoding="utf-8")
    p.chmod(0o600)
    return str(p)


def run(capsys, *argv):
    try:
        rc = SE.main(list(argv))
    except SystemExit as exc:
        rc = exc.code
    cap = capsys.readouterr()
    return rc, cap.out + cap.err


def auth_args(pwfile):
    return ["--email", "user@example.com", "--pwfile", pwfile]


# ---- 1: WBXML -----------------------------------------------------------------------------------------------------


def test_foldersync_request_matches_hand_assembled_bytes():
    assert SE.wbxml_foldersync("0") == bytes.fromhex("03016a00" "0007" "56" "52" "03" "30" "00" "01" "01")


def test_foldersync_answer_decodes_count_and_inbox():
    assert SE.parse_foldersync(FS_ANSWER) == (1, 3, "5")


def test_ping_encode_matches_bytes_and_round_trips():
    data = SE.wbxml_ping(300, "5")
    want = (HEAD + b"\x00\x0d\x45" + _s(0x08, "300") + b"\x49\x4a" + _s(0x0B, "5") + _s(0x0C, "Email") + b"\x01\x01\x01")
    assert data == want
    root = SE.wbxml_decode(data)
    assert root.name == "Ping" and root.find("HeartbeatInterval").text == "300"
    assert root.find("Folders").find("Folder").find("Id").text == "5"
    assert SE.parse_ping(PING_ANSWER) == 1


def test_sync_encode_request_shape_and_answer_decoding():
    data = SE.wbxml_sync("0", "5")
    root = SE.wbxml_decode(data)
    coll = root.find("Collections").find("Collection")
    assert root.name == "Sync" and coll.find("SyncKey").text == "0" and coll.find("CollectionId").text == "5"
    assert SE.parse_sync(SYNC_ANSWER) == ("1", 1)
    assert SE.parse_foldersync_key(FS_ANSWER) == "1"


def test_every_truncation_of_an_answer_is_a_clean_error():
    for answer in (FS_ANSWER, SYNC_ANSWER, PING_ANSWER):
        for n in range(len(answer)):
            with pytest.raises(SE.WbxmlError):
                SE.wbxml_decode(answer[:n])


def test_hostile_wbxml_is_refused_cleanly():
    with pytest.raises(SE.WbxmlError):
        SE.wbxml_decode(HEAD + b"\x00\x07" + b"\x56" * 500)  # a depth bomb
    with pytest.raises(SE.WbxmlError):
        SE.wbxml_decode(HEAD + b"\x00\x07\x56\xc3\xff\xff\xff\xff\x0f\x01")  # an opaque longer than the packet
    with pytest.raises(SE.WbxmlError):
        SE.wbxml_decode(HEAD + b"\x00\x07\x56\x04\x01\x01")  # LITERAL is not supported


# ---- 2: DNS -------------------------------------------------------------------------------------------------------


def _srv_packet(txid=0x1234, flags=0x8180, loop=False) -> bytes:
    q = b"\x0d_autodiscover\x04_tcp\x07example\x03com\x00"
    head = txid.to_bytes(2, "big") + flags.to_bytes(2, "big") + (1).to_bytes(2, "big") + (2).to_bytes(2, "big") + bytes(4)
    out = head + q + (33).to_bytes(2, "big") + (1).to_bytes(2, "big")

    def rr(prio, weight, port, target):
        rd = prio.to_bytes(2, "big") + weight.to_bytes(2, "big") + port.to_bytes(2, "big") + target
        return b"\xc0\x0c" + (33).to_bytes(2, "big") + (1).to_bytes(2, "big") + (60).to_bytes(4, "big") \
            + len(rd).to_bytes(2, "big") + rd

    if loop:  # the owner name is a pointer to itself
        at = len(out)
        return out + bytes([0xC0 | (at >> 8), at & 0xFF]) + bytes(16)
    # "mail" + pointer to "example.com" (offset 12 + 14 + 5 = 31)
    return out + rr(20, 1, 8443, b"\x06backup\xc0\x1f") + rr(10, 5, 443, b"\x04mail\xc0\x1f")


def test_srv_answer_with_compression_parses_and_picks_lowest_priority():
    recs = SE.parse_srv(_srv_packet(), 0x1234)
    assert sorted(recs) == [(10, 5, 443, "mail.example.com"), (20, 1, 8443, "backup.example.com")]
    assert SE.pick_srv(recs) == (10, 5, 443, "mail.example.com")
    assert SE.pick_srv([(10, 1, 1, "a.example.com"), (10, 9, 2, "b.example.com")])[3] == "b.example.com"


def test_srv_query_has_one_srv_question():
    q = SE.srv_query("_autodiscover._tcp.example.com", 0x1234)
    assert q[:4] == bytes.fromhex("12340100") and q[4:6] == b"\x00\x01" and q.endswith(b"\x00\x00\x21\x00\x01")


def test_truncated_or_hostile_srv_packets_raise_dns_error():
    pkt = _srv_packet()
    for n in range(len(pkt) - 1):
        with pytest.raises(SE.DnsError):
            SE.parse_srv(pkt[:n], 0x1234)
    with pytest.raises(SE.DnsError):
        SE.parse_srv(pkt, 0x9999)  # a foreign transaction id
    with pytest.raises(SE.DnsError):
        SE.parse_srv(_srv_packet(flags=0x8183), 0x1234)  # NXDOMAIN
    with pytest.raises(SE.DnsError):
        SE.parse_srv(_srv_packet(loop=True), 0x1234)  # a pointer cycle must end


# ---- 3: autodiscover parse and the hosts check --------------------------------------------------------------------


def test_pox_answer_yields_protocols_and_hosts():
    protos, hosts = SE.parse_pox(POX)
    assert protos == ["EXCH", "WEB"] and set(hosts) == {"mail.example.com"}


def test_a_doctype_body_is_refused():
    with pytest.raises(SE.ExchangeError):
        SE.parse_pox(b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><Autodiscover/>')


def test_expect_host_fails_on_a_foreign_host(serve, route, pwfile, capsys):
    foreign = POX.replace(b"</Account>", b"<Protocol><Type>X</Type><Url>https://evil.example.net/</Url></Protocol></Account>")
    s = serve(lambda h, b: reply(h, 200, foreign))
    route({("https", "autodiscover.example.com"): s.port})
    args = ["autodiscover", "--url", "https://autodiscover.example.com", *auth_args(pwfile)]
    rc, out = run(capsys, *args)
    assert rc == 0 and "STATUS 200" in out and "PROTOCOL EXCH" in out and "HOST mail.example.com" in out
    rc, out = run(capsys, *args, "--expect-host", "mail.example.com")
    assert rc == 1 and "evil.example.net" in out
    s2 = serve(lambda h, b: reply(h, 200, POX))
    route({("https", "autodiscover.example.com"): s2.port})
    assert run(capsys, *args, "--expect-host", "mail.example.com")[0] == 0


def test_no_auth_expects_401_with_basic_and_sends_no_credentials(serve, route, capsys):
    s = serve(lambda h, b: reply(h, 401, b"", {"WWW-Authenticate": 'Basic realm="x"'}))
    route({("https", "autodiscover.example.com"): s.port})
    rc, out = run(capsys, "autodiscover", "--url", "https://autodiscover.example.com", "--email", "u@example.com", "--no-auth")
    assert rc == 0 and "STATUS 401" in out and "authorization" not in {k.lower() for k in s.seen[0]["headers"]}
    s2 = serve(lambda h, b: reply(h, 200, POX))
    route({("https", "autodiscover.example.com"): s2.port})
    assert run(capsys, "autodiscover", "--url", "https://autodiscover.example.com", "--email", "u@example.com", "--no-auth")[0] == 1


# ---- 4/5: the client-order emulator -------------------------------------------------------------------------------


def _ok(h, b):
    reply(h, 200, POX)


def test_order_falls_through_refused_and_404_and_stops_at_the_first_ok(serve, route, pwfile, capsys):
    notfound = serve(lambda h, b: reply(h, 404))
    ok = serve(_ok)
    route({("https", "example.com"): dead_port(), ("https", "autodiscover.example.com"): ok.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert rc == 0 and "STEP 1 " in out and "refused" in out and "STEP 2 " in out and out.count("-> ok") == 1
    assert "STEP 3" not in out and "STEP 4" not in out
    route({("https", "example.com"): notfound.port, ("https", "autodiscover.example.com"): ok.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert rc == 0 and "http 404" in out and "-> ok" in out


def test_a_step_over_its_timeout_is_cut_at_the_timeout(serve, route, pwfile, capsys):
    slow = serve(lambda h, b: (time.sleep(3), reply(h, 200, POX)))
    ok = serve(_ok)
    route({("https", "example.com"): slow.port, ("https", "autodiscover.example.com"): ok.port})
    t0 = time.monotonic()
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "1")
    assert rc == 0 and "timeout" in out and time.monotonic() - t0 < 2.9


def test_the_tls_name_outcome_maps_from_a_verification_error():
    assert SE.classify(ssl.SSLCertVerificationError("hostname mismatch")) == "tls-name"
    assert SE.classify(ConnectionRefusedError()) == "refused" and SE.classify(TimeoutError()) == "timeout"
    assert SE.classify(ssl.SSLError("x")) == "tls"


def test_a_wrong_name_certificate_apex_still_ends_ok(serve, route, pwfile, capsys, monkeypatch):
    ok = serve(_ok)

    class Bad:
        def request(self, *a, **k):
            raise ssl.SSLCertVerificationError("wrong name")

        def close(self):
            pass

    def fake(scheme, host, port, timeout):
        if host == "example.com":
            return Bad()
        return http.client.HTTPConnection("127.0.0.1", ok.port, timeout=timeout)

    monkeypatch.setattr(SE, "_connect", fake)
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile))
    assert rc == 0 and "tls-name" in out and "-> ok" in out


def test_srv_only_resolves_the_target_and_gets_a_200(serve, route, pwfile, capsys, monkeypatch):
    ok = serve(_ok)
    route({("https", "mail.example.com"): ok.port})
    monkeypatch.setattr(SE, "srv_lookup", lambda name, server, timeout: [(10, 5, 443, "mail.example.com")])
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", "--srv-only", *auth_args(pwfile))
    assert rc == 0 and "SRV mail.example.com 443" in out and "STEP 4 https://mail.example.com/autodiscover" in out
    assert "STEP 1 " not in out


def test_the_http_redirect_step_is_unauthenticated_and_followed_only_to_https(serve, route, pwfile, capsys, monkeypatch):
    ok = serve(_ok)
    hop = serve(lambda h, b: reply(h, 302, b"", {"Location": "https://redirected.example.com/autodiscover/autodiscover.xml"}))
    table = {("https", "example.com"): dead_port(), ("https", "autodiscover.example.com"): dead_port(),
             ("http", "autodiscover.example.com"): hop.port, ("https", "redirected.example.com"): ok.port}
    route(table)
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert rc == 0 and "STEP 3 http://autodiscover.example.com" in out and "-> ok" in out
    assert "authorization" not in {k.lower() for k in hop.seen[0]["headers"]}
    # a redirect to plain http is not followed, and nothing else is contacted
    hop2 = serve(lambda h, b: reply(h, 302, b"", {"Location": "http://redirected.example.com/x"}))
    table[("http", "autodiscover.example.com")] = hop2.port
    table[("http", "redirected.example.com")] = ok.port
    route(table)
    monkeypatch.setattr(SE, "srv_lookup", lambda *a: (_ for _ in ()).throw(SE.DnsError("nxdomain")))
    ok.seen.clear()
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert rc == 1 and ok.seen == [] and "authorization" not in {k.lower() for k in hop2.seen[0]["headers"]}


def _auth_seen(srv) -> list[bool]:
    return ["authorization" in {k.lower() for k in r["headers"]} for r in srv.seen]


def _redirect_to(serve, route, location, extra):
    hop = serve(lambda h, b: reply(h, 302, b"", {"Location": location}))
    route({("https", "example.com"): dead_port(), ("https", "autodiscover.example.com"): dead_port(),
           ("http", "autodiscover.example.com"): hop.port, **extra})


def _no_srv(monkeypatch):
    monkeypatch.setattr(SE, "srv_lookup", lambda *a: (_ for _ in ()).throw(SE.DnsError("nxdomain")))


def test_a_redirect_to_an_out_of_zone_lookalike_gets_no_credentials(serve, route, pwfile, capsys, monkeypatch):
    other = serve(_ok)
    _no_srv(monkeypatch)
    _redirect_to(serve, route, "https://evilexample.com/autodiscover/autodiscover.xml", {("https", "evilexample.com"): other.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    # answering without credentials is recorded as ok-noauth, not a G2b pass, so the order goes on and ends in FAIL
    assert rc == 1 and "-> ok-noauth" in out and "-> ok " not in out
    assert other.seen and _auth_seen(other) == [False] and PW not in out


def test_a_redirect_inside_the_zone_gets_credentials_with_a_messy_zone_argument(serve, route, pwfile, capsys):
    inzone = serve(_ok)
    _redirect_to(serve, route, "https://redirected.example.com/autodiscover/autodiscover.xml",
                 {("https", "redirected.example.com"): inzone.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "Example.COM.", *auth_args(pwfile), "--timeout", "5")
    assert rc == 0 and _auth_seen(inzone) == [True]


def test_an_out_of_zone_srv_target_gets_no_credentials(serve, route, pwfile, capsys, monkeypatch):
    other = serve(_ok)
    route({("https", "mail.example.net"): other.port})
    monkeypatch.setattr(SE, "srv_lookup", lambda *a: [(10, 5, 443, "mail.example.net")])
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", "--srv-only", *auth_args(pwfile))
    # answering without credentials is ok-noauth (a RECORD), never ok, and the order then ends in FAIL
    assert rc == 1 and "-> ok-noauth" in out and "-> ok " not in out
    assert other.seen and _auth_seen(other) == [False] and PW not in out


def test_an_in_zone_srv_target_gets_credentials(serve, route, pwfile, capsys, monkeypatch):
    inzone = serve(_ok)
    route({("https", "mail.example.com"): inzone.port})
    monkeypatch.setattr(SE, "srv_lookup", lambda *a: [(10, 5, 443, "mail.example.com")])
    rc, _ = run(capsys, "autodiscover-order", "--zone", "example.com", "--srv-only", *auth_args(pwfile))
    assert rc == 0 and _auth_seen(inzone) == [True]


@pytest.mark.parametrize("target", ["evil.net/.example.com", "evil.net/x.example.com", "a b.example.com",
                                    "evil.net:80.example.com", "user@evil.net.example.com", ".example.com", "a..example.com"])
def test_an_srv_target_that_is_not_a_plain_hostname_sends_no_request(serve, route, pwfile, capsys, monkeypatch, target):
    other = serve(_ok)
    route({("https", "evil.net"): other.port, ("https", target): other.port})
    monkeypatch.setattr(SE, "srv_lookup", lambda *a: [(10, 5, 443, target)])
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", "--srv-only", *auth_args(pwfile))
    assert rc == 1 and other.seen == [] and "dns-fail" in out and PW not in out


def test_the_credential_host_is_the_one_the_url_dials():
    assert SE._creds_for("https://evil.net/.example.com/x", "example.com", "Basic x") is None
    assert SE._creds_for("https://evil.net@mail.example.com/x", "example.com", "Basic x") == "Basic x"
    assert SE._creds_for("https://mail.example.com./x", "example.com", "Basic x") == "Basic x"
    assert SE._creds_for("https://example.com.evil.net/x", "example.com", "Basic x") is None


@pytest.mark.parametrize("loc", ["https://x.example.com:99999/a", "https://[::1/a", "https://x.example.com:8443.example.com/a"])
def test_a_bad_redirect_is_recorded_and_the_order_goes_on(serve, route, pwfile, capsys, monkeypatch, loc):
    other = serve(_ok)
    _no_srv(monkeypatch)
    _redirect_to(serve, route, loc, {("https", "x.example.com"): other.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert "-> bad-redirect" in out and "STEP 4 " in out and other.seen == []
    assert rc == 1 and "FAIL autodiscover-order: no step answered" in out


def test_a_backslash_host_in_a_location_gets_no_credentials():
    assert SE._creds_for("https://evil.net\\.example.com/x", "example.com", "Basic x") is None
    assert SE._creds_for("https://ev il.example.com/x", "example.com", "Basic x") is None


def test_a_bad_zone_is_a_usage_error(pwfile, capsys):
    rc, _ = run(capsys, "autodiscover-order", "--zone", "evil.net/x.example.com", *auth_args(pwfile))
    assert rc == 2


def test_a_host_mismatch_prints_a_fail_line(serve, route, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 200, POX))
    route({("https", "autodiscover.example.com"): s.port})
    rc, out = run(capsys, "autodiscover", "--url", "https://autodiscover.example.com", *auth_args(pwfile),
                  "--expect-host", "other.example.com")
    assert rc == 1 and "MISMATCH host mail.example.com" in out and "FAIL autodiscover: host mismatch" in out


def test_the_order_failure_line_names_the_op(serve, route, pwfile, capsys, monkeypatch):
    nf = serve(lambda h, b: reply(h, 404))
    _no_srv(monkeypatch)
    route({("https", "example.com"): nf.port, ("https", "autodiscover.example.com"): nf.port,
           ("http", "autodiscover.example.com"): nf.port})
    rc, out = run(capsys, "autodiscover-order", "--zone", "example.com", *auth_args(pwfile), "--timeout", "5")
    assert rc == 1 and "FAIL autodiscover-order: no step answered" in out and "FAIL order" not in out


def test_a_crashing_ping_worker_is_a_fail_line_not_only_a_traceback(pwfile, capsys, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(f"boom {PW}")

    monkeypatch.setattr(SE, "_eas_version", boom)
    rc, out = run(capsys, "eas-ping", "--url", "https://mail.example.com", *auth_args(pwfile))
    assert rc == 1 and "FAIL eas-ping: client 1: RuntimeError" in out and PW not in out


def test_the_scrub_is_case_insensitive_and_long_hosts_are_refused(pwfile, capsys):
    SE.load_auth("user@example.com", pwfile)
    SE.say(f"echo {PW.upper()} and {PW.lower()} and {PW}")
    out = capsys.readouterr().out
    assert PW.lower() not in out.lower() and out.count("***") == 3
    with pytest.raises(SE.ExchangeError):
        SE._host("https://" + "a" * 300 + ".example.com/")
    assert SE._host("HTTPS://Mail.Example.COM/x") == "mail.example.com"


@pytest.mark.parametrize("argv", [["--clients", "0"], ["--heartbeat", "0"], ["--heartbeat", "-5"]])
def test_ping_arguments_are_validated(pwfile, capsys, argv):
    # the autouse network guard turns any regression that dials out into a refused connection, never the real host
    rc, _ = run(capsys, "eas-ping", "--url", "https://example.com", *auth_args(pwfile), *argv)
    assert rc == 2


def test_a_body_with_a_nul_byte_is_refused():
    wide = ("<?xml version='1.0' encoding='utf-16'?><!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;</a>").encode("utf-16-le")
    assert SE.ET.fromstring(wide).text == "y"  # well-formed: only the NUL guard stands between it and the parser
    with pytest.raises(SE.ExchangeError, match="NUL"):
        SE._xml(wide)
    with pytest.raises(SE.ExchangeError):
        SE._xml(b"<a/>\x00")


def test_srv_lookup_enforces_its_deadline_and_ignores_other_sources(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as res, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        res.bind(("127.0.0.1", 0))
        other.bind(("127.0.0.1", 0))
        addr = res.getsockname()
        monkeypatch.setattr(SE.socket, "getaddrinfo",
                            lambda *a, **k: [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", addr)])

        def noise():
            res.settimeout(2)
            query, client = res.recvfrom(512)
            # a well-formed-looking reply carrying the REAL transaction id, from a source that is not the resolver
            other.sendto(query[:2] + b"\x81\x80" + b"\x00" * 8, client)

        t = threading.Thread(target=noise, daemon=True)
        t.start()
        t0 = time.monotonic()
        with pytest.raises(SE.DnsError, match="timeout"):
            SE.srv_lookup("_autodiscover._tcp.example.com", "127.0.0.1", 1.0)
        t.join(3)
    assert 0.9 <= time.monotonic() - t0 < 5


# ---- 5b/6: credentials and secrets --------------------------------------------------------------------------------


def test_credentials_are_refused_over_plain_http(serve, pwfile, capsys):
    s = serve(_ok)
    rc, out = run(capsys, "autodiscover", "--url", f"http://127.0.0.1:{s.port}", *auth_args(pwfile))
    assert rc == 1 and s.seen == [] and PW not in out
    with pytest.raises(SE.ExchangeError):
        SE.request("GET", "http://example.com/", auth="Basic x", timeout=1)


def test_the_https_connection_verifies_certificates():
    conn = SE._connect("https", "example.com", 443, 5)
    ctx = conn._context
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


def test_a_password_argument_does_not_exist(pwfile, capsys):
    rc, _ = run(capsys, "autodiscover", "--url", "https://example.com", "--email", "u@example.com", "--password", PW)
    assert rc == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_a_group_readable_password_file_is_refused(tmp_path, capsys):
    p = tmp_path / "pw"
    p.write_text(PW, encoding="utf-8")
    p.chmod(0o644)
    rc, out = run(capsys, "eas-options", "--url", "https://example.com", *auth_args(str(p)))
    assert rc == 1 and PW not in out


OPS = [("autodiscover", []), ("ews-getfolder", []), ("eas-options", []), ("eas-foldersync", []),
       ("eas-ping", ["--heartbeat", "1", "--min-hold", "0"]), ("ews-streaming", ["--minutes", "0.01"]),
       ("ews-upload", ["--mib", "0.01", "--min-seconds", "0"]), ("mapi-connect", [])]


@pytest.mark.parametrize(("op", "extra"), OPS, ids=[o for o, _ in OPS])
def test_no_secret_reaches_the_output_on_a_500_that_echoes_it(op, extra, serve, route, pwfile, capsys):
    cred = base64.b64encode(f"user@example.com:{PW}".encode()).decode()
    echo = f"boom {PW} Basic {cred}".encode()
    s = serve(lambda h, b: reply(h, 500, echo, {"X-Echo": PW, "MS-Server-ActiveSync": PW, "X-ResponseCode": PW}))
    route({("https", "mail.example.com"): s.port, ("https", "autodiscover.example.com"): s.port})
    host = "autodiscover" if op == "autodiscover" else "mail"
    rc, out = run(capsys, op, "--url", f"https://{host}.example.com", *auth_args(pwfile), "--timeout", "5", *extra)
    assert PW not in out and cred not in out and rc in (0, 1)


# ---- ActiveSync / EWS / MAPI --------------------------------------------------------------------------------------


def _eas(versions="14.0,14.1,16.0,16.1", ping_delay=0.0, ping_body=PING_ANSWER, sync_body=SYNC_ANSWER):
    def fn(h, body):
        if h.command == "OPTIONS":
            reply(h, 200, b"", {"MS-Server-ActiveSync": "16.1", "Allow": "OPTIONS,POST", "MS-ASProtocolVersions": versions})
        elif "Cmd=Ping" in h.path:
            time.sleep(ping_delay)
            reply(h, 200, ping_body, {"Content-Type": "application/vnd.ms-sync.wbxml"})
        elif "Cmd=Sync" in h.path:
            reply(h, 200, sync_body, {"Content-Type": "application/vnd.ms-sync.wbxml"})
        else:
            reply(h, 200, FS_ANSWER, {"Content-Type": "application/vnd.ms-sync.wbxml"})

    return fn


def test_eas_options_prints_versions(serve, route, pwfile, capsys):
    s = serve(_eas())
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "eas-options", "--url", "https://mail.example.com", *auth_args(pwfile))
    assert rc == 0 and "MS-ASProtocolVersions 14.0,14.1,16.0,16.1" in out
    assert s.seen[0]["path"] == "/Microsoft-Server-ActiveSync" and s.seen[0]["headers"]["Authorization"].startswith("Basic ")


@pytest.mark.parametrize(("versions", "want"), [("14.0,14.1,16.0,16.1", "16.1"), ("14.0,14.1", "14.1")])
def test_eas_foldersync_request_shape_and_answer(versions, want, serve, route, pwfile, capsys):
    s = serve(_eas(versions))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "eas-foldersync", "--url", "https://mail.example.com", *auth_args(pwfile))
    assert rc == 0 and "STATUS 1" in out and "FOLDERS 3" in out and "INBOX 5" in out
    post = s.seen[-1]
    assert post["method"] == "POST" and post["body"] == SE.wbxml_foldersync("0")
    assert post["path"].startswith("/Microsoft-Server-ActiveSync?Cmd=FolderSync&User=user&DeviceId=")
    assert "&DeviceType=HullGate" in post["path"] and post["headers"]["MS-ASProtocolVersion"] == want
    assert post["headers"]["Content-Type"] == "application/vnd.ms-sync.wbxml"


def test_eas_ping_settles_the_hierarchy_and_primes_the_inbox_before_pinging(serve, route, pwfile, capsys):
    s = serve(_eas(ping_delay=0.2))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "eas-ping", "--url", "https://mail.example.com", *auth_args(pwfile),
                  "--heartbeat", "60", "--min-hold", "0.1")
    assert rc == 0 and "PING 1 status 1" in out
    seq = [r for r in s.seen if "Cmd=" in r["path"]]
    assert [r["path"].split("Cmd=")[1].split("&")[0] for r in seq] == ["FolderSync", "FolderSync", "Sync", "Ping"]
    assert seq[0]["body"] == SE.wbxml_foldersync("0") and seq[1]["body"] == SE.wbxml_foldersync("1")
    assert seq[2]["body"] == SE.wbxml_sync("0", "5")  # one prime Sync, no drain Sync


def test_a_sync_answer_that_does_not_succeed_fails_the_op(serve, route, pwfile, capsys):
    bad = HEAD + b"\x45\x5c\x4f" + _s(0x0B, "1") + _s(0x12, "5") + _s(0x0E, "5") + b"\x01\x01\x01"
    s = serve(_eas(sync_body=bad))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "eas-ping", "--url", "https://mail.example.com", *auth_args(pwfile), "--heartbeat", "60")
    assert rc == 1 and "initial Sync status 5" in out


def test_eas_ping_holds_and_fails_on_an_early_answer(serve, route, pwfile, capsys):
    s = serve(_eas(ping_delay=0.5))
    route({("https", "mail.example.com"): s.port})
    base = ["eas-ping", "--url", "https://mail.example.com", *auth_args(pwfile), "--heartbeat", "1", "--timeout", "10"]
    rc, out = run(capsys, *base, "--min-hold", "0.4")
    assert rc == 0 and "PING 1 status 1" in out
    rc, out = run(capsys, *base, "--min-hold", "30")
    assert rc == 1 and "FAIL" in out and "early" in out
    n = len([r for r in s.seen if "Cmd=Ping" in r["path"]])
    rc, out = run(capsys, *base, "--min-hold", "0.4", "--clients", "2")
    assert rc == 0 and len([r for r in s.seen if "Cmd=Ping" in r["path"]]) == n + 2


def test_ews_getfolder_success_and_failure(serve, route, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 200, SOAP_OK))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "ews-getfolder", "--url", "https://mail.example.com", *auth_args(pwfile))
    assert rc == 0 and s.seen[0]["path"] == "/EWS/Exchange.asmx" and b'DistinguishedFolderId Id="inbox"' in s.seen[0]["body"]
    s2 = serve(lambda h, b: reply(h, 200, SOAP_OK.replace(b"Success", b"Error")))
    route({("https", "mail.example.com"): s2.port})
    assert run(capsys, "ews-getfolder", "--url", "https://mail.example.com", *auth_args(pwfile))[0] == 1


def test_ews_streaming_records_and_does_not_fail_on_an_unsupported_server(serve, route, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 501))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "ews-streaming", "--url", "https://mail.example.com", *auth_args(pwfile), "--minutes", "0.01")
    assert rc == 0 and "RECORD" in out and "501" in out


def test_ews_upload_is_throttled_and_records(serve, route, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 200, SOAP_OK))
    route({("https", "mail.example.com"): s.port})
    t0 = time.monotonic()
    rc, out = run(capsys, "ews-upload", "--url", "https://mail.example.com", *auth_args(pwfile), "--mib", "0.01",
                  "--min-seconds", "0.6")
    assert rc == 0 and time.monotonic() - t0 >= 0.6 and "RECORD upload status 200" in out
    assert len(s.seen[0]["body"]) > 0.01 * 1048576 and b"FileAttachment" in s.seen[0]["body"]


def test_mapi_connect_records_status_and_headers(serve, route, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 200, b"PROCESSING\r\n", {"X-ResponseCode": "0", "X-ServerApplication": "Stalwart"}))
    route({("https", "mail.example.com"): s.port})
    rc, out = run(capsys, "mapi-connect", "--url", "https://mail.example.com", *auth_args(pwfile))
    assert rc == 0 and "RECORD mapi status 200" in out and "X-ResponseCode 0" in out
    h = s.seen[0]["headers"]
    assert s.seen[0]["path"] == "/mapi/emsmdb" and h["X-RequestType"] == "Connect" and "X-ClientInfo" in h and "X-RequestId" in h


# ---- stalwart_g1.py exchange --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("doc", "line", "rc"), [
    ({"methodResponses": [["x:Exchange/get", {"list": [{"id": "singleton", "enable": True}]}, "c0"]]}, "enable true", 0),
    ({"methodResponses": [["x:Exchange/get", {"list": [{"id": "singleton", "enable": False}]}, "c0"]]}, "enable false", 0),
    ({"methodResponses": []}, "unreadable", 1),
    ({"methodResponses": [["error", {"type": "forbidden"}, "c0"]]}, "unreadable", 1)])
def test_g1_exchange_op(doc, line, rc, serve, pwfile, capsys):
    import json

    s = serve(lambda h, b: reply(h, 200, json.dumps(doc).encode(), {"Content-Type": "application/json"}))
    got = G1.main(["--url", f"http://127.0.0.1:{s.port}", "--user", "cs-admin@example.com", "--pwfile", pwfile, "exchange"])
    out = capsys.readouterr().out
    assert got == rc and line in out and PW not in out
    assert "x:Exchange/get" in s.seen[0]["body"].decode()


def test_g1_exchange_op_does_not_hide_a_401_as_unreadable(serve, pwfile, capsys):
    s = serve(lambda h, b: reply(h, 401, b"{}"))
    got = G1.main(["--url", f"http://127.0.0.1:{s.port}", "--user", "cs-admin@example.com", "--pwfile", pwfile, "exchange"])
    out = capsys.readouterr().out
    assert got == 1 and "unreadable" not in out and out.startswith("NO") and PW not in out
