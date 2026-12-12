#!/usr/bin/env python3
"""Stalwart Exchange-protocol probes for the gate: standalone, stdlib only, one OP per call.

    stalwart_exchange.py OP --url https://mail.example.com --email user@example.com --pwfile FILE [--timeout S] [...]

OP: ``autodiscover`` (G2/G3; ``--no-auth``, ``--expect-host``, ``--json``), ``autodiscover-order --zone example.com``
(G2b; ``--srv-only``, ``--dns ADDR``), ``ews-getfolder``, ``eas-options`` / ``eas-foldersync``, ``eas-ping``
(G6a; ``--heartbeat``, ``--min-hold``, ``--clients``), ``ews-streaming`` (G6a, record), ``ews-upload`` (G6b, record),
``mapi-connect`` (record). Exit 0 on a pass or a record, 1 on a failure, 2 on a usage error.

The password is read from a 0600 file, never argv. Basic auth goes only over ``https://`` with the default verifying
TLS context. No request body, ``Authorization`` header or response body is printed: only extracted facts, and every
line is scrubbed of the password before it is written.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET  # DOCTYPE bodies are refused before parsing
from typing import NamedTuple
from urllib.parse import quote, urljoin, urlsplit
from xml.sax.saxutils import escape

MAX_BODY = 8 << 20
MAX_DEPTH, MAX_NODES, MAX_JUMPS = 32, 50_000, 16
POX_PATH = "/autodiscover/autodiscover.xml"
NS_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
NS_T = "http://schemas.microsoft.com/exchange/services/2006/types"
NS_M = "http://schemas.microsoft.com/exchange/services/2006/messages"
_SECRETS: set[str] = set()
_LOCK = threading.Lock()


class ExchangeError(Exception):
    """A refusal or failure whose text is ours (never server data, never a secret)."""


class WbxmlError(ExchangeError):
    """A malformed or unsupported WBXML document."""


class DnsError(ExchangeError):
    """A malformed, truncated or negative DNS answer."""


class Resp(NamedTuple):
    """One HTTP answer: status, lower-cased headers, body, and how a held read ended."""

    status: int
    headers: dict
    body: bytes
    ended: str = "eof"


def say(line: object) -> None:
    """Print one result line, scrubbed of control characters and of any registered secret."""
    text = re.sub(r"[\x00-\x1f\x7f]", "?", str(line))
    for sec in _SECRETS:
        text = re.sub(re.escape(sec), "***", text, flags=re.IGNORECASE)
    with _LOCK:
        print(text[:300], flush=True)


def load_auth(email: str | None, pwfile: str | None) -> str:
    """Return the Basic header value from a 0600 password file; register the secrets for scrubbing."""
    if not email or not pwfile or not re.fullmatch(r"[^@\s<>&\"']+@[A-Za-z0-9.-]+", email):
        raise ExchangeError("--email user@zone and --pwfile FILE are required")
    if os.name != "nt" and os.stat(pwfile).st_mode & 0o077:
        raise ExchangeError("the password file must be mode 0600")
    with open(pwfile, encoding="utf-8") as fh:
        pw = fh.read().strip()
    if not pw:
        raise ExchangeError("the password file is empty")
    token = base64.b64encode(f"{email}:{pw}".encode()).decode()
    _SECRETS.update({pw, token})
    return "Basic " + token


def _connect(scheme: str, host: str, port: int, timeout: float):
    """Open one connection (the unit tests' only seam); HTTPS always verifies the chain and the name."""
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _check(url: str, auth: str | None):
    """Validate a URL; credentials only go to https."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ExchangeError("bad url")
    if auth and u.scheme != "https":
        raise ExchangeError("refusing to send credentials over non-https")
    return u


def request(method: str, url: str, *, body: bytes | None = None, headers: dict | None = None,
            auth: str | None = None, timeout: float = 10, hold: float | None = None) -> Resp:
    """Send one request (no redirects); ``hold`` reads the body as a stream for at most that many seconds."""
    u = _check(url, auth)
    hdrs = {"User-Agent": "cs-gate-probe", "Accept": "*/*", **(headers or {})}
    if auth:
        hdrs["Authorization"] = auth
    conn = _connect(u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout)
    try:
        conn.request(method, (u.path or "/") + (f"?{u.query}" if u.query else ""), body, hdrs)
        r = conn.getresponse()
        ended = "eof"
        if hold is None:
            data = r.read(MAX_BODY + 1)
        else:
            chunks, end = [], time.monotonic() + hold
            while time.monotonic() < end:
                try:
                    c = r.read1(8192)
                except TimeoutError:
                    ended = "timeout"
                    break
                if not c:
                    break
                chunks.append(c)
            else:
                ended = "deadline"
            data = b"".join(chunks)
        if len(data) > MAX_BODY:
            raise ExchangeError("response too large")
        return Resp(r.status, {k.lower(): v for k, v in r.getheaders()}, data, ended)
    finally:
        conn.close()


def classify(exc: BaseException) -> str:
    """Map a transport exception to a short outcome word."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "tls-name"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, (ConnectionError, http.client.HTTPException)):
        return "reset"
    return "error " + type(exc).__name__


# ---- XML ----------------------------------------------------------------------------------------------------------


def _xml(body: bytes) -> ET.Element:
    """Parse a body that came off the wire; DOCTYPE/ENTITY and non-UTF-8 documents are refused."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ExchangeError("body is not UTF-8") from None
    if "\x00" in text:
        raise ExchangeError("a NUL byte in the body is refused")
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ExchangeError("a DOCTYPE in the body is refused")
    try:
        return ET.fromstring(body)  # noqa: S314 - DOCTYPE refused above
    except ET.ParseError:
        raise ExchangeError("body is not well-formed XML") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _host(text: str | None) -> str:
    t = (text or "").strip()
    host = (urlsplit(t).hostname or "") if "://" in t else t.split("/")[0].split(":")[0]
    if len(host) > 253:
        raise ExchangeError("a host name in the body is too long")
    return host.lower()


def pox_request(email: str) -> bytes:
    """Return the standard Autodiscover POX request document."""
    return ('<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/'
            'autodiscover/outlook/requestschema/2006"><Request><EMailAddress>' + escape(email) + '</EMailAddress>'
            '<AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a'
            '</AcceptableResponseSchema></Request></Autodiscover>').encode()


def parse_pox(body: bytes) -> tuple[list[str], list[str]]:
    """Return (protocol types, advertised hostnames) of a POX answer."""
    root = _xml(body)
    protos = []
    for p in root.iter():
        if _local(p.tag) == "Protocol":
            protos.append(next(((c.text or "").strip() for c in p if _local(c.tag) == "Type"), "") or "unknown")
    hosts: list[str] = []
    for e in root.iter():
        name = _local(e.tag)
        h = _host(e.text) if name == "Server" or name.endswith("Url") else ""
        if h and h not in hosts:
            hosts.append(h)
    return protos, hosts


def _soap(body: str) -> bytes:
    return (f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:t="{NS_T}" xmlns:m="{NS_M}">'
            f'<soap:Header><t:RequestServerVersion Version="Exchange2013"/></soap:Header><soap:Body>{body}</soap:Body>'
            '</soap:Envelope>').encode()


def _response_classes(body: bytes) -> list[str]:
    return [e.get("ResponseClass", "") for e in _xml(body).iter() if "ResponseClass" in e.attrib]


# ---- WBXML (MS-ASWBXML section 2.1.2, token tables; code pages 0 AirSync, 7 FolderHierarchy, 13 Ping) ---------------------------------------

TAGS = {
    0: {0x05: "Sync", 0x07: "Add", 0x0B: "SyncKey", 0x0D: "ServerId", 0x0E: "Status", 0x0F: "Collection",
        0x10: "Class", 0x12: "CollectionId", 0x13: "GetChanges", 0x14: "MoreAvailable", 0x15: "WindowSize",
        0x1C: "Collections", 0x1E: "DeletesAsMoves"},
    7: {0x07: "DisplayName", 0x08: "ServerId", 0x09: "ParentId", 0x0A: "Type", 0x0C: "Status", 0x0E: "Changes",
        0x0F: "Add", 0x12: "SyncKey", 0x16: "FolderSync", 0x17: "Count"},
    13: {0x05: "Ping", 0x07: "Status", 0x08: "HeartbeatInterval", 0x09: "Folders", 0x0A: "Folder", 0x0B: "Id",
         0x0C: "Class"},
}
_REV = {page: {name: tok for tok, name in tbl.items()} for page, tbl in TAGS.items()}
WBXML_HEAD = bytes([0x03, 0x01, 0x6A, 0x00])  # version 1.3, public id 1, UTF-8, empty string table


def _enc(page: int, node: tuple) -> bytes:
    name, content = node
    tok = _REV[page][name]
    if content is None:
        return bytes([tok])
    out = bytes([tok | 0x40])
    if isinstance(content, str):
        out += b"\x03" + content.encode() + b"\x00"
    else:
        out += b"".join(_enc(page, c) for c in content)
    return out + b"\x01"


def wbxml_foldersync(sync_key: str = "0") -> bytes:
    """Encode a FolderSync request."""
    return WBXML_HEAD + b"\x00\x07" + _enc(7, ("FolderSync", [("SyncKey", sync_key)]))


def wbxml_sync(sync_key: str, folder_id: str) -> bytes:
    """Encode a Sync (GetChanges) request for one folder; page 0 is the default, no switch byte."""
    tree = ("Sync", [("Collections", [("Collection", [
        ("SyncKey", sync_key), ("CollectionId", folder_id),
        ("DeletesAsMoves", None), ("GetChanges", None), ("WindowSize", "512")])])])  # fmt: skip
    return WBXML_HEAD + _enc(0, tree)


def wbxml_ping(heartbeat: int, folder_id: str) -> bytes:
    """Encode a Ping request for one Email folder."""
    tree = ("Ping", [("HeartbeatInterval", str(heartbeat)),
                     ("Folders", [("Folder", [("Id", folder_id), ("Class", "Email")])])])
    return WBXML_HEAD + b"\x00\x0d" + _enc(13, tree)


class Node:
    """One decoded WBXML element."""

    def __init__(self, name: str) -> None:
        self.name, self.text, self.children = name, "", []

    def find(self, name: str) -> Node | None:
        """Return the first direct child called ``name``."""
        return next((c for c in self.children if c.name == name), None)

    def iter(self, name: str):
        """Yield every descendant called ``name``."""
        for c in self.children:
            if c.name == name:
                yield c
            yield from c.iter(name)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.d, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.d):
            raise WbxmlError("truncated")
        out = self.d[self.pos:self.pos + n]
        self.pos += n
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def mb(self) -> int:
        val = 0
        for _ in range(5):
            b = self.byte()
            val = (val << 7) | (b & 0x7F)
            if not b & 0x80:
                return val
        raise WbxmlError("integer too long")

    def cstr(self) -> str:
        end = self.d.find(b"\x00", self.pos)
        if end < 0:
            raise WbxmlError("truncated")
        return self.take(end - self.pos + 1)[:-1].decode("utf-8", "replace")


def wbxml_decode(data: bytes) -> Node:
    """Decode a WBXML document (no attributes, no entities, no literals) into a tree; bounds-checked."""
    r = _Reader(data)
    r.byte()
    if r.mb() == 0:
        r.mb()
    r.mb()
    table = r.take(r.mb())
    page, count, root, stack = 0, 0, None, []
    while r.pos < len(data):
        b = r.byte()
        if b == 0x00:
            page = r.byte()
        elif b == 0x01:
            if not stack:
                raise WbxmlError("unbalanced END")
            stack.pop()
            if not stack:
                break
        elif b in (0x03, 0x83, 0xC3):
            if not stack:
                raise WbxmlError("text outside an element")
            if b == 0x03:
                stack[-1].text += r.cstr()
            elif b == 0xC3:
                stack[-1].text += r.take(r.mb()).decode("utf-8", "replace")
            else:
                idx = r.mb()
                if idx >= len(table):
                    raise WbxmlError("bad string table index")
                stack[-1].text += table[idx:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        elif b & 0x80 or (b & 0x3F) < 5:  # attributes, ENTITY, LITERAL and friends
            raise WbxmlError("unsupported token")
        else:
            node = Node(TAGS.get(page, {}).get(b & 0x3F, f"p{page}:{b & 0x3F:#x}"))
            count += 1
            if count > MAX_NODES:
                raise WbxmlError("too many elements")
            if stack:
                stack[-1].children.append(node)
            elif root is not None:
                raise WbxmlError("more than one root")
            else:
                root = node
            if b & 0x40:
                stack.append(node)
                if len(stack) > MAX_DEPTH:
                    raise WbxmlError("nested too deep")
            elif not stack:
                break
    if root is None or stack:
        raise WbxmlError("truncated")
    return root


def _num(node: Node | None) -> int:
    try:
        return int((node.text if node else "").strip())
    except ValueError:
        raise WbxmlError("not a number") from None


def parse_foldersync(data: bytes) -> tuple[int, int, str]:
    """Return (Status, folder count, inbox ServerId) of a FolderSync answer."""
    root = wbxml_decode(data)
    if root.name != "FolderSync":
        raise WbxmlError("not a FolderSync answer")
    adds = list(root.iter("Add"))
    cnt = next(root.iter("Count"), None)
    count = _num(cnt) if cnt else len(adds)
    inbox = next((a.find("ServerId").text for a in adds
                  if a.find("ServerId") and a.find("Type") and a.find("Type").text.strip() == "2"), "")
    return _num(root.find("Status")), count, inbox


def parse_foldersync_key(data: bytes) -> str:
    """Return the SyncKey of a FolderSync answer (sent back once more to settle the hierarchy)."""
    root = wbxml_decode(data)
    if root.name != "FolderSync":
        raise WbxmlError("not a FolderSync answer")
    key = root.find("SyncKey")
    return key.text if key else ""


def parse_ping(data: bytes) -> int:
    """Return the Status of a Ping answer."""
    root = wbxml_decode(data)
    if root.name != "Ping":
        raise WbxmlError("not a Ping answer")
    return _num(root.find("Status"))


def parse_sync(data: bytes) -> tuple[str, int]:
    """Return (SyncKey, Status) of the first collection of a Sync answer."""
    root = wbxml_decode(data)
    if root.name != "Sync":
        raise WbxmlError("not a Sync answer")
    coll = next(root.iter("Collection"), None)
    if coll is None:
        raise WbxmlError("a Sync answer without a Collection")
    key = coll.find("SyncKey")
    return (key.text if key else ""), _num(coll.find("Status"))


# ---- DNS SRV (RFC 1035) -------------------------------------------------------------------------------------------


def srv_query(name: str, txid: int) -> bytes:
    """Build one SRV question with RD set."""
    out = struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii", "strict")
        if not 0 < len(raw) < 64:
            raise DnsError("bad label")
        out += bytes([len(raw)]) + raw
    return out + b"\x00" + struct.pack("!HH", 33, 1)


def _dns_name(pkt: bytes, pos: int) -> tuple[str, int]:
    labels, jumps, end = [], 0, None
    while True:
        if pos >= len(pkt):
            raise DnsError("truncated")
        n = pkt[pos]
        if n == 0:
            return ".".join(labels), (pos + 1 if end is None else end)
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(pkt):
                raise DnsError("truncated")
            jumps += 1
            if jumps > MAX_JUMPS:
                raise DnsError("compression pointer loop")
            end = pos + 2 if end is None else end
            pos = ((n & 0x3F) << 8) | pkt[pos + 1]
        elif n & 0xC0:
            raise DnsError("bad label")
        else:
            if pos + 1 + n > len(pkt) or len(labels) > 127:
                raise DnsError("truncated")
            labels.append(pkt[pos + 1:pos + 1 + n].decode("ascii", "replace"))
            pos += 1 + n


def parse_srv(pkt: bytes, txid: int) -> list[tuple[int, int, int, str]]:
    """Return the (priority, weight, port, target) of every SRV record in an answer."""
    if len(pkt) < 12:
        raise DnsError("truncated")
    tid, flags, qd, an = struct.unpack_from("!HHHH", pkt, 0)
    if tid != txid or not flags & 0x8000:
        raise DnsError("not our response")
    if flags & 0x0200:
        raise DnsError("truncated answer (TCP fallback not implemented)")
    if flags & 0x000F:
        raise DnsError(f"rcode {flags & 0xF}")
    pos = 12
    for _ in range(qd):
        _, pos = _dns_name(pkt, pos)
        pos += 4
    recs = []
    for _ in range(an):
        _, pos = _dns_name(pkt, pos)
        if pos + 10 > len(pkt):
            raise DnsError("truncated")
        typ, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", pkt, pos)
        pos += 10
        if pos + rdlen > len(pkt):
            raise DnsError("truncated")
        if typ == 33:
            if rdlen < 7:
                raise DnsError("short SRV")
            prio, weight, port = struct.unpack_from("!HHH", pkt, pos)
            recs.append((prio, weight, port, _dns_name(pkt, pos + 6)[0]))
        pos += rdlen
    return recs


def pick_srv(recs: list[tuple[int, int, int, str]]) -> tuple[int, int, int, str]:
    """Pick the lowest priority, then the highest weight."""
    if not recs:
        raise DnsError("no SRV record")
    return min(recs, key=lambda r: (r[0], -r[1]))


def srv_lookup(name: str, server: str | None, timeout: float) -> list[tuple[int, int, int, str]]:
    """Ask one resolver (``server`` or the first resolv.conf nameserver) for ``name`` over UDP."""
    if not server:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            server = next((ln.split()[1] for ln in fh if ln.startswith("nameserver") and len(ln.split()) > 1), None)
    if not server:
        raise DnsError("no resolver")
    txid = secrets.randbelow(65536)
    fam, typ, proto, _, addr = socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0]
    with socket.socket(fam, typ, proto) as s:
        end = time.monotonic() + timeout
        s.settimeout(timeout)
        s.connect(addr)  # the kernel then drops datagrams from any other source
        s.send(srv_query(name, txid))
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise DnsError("resolver timeout")
            s.settimeout(left)
            try:
                pkt = s.recv(4096)
            except TimeoutError as exc:
                raise DnsError("resolver timeout") from exc
            if len(pkt) >= 2 and int.from_bytes(pkt[:2], "big") == txid:
                return parse_srv(pkt, txid)


# ---- OPs ----------------------------------------------------------------------------------------------------------


def _base(a: argparse.Namespace) -> str:
    return a.url.rstrip("/")


def _auth(a: argparse.Namespace) -> str:
    return load_auth(a.email, a.pwfile)


def _same_zone(host: str, zone: str) -> bool:
    return host == zone or host.endswith("." + zone)


_LABEL = re.compile(r"[A-Za-z0-9-]{1,63}")


def _valid_hostname(name: str) -> bool:
    """True only for a plain DNS hostname (every label letters, digits, hyphen), never a URL fragment."""
    labels = name.rstrip(".").split(".")
    return 0 < len(name) <= 253 and all(_LABEL.fullmatch(lb) for lb in labels)


def _creds_for(url: str, zone: str, auth: str | None) -> str | None:
    """Return ``auth`` only if the host the URL actually dials (as parsed) is inside ``zone``."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return auth if auth and _valid_hostname(host) and _same_zone(host, zone) else None


def op_autodiscover(a: argparse.Namespace) -> int:
    """The POX answer, the unauthenticated 401, the advertised hosts."""
    auth = None if a.no_auth else _auth(a)
    r = request("POST", _base(a) + POX_PATH, body=pox_request(a.email or "user@example.com"), auth=auth, timeout=a.timeout,
                headers={"Content-Type": "text/xml; charset=utf-8"})
    say(f"STATUS {r.status}")
    if a.no_auth:
        www = r.headers.get("www-authenticate", "")
        say(f"WWW-Authenticate {www.split(' ')[0]}")
        return 0 if r.status == 401 and www.lower().startswith("basic") else _fail("autodiscover", "expected 401 with Basic")
    if r.status != 200:
        return _fail("autodiscover", f"http {r.status}")
    protos, hosts = parse_pox(r.body)
    for p in protos:
        say(f"PROTOCOL {p}")
    for h in hosts:
        say(f"HOST {h}")
    ok = bool(protos)
    if not ok:
        _fail("autodiscover", "no Protocol block")
    if a.expect_host:
        for h in (h for h in hosts if h != a.expect_host.lower()):
            say(f"MISMATCH host {h}")
            ok = False
        if not ok and protos:
            _fail("autodiscover", "host mismatch")
    if a.json:
        try:
            j = request("GET", f"{_base(a)}/autodiscover/autodiscover.json/v1.0/{quote(a.email)}?Protocol=Autodiscoverv1",
                        auth=auth, timeout=a.timeout)
            say(f"RECORD json-status {j.status}")
        except (OSError, http.client.HTTPException) as exc:
            say(f"RECORD json-status {classify(exc)}")
    return 0 if ok else 1


def _fail(op: str, why: str) -> int:
    say(f"FAIL {op}: {why}")
    return 1


def _pox_outcome(url: str, a: argparse.Namespace, auth: str | None) -> str:
    try:
        r = request("POST", url, body=pox_request(a.email), auth=auth, timeout=a.timeout,
                    headers={"Content-Type": "text/xml; charset=utf-8"})
        if r.status != 200:
            return f"http {r.status}"
        return "ok" if parse_pox(r.body)[0] else "no-protocol"
    except ExchangeError:
        return "bad-body"
    except (OSError, http.client.HTTPException) as exc:
        return classify(exc)


def _redirect_step(url: str, a: argparse.Namespace, auth: str, zone: str) -> str:
    """Step 3: an unauthenticated GET; follow one redirect only to https (credentials only inside the zone)."""
    try:
        r = request("GET", url, timeout=a.timeout)
    except (OSError, http.client.HTTPException) as exc:
        return classify(exc)
    loc = r.headers.get("location")
    if r.status not in (301, 302, 303, 307, 308) or not loc:
        return f"http {r.status}"
    try:
        target = urljoin(url, loc)
        if urlsplit(target).scheme != "https":
            return "redirect-not-https"
        creds = _creds_for(target, zone, auth)
        urlsplit(target).port  # noqa: B018 - raises ValueError on a bad port
        outcome = _pox_outcome(target, a, creds)
    except ValueError:  # bad port, broken IPv6 literal, host:port glued to a name
        return "bad-redirect"
    # an out-of-zone host that answers without credentials is not a pass for G2b
    return "ok-noauth" if outcome == "ok" and creds is None else outcome


def op_order(a: argparse.Namespace) -> int:
    """G2b: the client discovery order; stop at the first step that answers a POX with a Protocol."""
    auth = _auth(a)
    zone = a.zone.lower().rstrip(".")
    if not _valid_hostname(zone):
        print("usage: --zone must be a plain DNS name", file=sys.stderr)
        return 2
    steps = [] if a.srv_only else [
        (1, f"https://{zone}{POX_PATH}", lambda u: _pox_outcome(u, a, auth)),
        (2, f"https://autodiscover.{zone}{POX_PATH}", lambda u: _pox_outcome(u, a, auth)),
        (3, f"http://autodiscover.{zone}{POX_PATH}", lambda u: _redirect_step(u, a, auth, zone)),
    ]
    late = 0
    for n, url, fn in [*steps, (4, f"_autodiscover._tcp.{zone}", None)]:
        t0 = time.monotonic()
        if fn is None:
            try:
                _, _, port, target = pick_srv(srv_lookup(url, a.dns, min(a.timeout, 5)))
                say(f"SRV {target} {port}")
                if not _valid_hostname(target):
                    raise ExchangeError("SRV target is not a plain hostname")
                url = f"https://{target}{'' if port == 443 else f':{port}'}{POX_PATH}"
                creds = _creds_for(url, zone, auth)
                outcome = _pox_outcome(url, a, creds)
                # an out-of-zone target that answers without credentials is not a pass for G2b
                if outcome == "ok" and creds is None:
                    outcome = "ok-noauth"
            except (OSError, ExchangeError):
                outcome = "dns-fail"
        else:
            outcome = fn(url)
        took = time.monotonic() - t0
        say(f"STEP {n} {url} -> {outcome} {took:.1f}s")
        late += took > a.timeout * 1.5 + 1
        if outcome == "ok":
            return _fail("autodiscover-order", "a step ran over its timeout") if late else 0
    return _fail("autodiscover-order", "no step answered")


def op_getfolder(a: argparse.Namespace) -> int:
    """EWS GetFolder for the inbox."""
    body = _soap('<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape><m:FolderIds>'
                 '<t:DistinguishedFolderId Id="inbox"/></m:FolderIds></m:GetFolder>')
    r = request("POST", _base(a) + "/EWS/Exchange.asmx", body=body, auth=_auth(a), timeout=a.timeout,
                headers={"Content-Type": "text/xml; charset=utf-8"})
    say(f"STATUS {r.status}")
    if r.status != 200:
        return _fail("ews-getfolder", f"http {r.status}")
    classes = _response_classes(r.body)
    for c in classes:
        say(f"RESPONSECLASS {c}")
    return 0 if classes and set(classes) == {"Success"} else _fail("ews-getfolder", "no Success response")


EAS = "/Microsoft-Server-ActiveSync"


def _eas_path(email: str, device: str, cmd: str) -> str:
    return f"{EAS}?Cmd={cmd}&User={quote(email.split('@')[0], safe='')}&DeviceId={device}&DeviceType=HullGate"


def _eas_version(a: argparse.Namespace, auth: str) -> str:
    r = request("OPTIONS", _base(a) + EAS, auth=auth, timeout=a.timeout)
    if r.status != 200:
        raise ExchangeError(f"options http {r.status}")
    offered = [v.strip() for v in r.headers.get("ms-asprotocolversions", "").split(",")]
    for want in ("16.1", "14.1"):
        if want in offered:
            return want
    raise ExchangeError("no usable ActiveSync protocol version")


def _eas_post(a: argparse.Namespace, auth: str, cmd: str, device: str, ver: str, body: bytes, timeout: float) -> bytes:
    r = request("POST", _base(a) + _eas_path(a.email, device, cmd), body=body, auth=auth, timeout=timeout, headers={
        "Content-Type": "application/vnd.ms-sync.wbxml", "MS-ASProtocolVersion": ver})
    if r.status != 200:
        raise ExchangeError(f"{cmd} http {r.status}")
    return r.body


def _device() -> str:
    return "CSGATE" + secrets.token_hex(4).upper()


def op_eas_options(a: argparse.Namespace) -> int:
    """OPTIONS on the ActiveSync endpoint."""
    r = request("OPTIONS", _base(a) + EAS, auth=_auth(a), timeout=a.timeout)
    say(f"STATUS {r.status}")
    names = {"ms-server-activesync": "MS-Server-ActiveSync", "allow": "Allow", "ms-asprotocolversions": "MS-ASProtocolVersions"}
    for key, shown in names.items():
        if key in r.headers:
            say(f"{shown} {r.headers[key]}")
    return 0 if r.status == 200 and "ms-server-activesync" in r.headers and "allow" in r.headers \
        else _fail("eas-options", f"http {r.status} or a missing header")


def op_eas_foldersync(a: argparse.Namespace) -> int:
    """A FolderSync with SyncKey 0."""
    auth = _auth(a)
    ver = _eas_version(a, auth)
    status, count, inbox = parse_foldersync(_eas_post(a, auth, "FolderSync", _device(), ver, wbxml_foldersync("0"), a.timeout))
    say(f"STATUS {status}")
    say(f"FOLDERS {count}")
    say(f"INBOX {inbox}")
    return 0 if status == 1 and count >= 1 else _fail("eas-foldersync", "status not 1 or no folders")


def op_eas_ping(a: argparse.Namespace) -> int:
    """G6a: a Ping held through the proxy for longer than ``--min-hold`` (``--clients`` of them at once)."""
    auth = _auth(a)
    results: dict[int, int] = {}

    def one(n: int) -> None:
        t0 = time.monotonic()
        try:
            dev = _device()
            ver = _eas_version(a, auth)
            answer = _eas_post(a, auth, "FolderSync", dev, ver, wbxml_foldersync("0"), a.timeout)
            status, _, inbox = parse_foldersync(answer)
            if status != 1 or not inbox:
                raise ExchangeError(f"FolderSync status {status} without an inbox")
            # a real device settles its hierarchy with the returned key before it does anything else
            key = parse_foldersync_key(answer)
            if key:
                _eas_post(a, auth, "FolderSync", dev, ver, wbxml_foldersync(key), a.timeout)
            # an unsynced folder answers Ping "changes available" at once, so one initial Sync primes it;
            # Stalwart answers a later Sync with nothing new by an empty body, which a device treats as quiet
            _, st = parse_sync(_eas_post(a, auth, "Sync", dev, ver, wbxml_sync("0", inbox), a.timeout))
            if st != 1:
                raise ExchangeError(f"initial Sync status {st}")
            t0 = time.monotonic()
            status = parse_ping(_eas_post(a, auth, "Ping", dev, ver, wbxml_ping(a.heartbeat, inbox), a.heartbeat + 60))
            took = time.monotonic() - t0
            if status not in (1, 2):
                results[n] = _fail("eas-ping", f"client {n}: ping status {status} after {took:.1f}s")
            elif took < a.min_hold:
                results[n] = _fail("eas-ping", f"client {n}: early answer after {took:.1f}s (min {a.min_hold}s)")
            else:
                say(f"PING {n} status {status} elapsed {took:.1f}s")
                results[n] = 0
        except (OSError, http.client.HTTPException, ExchangeError) as exc:
            why = str(exc) if isinstance(exc, ExchangeError) else classify(exc)
            results[n] = _fail("eas-ping", f"client {n}: {why} after {time.monotonic() - t0:.1f}s")
        except Exception as exc:  # a worker thread must never die with only a traceback
            results[n] = _fail("eas-ping", f"client {n}: {type(exc).__name__}")

    threads = [threading.Thread(target=one, args=(i,)) for i in range(1, a.clients + 1)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return 0 if len(results) == a.clients and not any(results.values()) else 1


def op_streaming(a: argparse.Namespace) -> int:
    """G6a (record): a streaming-events subscription held for ``--minutes``."""
    auth, t0 = _auth(a), time.monotonic()
    url, hdr = _base(a) + "/EWS/Exchange.asmx", {"Content-Type": "text/xml; charset=utf-8"}
    try:
        sub = request("POST", url, auth=auth, timeout=a.timeout, headers=hdr, body=_soap(
            '<m:Subscribe><m:StreamingSubscriptionRequest><t:FolderIds><t:DistinguishedFolderId Id="inbox"/></t:FolderIds>'
            '<t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes></m:StreamingSubscriptionRequest>'
            '</m:Subscribe>'))
        say(f"RECORD streaming subscribe status {sub.status}")
        sid = _subscription_id(sub.body) if sub.status == 200 else None
        if not sid:
            return 0
        mins = max(1, int(a.minutes + 0.999))
        t0 = time.monotonic()
        ev = request("POST", url, auth=auth, timeout=a.minutes * 60 + 30, hold=a.minutes * 60, headers=hdr, body=_soap(
            f'<m:GetStreamingEvents><m:SubscriptionIds><t:SubscriptionId>{escape(sid)}</t:SubscriptionId>'
            f'</m:SubscriptionIds><m:ConnectionTimeout>{mins}</m:ConnectionTimeout></m:GetStreamingEvents>'))
        stat = re.findall(rb"ConnectionStatus>\s*(\w+)", ev.body)
        say(f"RECORD streaming held {time.monotonic() - t0:.0f}s ended {ev.ended} status {ev.status} "
            f"connection {stat[-1].decode() if stat else 'none'}")
    except (OSError, http.client.HTTPException, ExchangeError) as exc:
        took = time.monotonic() - t0
        say(f"RECORD streaming broke {classify(exc)} after {took:.0f}s")
        return 1 if took < 60 else 0
    return 0


def _subscription_id(body: bytes) -> str | None:
    try:
        return next((e.text for e in _xml(body).iter() if _local(e.tag) == "SubscriptionId" and e.text), None)
    except ExchangeError:
        return None


def op_upload(a: argparse.Namespace) -> int:
    """G6b (record): a CreateItem draft with a large attachment, sent through a throttled writer."""
    auth = _auth(a)
    u = _check(_base(a) + "/EWS/Exchange.asmx", auth)
    head = _soap('<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/>'
                 '</m:SavedItemFolderId><m:Items><t:Message><t:Subject>cs-gate upload</t:Subject><t:Attachments>'
                 '<t:FileAttachment><t:Name>blob.bin</t:Name><t:Content>').split(b"</soap:Body>")[0]
    tail = b"</t:Content></t:FileAttachment></t:Attachments></t:Message></m:Items></m:CreateItem></soap:Body></soap:Envelope>"
    raw = int(a.mib * 1048576)
    full, rest = divmod(raw, 49152)
    total = len(head) + full * 65536 + 4 * ((rest + 2) // 3) + len(tail)
    conn = _connect("https", u.hostname, u.port or 443, max(60, a.min_seconds * 3))
    t0, cut = time.monotonic(), ""
    try:
        conn.putrequest("POST", u.path)
        for k, v in {"Content-Type": "text/xml; charset=utf-8", "Content-Length": str(total),
                     "Authorization": auth, "User-Agent": "cs-gate-probe"}.items():
            conn.putheader(k, v)
        conn.endheaders()
        try:
            conn.send(head)
            pause = a.min_seconds / max(1, full + bool(rest))
            for size in [49152] * full + ([rest] if rest else []):
                conn.send(base64.b64encode(os.urandom(size)))
                time.sleep(pause)
            conn.send(tail)
        except OSError as exc:
            cut = classify(exc)
        r = conn.getresponse()
        data = r.read(MAX_BODY)
        cls = _response_classes(data) if r.status == 200 else []
        say(f"RECORD upload status {r.status} class {','.join(cls) or 'none'} elapsed {time.monotonic() - t0:.0f}s"
            + (f" cut {cut}" if cut else ""))
    except (OSError, http.client.HTTPException, ExchangeError) as exc:
        say(f"RECORD upload cut {cut or classify(exc)} elapsed {time.monotonic() - t0:.0f}s")
    finally:
        conn.close()
    return 0


def op_mapi(a: argparse.Namespace) -> int:
    """Record: a MAPI/HTTP Connect request; only the status and two headers are recorded."""
    body = b"\x00" + struct.pack("<IIII", 0, 1252, 1033, 1033) + struct.pack("<I", 0)
    r = request("POST", _base(a) + "/mapi/emsmdb", body=body, auth=_auth(a), timeout=a.timeout, headers={
        "Content-Type": "application/mapi-http", "X-RequestType": "Connect", "X-ClientInfo": f"{{{uuid.uuid4()}}}-1",
        "X-RequestId": f"{{{uuid.uuid4()}}}:1", "X-ClientApplication": "HullGate"})
    say(f"RECORD mapi status {r.status}")
    for key in ("X-ResponseCode", "X-ServerApplication", "Content-Type"):
        if key.lower() in r.headers:
            say(f"RECORD mapi {key} {r.headers[key.lower()]}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser; there is deliberately no password option."""
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument("--email")
    common.add_argument("--pwfile", help="0600 file holding the password")
    common.add_argument("--timeout", type=float, default=10)
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="op", required=True)

    def add(name, fn, *, url=True):
        p = sub.add_parser(name, parents=[common], allow_abbrev=False)
        if url:
            p.add_argument("--url", required=True, help="https://host, e.g. https://mail.example.com")
        p.set_defaults(fn=fn)
        return p

    p = add("autodiscover", op_autodiscover)
    p.add_argument("--no-auth", action="store_true")
    p.add_argument("--expect-host")
    p.add_argument("--json", action="store_true")
    p = add("autodiscover-order", op_order, url=False)
    p.add_argument("--zone", required=True)
    p.add_argument("--srv-only", action="store_true")
    p.add_argument("--dns", help="resolver address (default: the first nameserver in /etc/resolv.conf)")
    add("ews-getfolder", op_getfolder)
    add("eas-options", op_eas_options)
    add("eas-foldersync", op_eas_foldersync)
    p = add("eas-ping", op_eas_ping)
    p.add_argument("--heartbeat", type=int, default=300,
                   help="seconds to hold; a server answers at once when this is below its own minimum (Stalwart 1.2: 60)")
    p.add_argument("--min-hold", type=float, default=180)
    p.add_argument("--clients", type=int, default=1)
    p = add("ews-streaming", op_streaming)
    p.add_argument("--minutes", type=float, default=4)
    p = add("ews-upload", op_upload)
    p.add_argument("--mib", type=float, default=20)
    p.add_argument("--min-seconds", type=float, default=60)
    add("mapi-connect", op_mapi)
    return ap


def main(argv: list[str]) -> int:
    """Run one op; print its facts; return the exit code."""
    ap = build_parser()
    a = ap.parse_args(argv)
    if getattr(a, "clients", 1) < 1:
        ap.error("--clients must be >= 1")
    if getattr(a, "heartbeat", 1) <= 0:
        ap.error("--heartbeat must be > 0")
    try:
        return a.fn(a)
    except ExchangeError as exc:
        return _fail(a.op, str(exc))
    except ValueError as exc:  # bad Location port, IPv6 literal, non-ASCII --zone
        return _fail(a.op, f"invalid input ({type(exc).__name__})")
    except (OSError, http.client.HTTPException) as exc:
        return _fail(a.op, classify(exc))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
