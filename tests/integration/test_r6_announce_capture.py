"""R6: what ``&ipv6=`` does the pinned qBittorrent image announce on a network using a 2001:db8 prefix?

Real Linux + Docker only (``CS_TEST_DOCKER=1``, run as a user that may use the daemon); it also needs
``CS_TEST_DOCKER_HEAVY=1`` because it pulls qBittorrent and takes about 90 s, so CI skips it. Needs the
pinned images in the local cache or a network to pull them. Run with ``-s`` to see the printed classes.

ADR-057 accepts R6: Stackhull sets no interface or address preference (``CS_PREFS`` is empty), so qBittorrent
stays dual-stack. libtorrent 1.2 adds ``&ipv6=`` only for a private torrent. This is an evidence test: a public
torrent must announce no ``ipv6=``; a private torrent's class is printed and must be ``doc-prefix`` or ``absent``,
never a non-doc address. The only address ever printed is one inside 2001:db8::/32.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import secrets
import tarfile
import time
from urllib.parse import parse_qs, unquote_to_bytes, urlsplit

import pytest

pytestmark = [pytest.mark.linux, pytest.mark.docker, pytest.mark.docker_heavy]

QBIT = "lscr.io/linuxserver/qbittorrent:5.3.1-libtorrentv1"  # the tag app.yml pins
LISTENER = "python:3.12-alpine"
DOC = ipaddress.ip_network("2001:db8::/32")
CS_PREFS: dict = {}  # Stackhull sets no interface/address preference (ADR-057)
LISTEN_PY = (
    "import http.server,sys\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_GET(self):\n"
    "        print('REQ', self.path, flush=True)\n"
    "        body = b'd8:intervali1800e5:peers0:e'\n"
    "        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers()\n"
    "        self.wfile.write(body)\n"
    "    def log_message(self, *a): pass\n"
    "http.server.HTTPServer(('0.0.0.0', 8000), H).serve_forever()\n"
)
CONF = "[Preferences]\nWebUI\\LocalHostAuth=false\nWebUI\\Port=8080\n"


def bencode(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, bytes):
        return b"%d:%s" % (len(v), v)
    if isinstance(v, str):
        return bencode(v.encode())
    if isinstance(v, dict):
        return b"d" + b"".join(bencode(k) + bencode(v[k]) for k in sorted(v)) + b"e"
    return b"l" + b"".join(bencode(x) for x in v) + b"e"


def make_torrent(announce, private=False):
    piece = bytes(16384)
    info = {"name": "r6-" + secrets.token_hex(4), "piece length": 16384, "length": 16384,
            "pieces": hashlib.sha1(piece).digest()}  # noqa: S324 - the torrent format requires SHA-1
    if private:
        info["private"] = 1
    return bencode({"announce": announce, "info": info})


def classify(path):
    """``absent`` | ``doc-prefix`` | ``other`` for the ``ipv6=`` parameter of an announce request."""
    values = parse_qs(urlsplit(path).query).get("ipv6", [])
    if not values:
        return "absent", None
    try:
        addr = ipaddress.ip_address(unquote_to_bytes(values[0]).decode())
    except ValueError:
        return "other", None
    return ("doc-prefix", addr) if addr in DOC else ("other", None)


def tar_of(name, data):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def announce_class(client, prefs, private=False):
    suffix = secrets.token_hex(3)
    net_name = f"cs-test-r6-{suffix}"
    third = secrets.randbelow(0xFFFF)
    made = []
    try:
        import docker.types as dt

        net = client.networks.create(net_name, driver="bridge", enable_ipv6=True, ipam=dt.IPAMConfig(pool_configs=[
            dt.IPAMPool(subnet=f"10.251.{secrets.randbelow(200) + 20}.0/24"),
            dt.IPAMPool(subnet=f"2001:db8:{third:x}:6:1::/80"),
        ]))  # fmt: skip
        made.append(net)
        listener = client.containers.run(LISTENER, ["python", "-u", "-c", LISTEN_PY], detach=True, network=net_name,
                                         name=f"cs-test-r6-listen-{suffix}")  # fmt: skip
        made.append(listener)
        listener.reload()
        ip4 = listener.attrs["NetworkSettings"]["Networks"][net_name]["IPAddress"]
        qbit = client.containers.create(QBIT, detach=True, network=net_name, name=f"cs-test-r6-qbit-{suffix}",
                                        environment={"PUID": "0", "PGID": "0", "WEBUI_PORT": "8080"})  # fmt: skip
        made.append(qbit)
        qbit.put_archive("/config", tar_of("qBittorrent/qBittorrent.conf", CONF.encode()))
        qbit.start()
        deadline = time.time() + 60
        while time.time() < deadline:
            if qbit.exec_run(["curl", "-s", "-o", "/dev/null", "http://localhost:8080/api/v2/app/version"]).exit_code == 0:
                break
            time.sleep(2)
        if prefs:
            qbit.exec_run(["curl", "-s", "--data-urlencode", "json=" + json.dumps(prefs),
                           "http://localhost:8080/api/v2/app/setPreferences"])  # fmt: skip
        qbit.put_archive("/tmp", tar_of("r6.torrent", make_torrent(f"http://{ip4}:8000/announce", private)))  # noqa: S108
        qbit.exec_run(["curl", "-s", "-F", "torrents=@/tmp/r6.torrent", "-F", "savepath=/tmp",  # noqa: S108
                       "http://localhost:8080/api/v2/torrents/add"])  # fmt: skip
        deadline = time.time() + 90
        while time.time() < deadline:
            hit = re.search(r"REQ (/announce\S*)", listener.logs().decode("utf-8", "replace"))
            if hit:
                return classify(hit.group(1))
            time.sleep(2)
        pytest.fail("qBittorrent never announced to the listener within 90 s")
    finally:
        for obj in reversed(made):
            try:
                obj.remove(force=True) if hasattr(obj, "stop") else obj.remove()
            except Exception:  # noqa: S110 - cleanup only
                pass


def test_the_announced_ipv6_under_the_cs_preferences():
    from stackhull.docker.controller import Docker

    client = Docker()._sdk()
    for ref in (QBIT, LISTENER):
        client.images.pull(ref)
    public, addr1 = announce_class(client, CS_PREFS, private=False)
    print(f"R6 public torrent: ipv6 class = {public}" + (f" ({addr1})" if addr1 else ""))
    private, addr2 = announce_class(client, CS_PREFS, private=True)
    print(f"R6 private torrent: ipv6 class = {private}" + (f" ({addr2})" if addr2 else ""))
    assert public == "absent"
    assert private in ("doc-prefix", "absent")
