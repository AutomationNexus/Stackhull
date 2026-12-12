"""The pinned Traefik with the rendered files in front of a stub verifier and an echo upstream.

An early warning on a Linux dev box (the binding proof is the gate run): Traefik runs on the
host network with the rendered ``static.yml`` and dynamic files, high ports and 127.0.0.1
upstreams substituted. The verifier is the real ``filter_cookie_header``; the echo upstream
reports the ``Cookie`` header it received, which must carry no ``cs_*`` pair.
Needs Linux and Docker (``-m "linux and docker"``).
"""

from __future__ import annotations

import http.client
import re
import secrets
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "unit"))

from _render_helpers import FIXTURES, settings  # noqa: E402

from stackhull.api.auth import filter_cookie_header  # noqa: E402
from stackhull.apps.manifest import load_manifest  # noqa: E402
from stackhull.docker.images import HELPER_IMAGES  # noqa: E402
from stackhull.render.traefik import AppEdge, render_edge  # noqa: E402

pytestmark = [pytest.mark.linux, pytest.mark.docker]
HTTPS, HTTP, PING = 18443, 18080, 18082
COOKIES = "cs_admin=a; theme=dark; cs_sso=s; cs_csrf=c; sid=1"


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Verifier(BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = filter_cookie_header(self.headers.get_all("Cookie") or [])
        self.send_response(200)
        if cookie:  # like the real verify: no header when nothing is left (Traefik must still drop it)
            self.send_header("Cookie", cookie)
        self.end_headers()

    def log_message(self, *args):
        pass


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("|".join(self.headers.get_all("Cookie") or []) or "<none>").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def request(host, cookies=COOKIES):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    deadline = time.monotonic() + 60
    while True:
        try:
            conn = http.client.HTTPSConnection("127.0.0.1", HTTPS, context=ctx, timeout=5)
            conn.request("GET", "/", headers={"Host": host, "Cookie": cookies})
            r = conn.getresponse()
            return r.status, r.read().decode()
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def test_upstream_sees_no_cs_cookies(tmp_path):
    verifier, echo = serve(Verifier), serve(Echo)
    app = load_manifest(FIXTURES / "traefik" / "appsso" / "app.yml")
    rendered = render_edge(settings(), [AppEdge(app, "domain", "sso")], ("127.0.0.1", verifier.server_port))
    for rel, data in rendered.files.items():
        text = data.decode().replace("http://appsso:8080", f"http://127.0.0.1:{echo.server_port}")
        if rel == "static.yml":
            for port, high in ((80, HTTP), (443, HTTPS), (8082, PING)):
                text = re.sub(rf"address: :{port}$", f"address: :{high}", text, flags=re.M)
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    name = f"cs-fa-{secrets.token_hex(3)}"
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "--network", "host", "-v", f"{tmp_path}:/etc/traefik:ro",
         HELPER_IMAGES["traefik"].ref, "--configFile=/etc/traefik/static.yml"],
        check=True, capture_output=True,
    )  # fmt: skip
    try:
        status, seen = request("appsso.example.com")
        assert status == 200, seen
        assert seen == "theme=dark; sid=1"  # no cs_admin, cs_sso or cs_csrf reached the upstream
        # only cs_* cookies: the verifier sends no Cookie, and Traefik must drop the original
        status, seen = request("appsso.example.com", "cs_admin=a; cs_sso=s; cs_csrf=c")
        assert status == 200, seen
        assert seen == "<none>"
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        verifier.shutdown()
        echo.shutdown()


def _own_address():
    """Return a non-loopback address of this host (the source a request to it carries), or None."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))  # no packet is sent; it only picks the outbound interface
            ip = s.getsockname()[0]
        except OSError:
            return None
    return None if ip.startswith("127.") else ip


def _ping_get(host, path):
    """Return the ping port's status; retry while it is not listening or 404.

    The middleware comes from the file provider, so the internal ping router answers 404 for a moment
    after the container starts. A real 200 or 403 is returned at once; a 404 at the deadline is the answer.
    """
    deadline = time.monotonic() + 60
    while True:
        status = None
        try:
            conn = http.client.HTTPConnection(host, PING, timeout=5)
            conn.request("GET", path)
            status = conn.getresponse().status
            conn.close()
        except OSError:
            if time.monotonic() > deadline:
                raise
        if (status is not None and status != 404) or time.monotonic() > deadline:
            return status
        time.sleep(1)


def _run_traefik(tmp_path, sources):
    rendered = render_edge(settings(), [], ("127.0.0.1", 1), ping_sources=sources)
    for rel, data in rendered.files.items():
        text = data.decode()
        if rel == "static.yml":
            for port, high in ((80, HTTP), (443, HTTPS), (8082, PING)):
                text = re.sub(rf"address: :{port}$", f"address: :{high}", text, flags=re.M)
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    name = f"cs-pa-{secrets.token_hex(3)}"
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "--network", "host", "-v", f"{tmp_path}:/etc/traefik:ro",
         HELPER_IMAGES["traefik"].ref, "--configFile=/etc/traefik/static.yml"],
        check=True, capture_output=True,
    )  # fmt: skip
    return name


def test_ping_and_metrics_refuse_a_source_outside_the_list(tmp_path):
    """Entrypoint middlewares apply to ``ping@internal`` and ``prometheus@internal``."""
    outside = _own_address()
    if outside is None:
        pytest.skip("this host has no non-loopback IPv4 address to use as the outside source")
    for sources, want in (((), 403), ((f"{outside}/32",), 200)):
        sub = tmp_path / f"s{want}"
        name = _run_traefik(sub, sources)
        try:
            for path in ("/ping", "/metrics"):
                assert _ping_get("127.0.0.1", path) == 200, path  # loopback is always listed
                assert _ping_get(outside, path) == want, (path, sources)
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
