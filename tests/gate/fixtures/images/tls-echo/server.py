"""Test-only TLS echo for the gate run. Standard library only.

The build arg VARIANT picks the behaviour:
  good   writes /config/version=1 only if absent; /health is 200.
  bad    writes /config/version=2 and /config/MIGRATED_V2, then /health is 503 forever.
  good2  writes /config/version=2 when it is 1; /health is 200.
The certificate is read once at startup, so a consumer that is not restarted keeps the old serial.
"""

from __future__ import annotations

import http.server
import os
import socketserver
import sqlite3
import ssl
import threading
import time

VARIANT = os.environ.get("VARIANT", "good")
CONFIG = os.environ.get("CONFIG_DIR", "/config")
CERTS = os.environ.get("CERT_DIR", "/certs/current")
HEALTH_PORT = int(os.environ.get("HEALTH_PORT", "8080"))
TLS_PORT = int(os.environ.get("TLS_PORT", "8443"))
BLOB_SIZE = 1024 * 1024


def _read(name: str) -> str | None:
    try:
        with open(os.path.join(CONFIG, name), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _write(name: str, text: str) -> None:
    with open(os.path.join(CONFIG, name), "w", encoding="utf-8") as fh:
        fh.write(text)


def prepare() -> bool:
    """Apply the variant's config change; return whether /health answers 200."""
    os.makedirs(os.path.join(CONFIG, "cache"), exist_ok=True)
    with open(os.path.join(CONFIG, "cache", "blob"), "wb") as fh:
        fh.write(os.urandom(BLOB_SIZE))
    if VARIANT == "bad":
        _write("version", "2")
        _write("MIGRATED_V2", "1")
        return False
    if VARIANT == "good2":
        if _read("version") == "1":
            _write("version", "2")
    elif _read("version") is None:
        _write("version", "1")
    return True


def heartbeat() -> None:
    db = sqlite3.connect(os.path.join(CONFIG, "app.db"), timeout=30, check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS beat (ts REAL NOT NULL)")
    db.commit()
    while True:
        db.execute("INSERT INTO beat (ts) VALUES (?)", (time.time(),))
        db.commit()
        time.sleep(1)


def make_health(healthy: bool) -> type[http.server.BaseHTTPRequestHandler]:
    class Health(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            code = 200 if healthy and self.path == "/health" else (503 if self.path == "/health" else 404)
            body = (b"ok\n" if code == 200 else b"unavailable\n")
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    return Health


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = f"tls-echo {VARIANT}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    healthy = prepare()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(CERTS, "fullchain.pem"), os.path.join(CERTS, "privkey.pem"))
    threading.Thread(target=heartbeat, daemon=True).start()
    tls = Server(("0.0.0.0", TLS_PORT), Echo)  # nosec B104 - test fixture inside a container
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    Server(("0.0.0.0", HEALTH_PORT), make_health(healthy)).serve_forever()  # nosec B104


if __name__ == "__main__":
    main()
