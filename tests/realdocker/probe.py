"""In-container helper of the real-Docker suite; runs inside the pinned ``probe-musl`` image, stdlib only.

Mounted read-only at ``/hullrd/probe.py``. Commands (every result is one JSON document on stdout):

- ``serve PORT...``: dual-stack TCP listeners; each connection gets one line ``<name> <port> <peer address>``
  and is closed. ``<name>`` is ``$HULLRD_NAME`` (a namespace joiner has no hostname of its own).
- ``proxy PORT HOST UPSTREAM_PORT``: a Traefik-like stub; relays one upstream answer back to each client.
- ``check TIMEOUT HOST:PORT...``: connects to every target at once; ``open`` (+ the banner), ``refused``,
  ``timeout`` or ``error:<errno>``. A v6 host is written ``[addr]:port``.
- ``resolve NAME``: ``{"v4": [...], "v6": [...]}`` or ``{"error": "nxdomain"}``.
- ``put URL JSON``: an HTTP ``PUT`` (gluetun's control API on 127.0.0.1); ``{"status": n, "body": "..."}``.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.request

NAME = os.environ.get("HULLRD_NAME") or socket.gethostname()


def _listener(port: int) -> socket.socket:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(64)
    return s


def _accept(s: socket.socket, handle) -> None:
    while True:
        conn, peer = s.accept()
        threading.Thread(target=handle, args=(conn, peer), daemon=True).start()


def serve(ports: list[int]) -> None:
    for port in ports:
        def handle(conn, peer, port=port):
            with conn:
                conn.sendall(f"{NAME} {port} {peer[0]}\n".encode())

        threading.Thread(target=_accept, args=(_listener(port), handle), daemon=True).start()
    print(json.dumps({"serving": ports}), flush=True)
    while True:
        time.sleep(3600)


def proxy(port: int, host: str, upstream: int) -> None:
    def handle(conn, peer):
        with conn:
            try:
                with socket.create_connection((host, upstream), timeout=5) as up:
                    conn.sendall(up.recv(512))
            except OSError as exc:
                conn.sendall(f"proxy-error {exc}\n".encode())

    threading.Thread(target=_accept, args=(_listener(port), handle), daemon=True).start()
    print(json.dumps({"proxy": port}), flush=True)
    while True:
        time.sleep(3600)


def _one(target: str, timeout: float) -> dict:
    host, _, port = target.rpartition(":")
    v6 = host.startswith("[")
    host = host.strip("[]")
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, int(port)))
        data = s.recv(512).decode(errors="replace").strip()
        return {"target": target, "result": "open", "banner": data}
    except ConnectionRefusedError:
        return {"target": target, "result": "refused"}
    except TimeoutError:
        return {"target": target, "result": "timeout"}
    except OSError as exc:
        return {"target": target, "result": f"error:{exc.errno}"}
    finally:
        s.close()


def check(timeout: float, targets: list[str]) -> None:
    out: list[dict] = [{}] * len(targets)

    def work(i: int, t: str) -> None:
        out[i] = _one(t, timeout)

    threads = [threading.Thread(target=work, args=(i, t)) for i, t in enumerate(targets)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(json.dumps(out))


def resolve(name: str) -> None:
    out: dict[str, list[str]] = {}
    for key, fam in (("v4", socket.AF_INET), ("v6", socket.AF_INET6)):
        try:
            out[key] = sorted({a[4][0] for a in socket.getaddrinfo(name, None, fam, socket.SOCK_STREAM)})
        except socket.gaierror:
            out[key] = []
    print(json.dumps(out if out["v4"] or out["v6"] else {"error": "nxdomain"}))


def put(url: str, body: str) -> None:
    req = urllib.request.Request(url, data=body.encode(), method="PUT", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 - a loopback test URL
            print(json.dumps({"status": r.status, "body": r.read().decode(errors="replace")[:500]}))
    except urllib.error.HTTPError as exc:
        print(json.dumps({"status": exc.code, "body": exc.read().decode(errors="replace")[:500]}))


def main(argv: list[str]) -> None:
    cmd, args = argv[0], argv[1:]
    if cmd == "serve":
        serve([int(p) for p in args])
    elif cmd == "proxy":
        proxy(int(args[0]), args[1], int(args[2]))
    elif cmd == "check":
        check(float(args[0]), args[1:])
    elif cmd == "resolve":
        resolve(args[0])
    elif cmd == "put":
        put(args[0], args[1])
    else:
        raise SystemExit(f"unknown command {cmd!r}")


if __name__ == "__main__":
    main(sys.argv[1:])
