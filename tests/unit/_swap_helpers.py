"""A runtime with consumer apps, TLS stubs on 127.0.0.1 and a fake edge (no Docker, no network)."""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import threading
from pathlib import Path

from _cert_helpers import add_app, cert_runtime, throwaway_bundle
from _lifecycle_helpers import StubCtx

from stackhull.certs import store, swap
from stackhull.certs.store import CertStore
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.fake import FakeDocker
from stackhull.apps.registry import Registry
from stackhull.lifecycle import edge, hookctx
from stackhull.lifecycle.health import container_name
from stackhull.lifecycle.hooks import HookLoader

FIXTURE_APPS = Path(__file__).resolve().parents[1] / "fixtures" / "apps"
NAMES = ("cs.example.com", "plexlike.example.com", "stalwartlike.example.com")
__all__ = ["NAMES", "Ctx", "TlsStub", "add_app", "build", "throwaway_bundle"]


class Ctx(StubCtx):
    """A ``JobContext`` stand-in with the event set and job id the swap uses."""

    def __init__(self, runtime):
        """Wrap ``runtime``."""
        super().__init__(runtime)
        self.emitted, self.job_id = set(), 1


class TlsStub:
    """A TLS server on 127.0.0.1 whose served certificate can be swapped between handshakes."""

    def __init__(self, tmp: Path):
        """Listen on a free port; nothing is served until ``serve``."""
        self.tmp, self.ctx, self.n, self.stop, self.seen = tmp, None, 0, False, []  # seen: SNI names
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def serve(self, fullchain: bytes, key: bytes) -> None:
        """Serve this chain from now on."""
        self.n += 1
        crt, pk = self.tmp / f"s{self.port}-{self.n}.crt", self.tmp / f"s{self.port}-{self.n}.key"
        crt.write_bytes(fullchain)
        pk.write_bytes(key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, pk)
        ctx.sni_callback = lambda _sock, name, _ctx: self.seen.append(name)
        self.ctx = ctx

    def serve_version(self, cs: CertStore, name: str, n: int) -> None:
        """Serve version ``n`` of a stored certificate (what a restarted app would load)."""
        d = cs.version_dir(name, n)
        self.serve((d / "fullchain.pem").read_bytes(), (d / "privkey.pem").read_bytes())

    def _loop(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                if self.ctx is not None:
                    self.ctx.wrap_socket(conn, server_side=True).close()
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    def close(self) -> None:
        """Stop listening."""
        self.stop = True
        self.thread.join(2)
        self.sock.close()


def _app_tree(root: Path, ports: dict[str, int]) -> None:
    for app_id, port in ports.items():
        shutil.copytree(FIXTURE_APPS / app_id, root / app_id)
        yml = root / app_id / "app.yml"
        yml.write_text(re.sub(r"\b(32400|8443|9000)\b", str(port), yml.read_text(encoding="utf-8")), encoding="utf-8")


def build(life, tmp_path, monkeypatch, *, consumers=("plexlike", "stalwartlike", "nocertports"), stubs=True):
    """Return a runtime with the three consumer fixture apps installed, an edge stub and one stub per app.

    ``rt.edge`` / ``rt.stubs[app]`` are ``TlsStub`` objects; a restart of an app's container makes its stub
    serve the ``current`` version (what a real app does when it starts). ``rt.restarts`` lists restarts.
    """
    edge_stub = TlsStub(tmp_path)
    cs_ports = {a: TlsStub(tmp_path) for a in ("plexlike", "stalwartlike")}
    rt = cert_runtime(life, tmp_path, monkeypatch, certs={"consumers": list(consumers)},
                      edge_settings={"https_port": edge_stub.port})  # fmt: skip
    ports = {"plexlike": cs_ports["plexlike"].port, "stalwartlike": cs_ports["stalwartlike"].port, "nocertports": 9000}
    root = tmp_path / "manifests"
    _app_tree(root, ports)
    rt.registry = Registry.load(root)
    monkeypatch.setitem(hookctx._LOADERS, rt.registry, HookLoader(rt.registry, root=root))
    rt.docker, rt.restarts, rt.edge, rt.stubs = FakeDocker(), [], edge_stub, cs_ports
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
        monkeypatch.setattr(swap.os, "readlink", lambda p: Path(p).read_text())
    cs = CertStore(rt)

    def apply(ctx, **kw):  # the edge reload: Traefik now serves the version the row references
        row = cs.row()
        if row and row["version"] > 0:
            edge_stub.serve_version(cs, "default", row["version"])

    monkeypatch.setattr(store, "apply_edge", apply)
    monkeypatch.setattr(edge, "apply_edge", apply)
    monkeypatch.setattr(swap, "health_gate", lambda ctx, m, **kw: None)
    rt.docker.add_network(rt.settings.network.name)
    for app_id in consumers:
        add_app(rt, app_id)
        rt.docker.add_container(container_name(app_id, "main"), labels={MANAGED_LABEL: "true"}, networks=[rt.settings.network.name])
        rt.docker.containers[container_name(app_id, "main")].networks[rt.settings.network.name] = {
            "IPAddress": "127.0.0.1"}  # fmt: skip
    real = rt.docker.restart_container

    def restart(name, timeout=30):
        rt.restarts.append(name)
        out = real(name, timeout)
        app_id = name.removeprefix("cs-")
        if app_id in cs_ports and cs.active() is not None:
            cur = swap.current_version(cs, "default")
            if cur is not None:
                cs_ports[app_id].serve_version(cs, "default", cur)
        return out

    rt.docker.restart_container = restart
    real_phase = swap.run_phase

    def phase(jctx, app_id, name, *args, **kw):  # a hook that succeeded made the app load the new files
        res = real_phase(jctx, app_id, name, *args, **kw)
        if res.ok and res.status != "skipped" and app_id in cs_ports:
            cs_ports[app_id].serve_version(cs, "default", args[0].version)
        return res

    monkeypatch.setattr(swap, "run_phase", phase)
    monkeypatch.setattr(swap, "EDGE_WAIT", 1.0)
    monkeypatch.setattr(swap, "APP_WAIT", 1.0)
    monkeypatch.setattr(swap, "PROBE_WAIT", 0.5)
    rt.all_stubs = [edge_stub, *cs_ports.values()]
    return rt


def first_version(rt, names=NAMES):
    """Write v1, point and activate it; every stub serves it. Returns the store."""
    cs = CertStore(rt)
    crt, key = throwaway_bundle(names)
    n = cs.write_version("default", crt, key, names)
    cs.point(Ctx(rt), "default", n)
    cs.activate("default", n)
    for stub in rt.stubs.values():
        stub.serve_version(cs, "default", n)
    return cs


def renewal(rt, names=NAMES) -> tuple[bytes, bytes]:
    """Return a fresh ``(fullchain, key)`` for the next swap."""
    return throwaway_bundle(names)
