"""The health gate (HTTP, TCP and docker probes, fatal states, the pass line)."""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import ProbeDocker, serve, write_app

from stackhull.apps import vpn
from stackhull.apps.manifest import DockerProbe
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle import health, records
from stackhull.lifecycle.health import HealthGateFailed, health_gate, probe_once

NET = "stackhull"


class Gate:
    """A runtime and a ctx stub that collects the log, plus a fake clock."""

    def __init__(self, tmp_path, health_yaml=None, port=1):
        write_app(tmp_path, "web", port=port, health=health_yaml)
        self.app = Registry.load(tmp_path).get("web")
        self.docker = ProbeDocker()
        self.docker.network_create(NET, driver="bridge", enable_ipv6=False, ipam=[], labels={})
        self.rt = SimpleNamespace(docker=self.docker, settings=Settings(network={"name": NET}))
        self.lines: list[str] = []
        self.ctx = SimpleNamespace(runtime=self.rt, log=self.lines.append)
        self.now = 0.0

    def add(self, name="cs-web", **kw):
        self.docker.add_container(name, project="cs-web", networks=[NET], **kw)

    def sleep(self, s):
        self.now += s

    def run(self, timeout=None):
        health_gate(self.ctx, self.app, timeout=timeout, clock=lambda: self.now, sleep=self.sleep)


def with_fake_sidecars(app, **fakes):
    """A copy of ``app`` carrying fake sidecars; the loaded manifest itself is never written.

    ``Registry.load`` hands out the same ``AppManifest`` for the same app.yml text for the whole session (the
    session-scoped parse cache in tests/conftest.py), and ``frozen`` stops field assignment but not a write into the
    ``sidecars`` dict. An in-place fake there would poison every later load of that text in this process: a test that
    shares the app.yml text then fails building the registry (``AttributeError: 'SimpleNamespace' object has no
    attribute 'cap_add'``).
    """
    return app.model_copy(update={"sidecars": {**app.sidecars, **fakes}})


@pytest.fixture
def web(tmp_path):
    server, port = serve()
    yield Gate(tmp_path, port=port), server
    server.shutdown()


def test_http_pass_logs_the_probe_line_and_the_pass_line_once(web):
    gate, _ = web
    gate.add()
    gate.run()
    assert gate.lines[-1] == health.PASS_LINE
    assert sum(health.PASS_LINE in line for line in gate.lines) == 1
    assert any(line.startswith("health probe http://127.0.0.1:") for line in gate.lines)
    assert gate.lines[-2].endswith("-> 200 after 0s")


def test_failure_never_logs_the_pass_line_and_dumps_the_container_log(web):
    gate, server = web
    server.status = 503
    gate.add()
    gate.docker.add_log_lines("cs-web", ["boom 1", "boom 2"])
    with pytest.raises(HealthGateFailed, match="-> 503"):
        gate.run(timeout=25)
    text = "\n".join(gate.lines)
    assert health.PASS_LINE not in text
    assert "health gate failed:" in text
    assert "--- last 200 log lines of cs-web ---" in text
    assert text.index("boom 1") < text.index("boom 2")
    assert any(line.startswith("waiting for web:") for line in gate.lines)  # progress notes


def test_a_redirect_is_a_status_not_followed(web):
    gate, server = web
    server.status = 302
    gate.add()
    with pytest.raises(HealthGateFailed, match="-> 302"):
        gate.run(timeout=3)


def host_server(allowed: str):
    """A server that only answers 200 to ``allowed`` as the Host header, like Homepage's healthcheck."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hosts.append(self.headers.get("Host"))
            status = 200 if self.headers.get("Host") == allowed else 400
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.hosts = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_the_manifest_host_header_is_what_the_probe_sends(tmp_path):
    server, port = host_server("homepage:3000")
    try:
        spec = f"{{ http: {{ container: main, port: {port}, path: /api/healthcheck, host: homepage:3000 }} }}"
        gate = Gate(tmp_path, spec)
        gate.add()
        gate.run()
        assert gate.lines[-1] == health.PASS_LINE
        assert server.hosts == ["homepage:3000"]  # never the bridge address
    finally:
        server.shutdown()


def test_a_probe_without_a_host_header_uses_the_address_and_the_apps_check_refuses_it(tmp_path):
    server, port = host_server("homepage:3000")
    try:
        spec = f"{{ http: {{ container: main, port: {port}, path: /api/healthcheck }}, timeout: 3 }}"
        gate = Gate(tmp_path, spec)
        gate.add()
        with pytest.raises(HealthGateFailed, match="-> 400"):
            gate.run()
    finally:
        server.shutdown()


def test_expect_accepts_a_status_class(tmp_path):
    server, port = serve(status=204)
    try:
        spec = f"{{ http: {{ container: main, port: {port}, path: /, expect: [2xx] }} }}"
        gate = Gate(tmp_path, spec)
        gate.add()
        gate.run()
        assert gate.lines[-1] == health.PASS_LINE
    finally:
        server.shutdown()


def test_expect_list_with_3xx_passes_a_302_without_following(tmp_path):
    server, port = serve(status=302)
    try:
        gate = Gate(tmp_path, f"{{ http: {{ container: main, port: {port}, path: /, expect: [200, 3xx] }} }}")
        gate.add()
        gate.run()
        assert "-> 302" in chr(10).join(gate.lines)
    finally:
        server.shutdown()


def test_unhealthy_keeps_polling_until_the_timeout(tmp_path):
    gate = Gate(tmp_path, "{ docker: { container: main }, timeout: 6 }")
    gate.add()
    gate.docker.set_health("cs-web", "unhealthy")
    with pytest.raises(HealthGateFailed, match="docker health unhealthy"):
        gate.run()
    assert gate.now >= 6


def test_the_gate_waits_until_the_probe_passes(web):
    gate, server = web
    server.status = 500
    gate.add()
    real = gate.sleep

    def flip(s):
        real(s)
        if gate.now >= 4:
            server.status = 200

    gate.sleep = flip
    gate.run(timeout=30)
    assert gate.lines[-1] == health.PASS_LINE
    assert gate.now >= 4


def test_tcp_probe(tmp_path):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    port = sock.getsockname()[1]
    try:
        gate = Gate(tmp_path, f"{{ tcp: {{ container: main, port: {port} }} }}")
        gate.add()
        gate.run()
        assert f"tcp://127.0.0.1:{port} -> connected" in "\n".join(gate.lines)
    finally:
        sock.close()
    with pytest.raises(HealthGateFailed, match="ConnectionRefused|OSError|timed out|Error"):
        gate.run(timeout=3)


def test_an_http_readiness_probe_must_pass_next_to_an_open_socket(tmp_path):
    """An open port is not health: the readiness path fails the gate when the database behind it is not ready."""
    server, port = serve()
    try:
        health_yaml = (f"{{ tcp: {{ container: main, port: {port} }}, "
                       f"http: {{ container: main, port: {port}, path: /api/health/ready, expect: [200] }}, "
                       "timeout: 3 }")
        gate = Gate(tmp_path, health_yaml)
        gate.add()
        gate.run()
        lines = "\n".join(gate.lines)
        assert "-> connected" in lines and "/api/health/ready -> 200" in lines
        server.status = 503  # the socket still accepts; the readiness path is what a corrupt database breaks
        with pytest.raises(HealthGateFailed, match="/api/health/ready -> 503"):
            gate.run(timeout=2)
    finally:
        server.shutdown()


def test_a_failed_probe_names_its_scheme_and_address(tmp_path):
    """A tcp success beside an http failure says which check failed and where (tcp:// vs http://)."""
    server, port = serve()
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()  # a fresh ephemeral port nothing listens on
    try:
        health_yaml = (f"{{ tcp: {{ container: main, port: {port} }}, "
                       f"http: {{ container: main, port: {closed}, path: /api/health/ready }}, timeout: 3 }}")
        gate = Gate(tmp_path, health_yaml=health_yaml)
        gate.add()
        result = probe_once(gate.app, gate.rt)
        assert not result.ok and result.detail.startswith(f"http://127.0.0.1:{closed}/api/health/ready:")
    finally:
        server.shutdown()


def test_maintainerr_readiness_probe_is_declared():
    """The install gate probes the port and the readiness path, not the port alone."""
    from pathlib import Path

    from stackhull.apps.manifest import load_manifest

    bundled = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
    m = load_manifest(bundled / "maintainerr" / "app.yml")
    assert m.health.tcp is not None and m.health.tcp.port == 6246
    assert m.health.http is not None and m.health.http.path == "/api/health/ready"
    assert m.health.http.expect == (200,) and [type(p).__name__ for p in m.health.probes()] == ["TcpProbe", "HttpProbe"]


def readiness_server(ready_path: str):
    """A server that answers 503 on ``ready_path`` until ``server.ready`` is set, and 404 on any other path."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.paths.append(self.path)
            status = (200 if self.server.ready else 503) if self.path == ready_path else 404
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.ready, server.paths = False, []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_trawl_is_healthy_only_once_a_browser_is_warm(tmp_path):
    """An open port is not health: trawl answers 503 on /health until its browser pool is warm."""
    from pathlib import Path

    from stackhull.apps.manifest import load_manifest

    bundled = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
    probe = load_manifest(bundled / "trawl" / "app.yml").health
    assert probe.tcp is None and probe.http is not None
    assert (probe.http.port, probe.http.path, probe.http.expect) == (8191, "/health", (200,))
    server, port = readiness_server(probe.http.path)
    try:
        spec = f"{{ http: {{ container: main, port: {port}, path: {probe.http.path}, expect: [200] }}, timeout: 30 }}"
        gate = Gate(tmp_path, spec)
        gate.add()
        with pytest.raises(HealthGateFailed, match="/health -> 503"):
            gate.run(timeout=3)  # the API listens, no browser yet
        real = gate.sleep

        def warm_up(s):
            real(s)
            if gate.now >= 4:
                server.ready = True

        gate.sleep = warm_up
        gate.run(timeout=30)
        assert gate.lines[-1] == health.PASS_LINE and gate.now >= 4
        assert set(server.paths) == {"/health"}
    finally:
        server.shutdown()


def test_docker_probe_waits_for_healthy(tmp_path):
    gate = Gate(tmp_path, "{ docker: { container: main } }")
    gate.add()
    gate.docker.set_health("cs-web", "starting")
    real = gate.sleep

    def heal(s):
        real(s)
        gate.docker.set_health("cs-web", "healthy")

    gate.sleep = heal
    gate.run(timeout=30)
    assert gate.lines[-1] == health.PASS_LINE


def test_docker_probe_without_a_healthcheck_fails_at_once(tmp_path):
    gate = Gate(tmp_path, "{ docker: { container: main } }")
    gate.add()
    with pytest.raises(HealthGateFailed, match="image has no HEALTHCHECK"):
        gate.run(timeout=60)
    assert gate.now == 0  # fatal: no polling


@pytest.mark.parametrize("status", ["exited", "dead"])
def test_a_dead_container_fails_at_once(web, status):
    gate, _ = web
    gate.add(status=status)
    with pytest.raises(HealthGateFailed, match=f"is {status}"):
        gate.run(timeout=60)
    assert gate.now == 0


def test_a_missing_container_fails_at_once(web):
    gate, _ = web
    with pytest.raises(HealthGateFailed, match="does not exist"):
        gate.run(timeout=60)
    assert "(no logs: DockerError)" in "\n".join(gate.lines)


def test_a_created_container_is_started_before_the_gate_waits(web):
    """A racing recreate can leave a container 'created' (Docker 29 compose, gate 2026-12-07): ``up`` promises it runs."""
    gate, _ = web
    gate.add(status="created", labels={"io.stackhull.managed": "true"})
    gate.run()
    assert gate.lines[-1] == health.PASS_LINE
    assert gate.docker._need("cs-web").status == "running"


def test_a_restart_loop_fails(web):
    gate, _ = web
    gate.add()
    assert probe_once(gate.app, gate.rt).ok  # records the baseline
    gate.docker.restart_counts["cs-web"] = 3
    result = probe_once(gate.app, gate.rt, {"cs-web": 0})
    assert not result.ok and result.fatal
    assert "restarting in a loop" in result.detail


def test_no_address_on_the_shared_network_is_reported(web):
    gate, _ = web
    gate.docker.ip = None
    gate.add()
    with pytest.raises(HealthGateFailed, match="no address this host can reach"):
        gate.run(timeout=3)


def test_every_project_container_must_be_running(web):
    gate, _ = web
    gate.add()
    gate.add("cs-web-redis", status="exited")
    result = probe_once(gate.app, gate.rt)
    assert not result.ok
    assert result.detail == "container cs-web-redis is exited"


def test_a_sidecar_probe_failure_names_the_sidecar(web):
    gate, _ = web
    gate.add()
    gate.add("cs-web-redis")
    gate.app = with_fake_sidecars(gate.app, redis=SimpleNamespace(
        health=SimpleNamespace(probe=lambda: DockerProbe(container="redis"),
                               probes=lambda: (DockerProbe(container="redis"),))
    ))  # the real field comes later
    result = probe_once(gate.app, gate.rt)
    assert not result.ok and result.detail.startswith("sidecar redis:")


def test_the_pass_line_is_in_exactly_one_source_line():
    src = Path(health.__file__).parents[1]
    hits = [
        (p.name, n)
        for p in src.rglob("*.py")
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
        if "health gate passed" in line
    ]
    assert hits == [("health.py", hits[0][1])]


def test_a_nonessential_sidecar_that_is_down_does_not_fail_the_app(web):
    # the exporter crash-looping on a key it refuses costs its metrics, never the app
    gate, _ = web
    gate.add()
    gate.add("cs-web-exporter", status="restarting")
    gate.app = with_fake_sidecars(gate.app, exporter=SimpleNamespace(
        health=SimpleNamespace(probe=lambda: DockerProbe(container="exporter"),
                               probes=lambda: (DockerProbe(container="exporter"),)), essential=False
    ))  # its own probe is not judged either (qBittorrent's exporter has one)
    assert probe_once(gate.app, gate.rt).ok
    gate.add("cs-web-redis", status="exited")  # an essential one still fails it
    result = probe_once(gate.app, gate.rt)
    assert not result.ok and result.detail == "container cs-web-redis is exited"


def test_a_fake_sidecar_is_a_copy_and_never_poisons_the_session_parse_cache(tmp_path):
    """The session parse cache serves one ``AppManifest`` per app.yml text; faking a sidecar must copy it.

    An in-place write into ``sidecars`` leaks into every later test that loads the same text: that test failed with
    ``AttributeError: 'SimpleNamespace' object has no attribute 'cap_add'`` while building its registry.
    """
    gate = Gate(tmp_path, port=4444)
    faked = with_fake_sidecars(gate.app, redis=SimpleNamespace(health=None))
    assert set(faked.sidecars) == {"redis"}
    assert gate.app.sidecars == {}  # the loaded manifest is untouched ...
    assert Registry.load(tmp_path).get("web").sidecars == {}  # ... and so is every later load of the same text


def test_http_get_sends_the_host_header_it_is_given(tmp_path):
    """The login check reaches Paperless with the Host it allows, not the bridge address."""
    server, port = host_server("localhost:8000")
    try:
        gate = Gate(tmp_path, port=port)
        gate.add()
        got = health.http_get(gate.rt, "cs-web", port, "/", host="localhost:8000")
        assert got is not None and got[0] == 200
        assert server.hosts == ["localhost:8000"]
        assert health.http_get(gate.rt, "cs-web", port, "/")[0] == 400  # the address alone is refused
    finally:
        server.shutdown()


# --- an app pending its shared-VPN join is judged in the tunnel it is actually in -------------------------------


def pending_joiner(life):
    """A stored shared-VPN member that never joined: it runs in its old per-app tunnel, which is healthy."""
    rt = life.build(a={"port": 1, "health": "{ docker: { container: main } }"})
    records.upsert_app(rt.db, "a", options={"vpn": {"enabled": True}}, exposure="lan", auth_mode="none")
    rt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun",
                            labels={"io.stackhull.managed": "true"})
    rt.docker.set_health("cs-a-gluetun", "healthy")
    rt.docker.add_container("cs-a", project="cs-a", service="a", labels={"io.stackhull.managed": "true"},
                            inspect_extra={"HostConfig": {"NetworkMode": "container:cs-a-gluetun"}})
    rt.docker.set_health("cs-a", "healthy")
    return rt


def test_a_pending_joiner_is_probed_without_a_shared_tunnel(life):
    rt = pending_joiner(life)
    assert health.pending_join(rt, "a") and health.on_old_gluetun(rt, "a")
    result = probe_once(rt.registry.get("a"), rt)
    assert result.ok, result.detail  # the old code probed a shared tunnel that does not exist yet


def test_an_unhealthy_shared_tunnel_does_not_fail_a_pending_joiner(life):
    rt = pending_joiner(life)
    rt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE)
    rt.docker.set_health(vpn.SHARED_CONTAINER, "unhealthy")
    result = probe_once(rt.registry.get("a"), rt)
    assert result.ok, result.detail  # the app is not on that tunnel yet


def test_a_pending_joiner_on_an_unhealthy_old_tunnel_still_fails(life):
    rt = pending_joiner(life)
    rt.docker.set_health("cs-a-gluetun", "unhealthy")
    result = probe_once(rt.registry.get("a"), rt)
    assert not result.ok and "cs-a-gluetun" in result.detail  # the project probe judges its own tunnel
