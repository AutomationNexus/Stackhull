"""The CLI's local-API client and the verbs that use it."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import serve

from stackhull import cli as cli_pkg
from stackhull.cli import DAEMON_DOWN
from stackhull.cli.client import ApiFailure, DaemonDown, LocalClient
from stackhull.lifecycle import install, redeploy

STAMP = "2026-01-01T00:00:00Z "


def job_doc(job_id=7, status="succeeded", error=None):
    return {"id": job_id, "kind": "app.restart", "app_id": "a", "status": status, "progress": 0,
            "created_at": "x", "started_at": None, "finished_at": None, "actor": "operator",
            "error": error}  # fmt: skip


def data(payload, event_id=None):
    head = [f"id: {event_id}\n".encode()] if event_id is not None else []
    return [*head, f"data: {json.dumps(payload)}\n".encode(), b"\n"]


class Fake:
    """A scripted transport: ``routes[(method, path)]`` is a list of replies, the last one repeats.

    A reply is ``(status, lines)``; ``lines`` may be a callable returning an iterable.
    """

    def __init__(self, routes):
        self.routes, self.calls, self.timeouts = routes, [], []

    def __call__(self, method, path, body, headers, timeout):
        self.calls.append((method, path, dict(headers), body))
        self.timeouts.append((method, path, timeout))
        replies = self.routes[(method, path)]
        status, lines = replies.pop(0) if len(replies) > 1 else replies[0]
        if isinstance(status, BaseException):
            raise status
        return status, lines() if callable(lines) else lines

    def paths(self, method):
        return [p for m, p, *_ in self.calls if m == method]


def jdoc(doc, status=200):
    return status, [json.dumps(doc).encode()]


def run_with(cli, transport, *argv):
    client = LocalClient(8800, "tok", transport=transport)
    return cli_pkg.main(list(argv), runtime_factory=lambda: cli.rt, client_factory=lambda: client)


@pytest.fixture
def world(cli, monkeypatch):
    srv, port = serve()
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: [])
    rt = cli.build(apps={"base": {"port": port}, "web": {"port": port, "requires": ["base"]}})
    configure(rt)
    yield cli
    srv.shutdown()


# -- the real app behind the client -------------------------------------------------------


def test_install_through_the_client_prints_the_gate_once(world, capsys):
    assert world.run("install", "base") == 0
    out = capsys.readouterr().out
    assert out.count("health gate passed") == 1
    assert out.splitlines()[0] == "job 1: app.install base"
    assert STAMP[:4] not in out  # the stored timestamp is not printed


def test_no_wait_prints_only_the_job_id(world, capsys):
    assert world.run("install", "base", "--no-wait") == 0
    assert capsys.readouterr().out.strip() == "1"
    assert world.rt.runner.get(1).kind == "app.install"


def test_a_409_prints_the_servers_message_and_exits_1(world, capsys):
    assert world.run("install", "web") == 1
    assert "web requires: base" in capsys.readouterr().err
    assert world.run("install", "base", "--yes") == 0
    capsys.readouterr()
    assert world.run("install", "web", "--yes") == 0
    capsys.readouterr()
    assert world.run("remove", "base") == 1
    assert capsys.readouterr().err.strip() == "base is required by: web"


def test_an_unknown_app_is_a_usage_error(world, capsys):
    for verb in ("install", "remove", "restart", "status"):
        assert world.run(verb, "nope") == 2
    assert "unknown app 'nope'" in capsys.readouterr().err


def test_setup_and_doctor_never_construct_a_client(cli, capsys):
    cli.build()

    def spy():
        raise AssertionError("a client was constructed")

    for argv in (["setup", "--yes", "--v4-subnet", "nonsense"], ["doctor", "--json"]):
        assert cli_pkg.main(argv, runtime_factory=lambda: cli.rt, client_factory=spy) in (0, 1, 2)
    capsys.readouterr()


# -- the daemon is down -------------------------------------------------------------------


def test_a_refused_connection_exits_1_with_the_hint(cli, capsys):
    def refuse(*a):
        raise ConnectionRefusedError

    cli.build()
    for argv in (["list"], ["status"], ["install", "base"], ["remove", "base"]):
        assert run_with(cli, refuse, *argv) == 1
    err = capsys.readouterr().err
    assert err.splitlines() == [DAEMON_DOWN] * 4
    assert "systemctl start stackhull" in DAEMON_DOWN


def test_a_missing_token_file_is_the_same_hint(cli, capsys):
    def no_token():
        raise DaemonDown

    assert cli_pkg.main(["list"], client_factory=no_token) == 1
    assert capsys.readouterr().err.strip() == DAEMON_DOWN


def test_the_real_transport_reports_a_closed_port_as_daemon_down():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(DaemonDown):
        LocalClient(port, "tok").get("/api/apps")


def test_a_rejected_token_has_its_own_message(cli, capsys):
    body = {"code": "unauthorized", "message": "unauthorized"}
    fake = Fake({("GET", "/api/apps"): [jdoc(body, 401)]})
    assert run_with(cli, fake, "list") == 1
    assert "the local token was rejected" in capsys.readouterr().err


def test_422_is_a_usage_error_and_5xx_prints_the_message(cli, capsys):
    bad = {"code": "validation_error", "message": "request validation failed"}
    down = {"code": "unavailable", "message": "Docker is not reachable"}
    assert run_with(cli, Fake({("GET", "/api/apps"): [jdoc(bad, 422)]}), "list") == 2
    assert run_with(cli, Fake({("GET", "/api/apps"): [jdoc(down, 503)]}), "list") == 1
    assert "Docker is not reachable" in capsys.readouterr().err


# -- following ----------------------------------------------------------------------------

RESTART = ("POST", "/api/apps/a/restart")
DEPS = ("GET", "/api/apps/a/dependents")
NO_DEPS = [jdoc({"app": "a", "required_by": [], "linked_by": [], "confirm_required": False})]
EVENTS = ("GET", "/api/jobs/7/events")


def interrupted_stream():
    yield from data({"type": "log", "line": STAMP + "working"}, 5)
    raise KeyboardInterrupt


def test_ctrl_c_posts_a_cancel_and_exits_1(cli, capsys):
    done = data({"type": "log", "line": STAMP + "stopping"}, 9) + data(
        {"type": "status", "status": "cancelled"})
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, interrupted_stream), (200, done)],
        ("POST", "/api/jobs/7/cancel"): [jdoc(job_doc(status="cancelled"))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status="cancelled"))],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == 1
    io = capsys.readouterr()
    assert fake.paths("POST") == ["/api/apps/a/restart", "/api/jobs/7/cancel"]
    assert fake.calls[4][2]["Last-Event-ID"] == "5"  # the stream resumed after the interrupt
    assert "cancelling" in io.err
    assert "working" in io.out and "job 7 cancelled" in io.out


def test_a_second_ctrl_c_leaves_at_once(cli, capsys):
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, interrupted_stream)],
        ("POST", "/api/jobs/7/cancel"): [jdoc(job_doc(status="running"))],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == 1
    assert "interrupted" in capsys.readouterr().err
    assert fake.paths("POST").count("/api/jobs/7/cancel") == 1


def test_a_dropped_stream_resumes_from_the_last_event_id(cli, capsys):
    first = data({"type": "status", "status": "running"}) + data(
        {"type": "log", "line": STAMP + "one"}, 4)
    rest = data({"type": "log", "line": STAMP + "two"}, 8) + data(
        {"type": "status", "status": "succeeded"})
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, first), (200, rest)],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status="running")), jdoc(job_doc())],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == 0
    out = capsys.readouterr().out.splitlines()
    assert out[:3] == ["job 7: app.restart a", "one", "two"] and out[3] == "job 7 succeeded"
    resumes = [c[2].get("Last-Event-ID") for c in fake.calls if c[1] == EVENTS[1]]
    assert resumes == [None, "4"]


def reset_stream():
    yield from data({"type": "log", "line": STAMP + "one"}, 4)
    raise ConnectionResetError("the service restarted")


def refused():
    raise ConnectionRefusedError


def test_a_reset_stream_resumes_like_a_dropped_one(cli, capsys):
    rest = data({"type": "status", "status": "interrupted"})
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, reset_stream), (200, rest)],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status="running")),
                                 jdoc(job_doc(status="interrupted"))],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == 1
    io = capsys.readouterr()
    assert "internal error" not in io.err and "job 7 interrupted" in io.out
    resumes = [c[2].get("Last-Event-ID") for c in fake.calls if c[1] == EVENTS[1]]
    assert resumes == [None, "4"]


def test_a_reset_stream_with_the_service_gone_prints_the_hint(cli, capsys):
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, reset_stream)],
        ("GET", "/api/jobs/7"): [(200, refused)],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == 1
    assert DAEMON_DOWN in capsys.readouterr().err


@pytest.mark.parametrize(("status", "code"), [("failed", 1), ("cancelled", 1), ("interrupted", 1)])
def test_a_job_that_does_not_succeed_exits_1(cli, capsys, status, code):
    fake = Fake({
        RESTART: [jdoc({"job_id": 7}, 202)],
        DEPS: NO_DEPS,
        EVENTS: [(200, data({"type": "status", "status": status}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status=status, error="boom"))],
    })  # fmt: skip
    assert run_with(cli, fake, "restart", "a") == code
    assert f"job 7 {status}" in capsys.readouterr().out


def test_every_call_carries_the_bearer_token(cli):
    fake = Fake({("GET", "/api/apps"): [jdoc({"apps": []})]})
    run_with(cli, fake, "list")
    assert fake.calls[0][2]["Authorization"] == "Bearer tok"


# -- the real urllib transport ------------------------------------------------------------


def test_http_proxy_is_ignored_and_the_token_goes_to_loopback(monkeypatch):
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["auth"] = self.headers["Authorization"]
            body = b'{"apps": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for var in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(var, "http://127.0.0.1:9")  # nothing listens there
    try:
        assert LocalClient(srv.server_address[1], "tok").get("/api/apps") == {"apps": []}
    finally:
        srv.shutdown()
    assert seen["auth"] == "Bearer tok"


def test_a_failed_call_without_an_error_body_is_still_an_api_failure():
    fake = Fake({("GET", "/api/apps"): [(502, [b"<html>bad gateway</html>"])]})
    with pytest.raises(ApiFailure) as info:
        LocalClient(8800, "tok", transport=fake).get("/api/apps")
    assert info.value.status == 502


def test_call_timeout_keyword_reaches_the_transport_and_defaults_to_ten_seconds():
    fake = Fake({("GET", "/x"): [jdoc({})], ("POST", "/y"): [jdoc({})]})
    client = LocalClient(8800, "tok", transport=fake)
    client.get("/x")
    client.post("/y", {}, timeout=99.0)
    client.get("/x", timeout=5.0)
    assert fake.timeouts == [("GET", "/x", 10.0), ("POST", "/y", 99.0), ("GET", "/x", 5.0)]


# -- the service is slow ------------------------------------------------------------------


def test_a_read_that_outlives_the_client_wait_is_reported_as_a_timeout(cli, capsys):
    import urllib.error

    cli.build()
    for exc in (TimeoutError("timed out"), urllib.error.URLError(TimeoutError("timed out"))):
        fake = Fake({("GET", "/api/dns/plan"): [(exc, [])]})
        assert run_with(cli, fake, "dns", "plan") == 1
        err = capsys.readouterr().err
        assert "did not answer within 10s; it may be busy" in err
        assert "internal error" not in err and DAEMON_DOWN not in err


def test_a_download_that_stops_arriving_is_reported_as_a_timeout(cli, capsys, tmp_path):
    def stalled():
        yield b"half"
        raise TimeoutError("timed out")

    cli.build()
    assert run_with(cli, Fake({("GET", "/api/backups/nightly/export"): [(200, stalled)]}),
                    "backup", "export", "nightly", "--out", str(tmp_path / "set.tar")) == 1
    assert "did not answer within 45s" in capsys.readouterr().err


def test_a_body_that_stops_arriving_is_reported_as_a_timeout(cli, capsys):
    def stalled():
        raise TimeoutError("timed out")
        yield b""

    cli.build()
    assert run_with(cli, Fake({("GET", "/api/apps"): [(200, stalled)]}), "list") == 1
    assert "did not answer within 10s" in capsys.readouterr().err
