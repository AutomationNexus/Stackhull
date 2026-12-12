"""The secrets and docker accessors fail closed."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _hook_helpers import fake_store, make_ctx

from stackhull.apps.manifest import SecretSpec
from stackhull.core.secrets import SecretNotFound
from stackhull.docker.controller import MANAGED_LABEL, RestartNotObserved
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle.hookctx import DryRunResponse, Docker, Files, Http, Secrets, _bridge
from stackhull.lifecycle.hooks import HookRevoked, ScopeError

SPECS = {"api_key": SecretSpec(name="api_key", kind="api_key", harvest="preseed")}


def secrets(ctx, store, *, linked=(), pfx=None, pending=None):
    ctx.secrets = Secrets(ctx, store, SPECS, lambda c, p: (c, p) in linked, pfx, pending)
    return ctx.secrets


def test_secrets_limited_to_own_and_linked():
    ctx, spy = make_ctx()
    store = fake_store(**{"hookdemo.api_key": "own-1", "prov.api_key": "prov-1", "other.api_key": "x-1"})
    s = secrets(ctx, store, linked={("hookdemo", "prov")})
    assert s.get("api_key").reveal() == "own-1"
    assert s.get("api_key", app="prov").reveal() == "prov-1"
    with pytest.raises(ScopeError):
        s.get("api_key", app="other")
    assert [a for a, _ in spy.rows] == ["hook.scope_violation"]
    with pytest.raises(ScopeError):
        s.put("undeclared", "v")
    assert store.sets == []
    with pytest.raises(SecretNotFound):
        s.get("missing")


def test_put_stores_declared_and_skips_equal_values():
    ctx, _ = make_ctx()
    store = fake_store(**{"hookdemo.api_key": "same"})
    s = secrets(ctx, store)
    assert s.put("api_key", "same") is False
    assert s.put("api_key", "new") is True
    assert store.sets == [
        ("hookdemo.api_key", {"kind": "api_key", "owner_app": "hookdemo", "source": "harvested", "in_use": True})
    ]
    assert store.marks == [("hookdemo.api_key", True)]  # the unchanged read-back confirms it


def test_pfx_passphrase_only_when_named():
    store = fake_store(**{"pfx.pass": "p-1", "hookdemo.api_key": "own-1"})
    ctx, _ = make_ctx()
    assert secrets(ctx, store, pfx="pfx.pass").get("pfx.pass").reveal() == "p-1"
    ctx, _ = make_ctx()
    with pytest.raises(SecretNotFound):  # without pfx the name resolves under the app's own prefix
        secrets(ctx, store).get("pfx.pass")


def test_rotate_stage_returns_the_pending_value_and_refuses_put():
    ctx, _ = make_ctx(stage="rotate")
    store = fake_store(**{"hookdemo.api_key": "old-1"})
    s = secrets(ctx, store, pending=("api_key", "new-1"))
    assert s.get("api_key").reveal() == "new-1"
    with pytest.raises(ScopeError, match="rotated"):
        s.put("api_key", "other")


def test_an_empty_secret_value_does_not_garble_scrubbed_text():
    ctx, spy = make_ctx()
    s = secrets(ctx, fake_store(**{"hookdemo.api_key": ""}))
    s.get("api_key")
    ctx.progress("plain line")
    assert spy.lines == ["plain line"]


def test_put_is_refused_in_adopt_mode():
    ctx, _ = make_ctx(mode="adopt")
    s = secrets(ctx, fake_store())
    with pytest.raises(ScopeError, match="adopt"):
        s.put("api_key", "v")


def test_scrub_hides_handed_out_values():
    ctx, spy = make_ctx()
    s = secrets(ctx, fake_store(**{"hookdemo.api_key": "hunter2xyz"}))
    s.get("api_key")
    assert ctx.scrub("token=hunter2xyz") == "token=<redacted>"
    ctx.audit("hook.x", {"a": ["hunter2xyz"]})
    assert spy.rows[-1] == ("hook.x", {"a": ["<redacted>"]})
    ctx.progress("v=hunter2xyz")
    assert spy.lines == ["v=<redacted>"]


@pytest.fixture
def daemon():
    d = FakeDocker()
    d.add_container("cs-hookdemo", project="cs-hookdemo", service="main", labels={MANAGED_LABEL: "true"})
    d.add_container("cs-hookdemo-side", project="cs-hookdemo", service="side", labels={MANAGED_LABEL: "true"})
    d.add_container("cs-other", project="cs-other", service="main", labels={MANAGED_LABEL: "true"})
    return d


def docker(ctx, daemon):
    ctx.docker = Docker(ctx, daemon)
    return ctx.docker


def test_containers_limited_to_own(daemon):
    ctx, spy = make_ctx()
    d = docker(ctx, daemon)
    assert d.containers() == ["cs-hookdemo", "cs-hookdemo-side"]
    assert d.inspect("cs-hookdemo") is not None
    with pytest.raises(ScopeError):
        d.inspect("cs-other")
    with pytest.raises(ScopeError):
        d.stop("cs-other")
    assert spy.rows[-1][0] == "hook.scope_violation"


def test_restart_moves_started_at_and_tracks_cycled(daemon):
    ctx, _ = make_ctx()
    ctx.arm(30)
    d = docker(ctx, daemon)
    result = d.restart()
    assert result is not None and d.cycled is True


def test_restart_not_observed_propagates(daemon):
    ctx, _ = make_ctx()
    ctx.arm(30)
    daemon.freeze_restart("cs-hookdemo")
    with pytest.raises(RestartNotObserved):
        docker(ctx, daemon).restart()


def test_stop_then_start_counts_as_cycled(daemon):
    ctx, _ = make_ctx()
    d = docker(ctx, daemon)
    d.start("cs-hookdemo")
    assert d.cycled is False
    d.stop("cs-hookdemo")
    d.start("cs-hookdemo")
    assert d.cycled is True


@pytest.mark.parametrize("mode", ["adopt", "check"])
def test_docker_writes_are_refused_in_read_only_modes(daemon, mode):
    ctx, _ = make_ctx(mode=mode)
    d = docker(ctx, daemon)
    assert d.containers()
    for call in (lambda: d.stop("cs-hookdemo"), lambda: d.start("cs-hookdemo"), d.restart):
        with pytest.raises(ScopeError, match=mode):
            call()


def test_accessors_raise_after_revocation(daemon):
    ctx, _ = make_ctx()
    d = docker(ctx, daemon)
    ctx.revoke()
    with pytest.raises(HookRevoked):
        d.containers()
    with pytest.raises(HookRevoked):
        ctx.activity.log("x")


def test_activity_log_writes_a_hook_row():
    ctx, spy = make_ctx()
    ctx.activity.log("done", {"n": 1})
    assert spy.rows == [("hook.done", {"n": 1})]


# -- ctx.http


class Wire:
    """A transport that records requests and answers 200 with a Set-Cookie."""

    def __init__(self):
        self.sent = []

    def __call__(self, method, url, headers, body, timeout):
        self.sent.append((method, url, dict(headers), body, timeout))
        return 200, [("Set-Cookie", "SID=abc; HttpOnly"), ("Content-Type", "text/plain")], b'{"ok": true}'


def http(ctx, wire=None, base="http://172.20.0.5:8080", **kw):
    wire = wire or Wire()
    ctx.http = Http(ctx, lambda: base, transport=wire, **kw)
    return ctx.http, wire


def test_http_targets_the_main_containers_bridge_address(daemon):
    daemon.add_network("cs", subnets=["172.20.0.0/24"])
    daemon.add_container("cs-web", project="cs-web", service="main", networks=["cs"],
                         labels={MANAGED_LABEL: "true"})  # fmt: skip
    rt = SimpleNamespace(docker=daemon, settings=SimpleNamespace(network=SimpleNamespace(name="cs")))
    ip = daemon.inspect_container("cs-web")["NetworkSettings"]["Networks"]["cs"]["IPAddress"]
    assert _bridge(rt, "web", 8080)() == f"http://{ip}:8080"
    with pytest.raises(LookupError):
        _bridge(rt, "nope", 8080)()
    with pytest.raises(LookupError):
        _bridge(rt, "web", None)()


def test_http_counts_only_mutating_requests_and_keeps_cookies():
    ctx, _ = make_ctx()
    h, wire = http(ctx)
    h.headers["X-Api-Key"] = "k"
    assert h.get("/api/v2/app/version").json() == {"ok": True}
    assert h.writes == 0
    h.post("/api/v2/auth/login", data="u=a", auth=True)  # a login changes no app state
    assert h.writes == 0
    h.post("/api/v2/app/setPreferences", json={"a": 1})
    assert h.writes == 1 and ctx.writes == 1
    method, url, headers, body, _ = wire.sent[-1]
    assert (method, url) == ("POST", "http://172.20.0.5:8080/api/v2/app/setPreferences")
    assert headers["Cookie"] == "SID=abc" and headers["X-Api-Key"] == "k"
    assert headers["Content-Type"] == "application/json" and body == b'{"a": 1}'


def test_http_dry_run_records_without_sending():
    ctx, _ = make_ctx()
    ctx.dry_run = True
    h, wire = http(ctx)
    res = h.post("/x", data=b"body")
    assert isinstance(res, DryRunResponse) and res.body == b"body"
    assert h.recorded == [("POST", "/x", b"body")] and wire.sent == [] and h.writes == 1
    h.get("/y")
    assert len(wire.sent) == 1


@pytest.mark.parametrize("path", ["http://evil.example/x", "//evil.example/x", "x", "/a\\b", "/a\0b"])
def test_http_takes_paths_not_urls(path):
    ctx, spy = make_ctx()
    h, wire = http(ctx)
    with pytest.raises(ScopeError):
        h.get(path)
    assert wire.sent == [] and spy.rows[-1][0] == "hook.scope_violation"


@pytest.mark.parametrize("mode", ["check", "adopt"])
def test_http_mutation_is_refused_in_read_only_modes(mode):
    ctx, _ = make_ctx(mode=mode)
    h, wire = http(ctx)
    with pytest.raises(ScopeError):
        h.post("/x", data=b"1")
    with pytest.raises(ScopeError):
        h.request("DELETE", "/x")
    h.get("/ok")
    h.post("/login", data=b"u", auth=True)  # an auth request is allowed
    assert [s[0] for s in wire.sent] == ["GET", "POST"] and h.writes == 0


def test_the_provider_client_is_get_only():
    ctx, _ = make_ctx()
    h, wire = http(ctx, get_only=True)
    h.get("/ok")
    with pytest.raises(ScopeError):
        h.post("/x", auth=True)
    assert len(wire.sent) == 1


def test_http_is_revoked_with_the_context():
    ctx, _ = make_ctx()
    h, _ = http(ctx)
    ctx.revoke()
    with pytest.raises(HookRevoked):
        h.get("/x")


def test_the_real_transport_talks_to_a_local_stub_and_never_follows_redirects():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/never")
                self.send_header("Content-Length", "0")
            else:
                self.send_response(200)
                self.send_header("Content-Length", "2")
            self.end_headers()
            if self.path != "/redir":
                self.wfile.write(b"hi")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ctx, _ = make_ctx()
        ctx.arm(30)
        h = Http(ctx, lambda: f"http://127.0.0.1:{srv.server_address[1]}")
        assert h.get("/ok").text == "hi"
        r = h.get("/redir")
        assert r.status == 302 and r.headers["location"].endswith("/never")
    finally:
        srv.shutdown()
        srv.server_close()


# -- modes and sqlite on the config root


def test_check_mode_refuses_writes_but_allows_reads_and_queries(tmp_path):
    import sqlite3

    ctx, _ = make_ctx(mode="check")
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    sqlite3.connect(cfg / "a.db").close()
    (cfg / "r.txt").write_bytes(b"1")
    ctx.files = Files(ctx, {"stack": tmp_path / "s", "config": cfg}, {}, {}, 1, 1)
    ctx.docker = Docker(ctx, FakeDocker())
    assert ctx.files.read("config", "r.txt") == b"1"
    assert ctx.files.sqlite_query("config", "a.db", "SELECT 1") == [(1,)]
    with pytest.raises(ScopeError):
        ctx.files.write("config", "r.txt", b"2")
    for call in (ctx.docker.stop, ctx.docker.restart):
        with pytest.raises(ScopeError):
            call("cs-hookdemo")
