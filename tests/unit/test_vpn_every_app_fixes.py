"""Review fixes: what follows a moved port, and the refusals the first pass missed."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve
from test_render_vpn import BUNDLED, WG

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import edge, records, redeploy, shared_vpn
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.links import reconcile as links

TUNNEL = {k: v for k, v in WG.items() if k != "enabled"}


def manifest(app_id):
    return load_manifest(BUNDLED / app_id / "app.yml")


class Runner:
    accepting = True

    def __init__(self):
        self.jobs = []

    def submit(self, kind, params, **kw):
        self.jobs.append((kind, params))
        return len(self.jobs)


@pytest.fixture
def queued(monkeypatch):
    """Record what ``follow_moves`` queues: the edge apply and each links sync."""
    out = []
    monkeypatch.setattr(edge, "trigger_apply", lambda rt: out.append(("edge.apply", {})))
    monkeypatch.setattr(links, "request_sync", lambda rt, scope, **kw: out.append(("links.sync", scope)))
    return out


@pytest.fixture
def port():
    srv, number = serve()
    yield number
    srv.shutdown()


def installed(life, port):
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    rt.runner = Runner()
    return rt


def on_tunnel(db, ids):
    records.upsert_app(db, "vpn", options={"vpn": TUNNEL, "members": list(ids)}, exposure="internal",
                       auth_mode="none")  # fmt: skip


# --- 1, 2: the route and the links follow a join or a leave ---------------------------------------


def test_a_join_and_a_leave_queue_the_edge_and_the_links_of_the_app_that_moved(life, queued):
    base = life.build(a={"port": 1})
    rt = SimpleNamespace(db=base.db, runner=Runner(), settings=base.settings,
                         registry=SimpleNamespace(get=manifest))  # fmt: skip
    ctx = StubCtx(rt)
    on_tunnel(rt.db, ["qbittorrent"])
    seen = shared_vpn.ports_seen(rt, ["vaultwarden", "qbittorrent"])
    on_tunnel(rt.db, ["qbittorrent", "vaultwarden"])  # vaultwarden joins: 80 -> 8090
    assert shared_vpn.follow_moves(ctx, seen) == ["vaultwarden"]  # qbittorrent has no vpn_shared: unmoved
    assert queued == [("edge.apply", {}), ("links.sync", {"app": "vaultwarden"})]
    queued.clear()
    seen = shared_vpn.ports_seen(rt, ["vaultwarden", "flaresolverr"])
    on_tunnel(rt.db, ["qbittorrent", "flaresolverr"])  # vaultwarden leaves, flaresolverr joins (8191 -> 8195)
    assert shared_vpn.follow_moves(ctx, seen) == ["vaultwarden", "flaresolverr"]
    assert queued == [("edge.apply", {}), ("links.sync", {"app": "vaultwarden"}),
                      ("links.sync", {"app": "flaresolverr"})]  # fmt: skip
    queued.clear()
    assert shared_vpn.follow_moves(ctx, shared_vpn.ports_seen(rt, ["flaresolverr"])) == [] and queued == []


def test_without_job_workers_only_the_edge_trigger_runs_and_it_never_raises(life, monkeypatch):
    base = life.build(a={"port": 1})
    rt = SimpleNamespace(db=base.db, runner=None, settings=base.settings, registry=SimpleNamespace(get=manifest))
    ctx = StubCtx(rt)
    seen = shared_vpn.ports_seen(rt, ["vaultwarden"])
    on_tunnel(rt.db, ["vaultwarden"])
    monkeypatch.setattr(edge, "trigger_apply", lambda rt: (_ for _ in ()).throw(RuntimeError("queue gone")))
    assert shared_vpn.follow_moves(ctx, seen) == ["vaultwarden"]
    assert "could not be queued" in ctx.text


def test_a_redeploy_that_moves_the_membership_queues_the_edge_and_links(life, monkeypatch, queued, port):
    rt = installed(life, port)
    moved = {"a": (1,)}
    monkeypatch.setattr(shared_vpn, "_seen", lambda rt, app_id: moved.get(app_id))

    def join(c, app_id, **kw):
        moved["a"] = (2,)  # the recorded member list now puts a on its alternate ports
        return shared_vpn.Change(app_id, [], [])

    monkeypatch.setattr(shared_vpn, "reconcile", join)
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    redeploy_app(StubCtx(rt), "a")
    assert queued == [("edge.apply", {}), ("links.sync", {"app": "a"})]


def test_a_redeploy_whose_cascade_fails_still_queues_the_edge(life, monkeypatch, queued, port):
    rt = installed(life, port)
    moved = {"a": (1,)}
    monkeypatch.setattr(shared_vpn, "_seen", lambda rt, app_id: moved.get(app_id))

    def join(c, app_id, **kw):
        moved["a"] = (2,)
        return shared_vpn.Change(app_id, ["b"], ["b"])

    def fail(c, change):
        raise redeploy.LifecycleError("after the shared VPN was recreated: b: boom")

    monkeypatch.setattr(shared_vpn, "reconcile", join)
    monkeypatch.setattr(shared_vpn, "cascade", fail)
    with pytest.raises(redeploy.LifecycleError):
        redeploy_app(StubCtx(rt), "a")
    assert ("edge.apply", {}) in queued


def test_a_shared_vpn_redeploy_queues_the_edge_for_a_member_that_moved(life, monkeypatch, queued):
    rt = life.build(a={"port": 1})
    rt.runner = Runner()
    moved = {"a": (1,)}
    monkeypatch.setattr(shared_vpn, "_seen", lambda rt, app_id: moved.get(app_id))
    monkeypatch.setattr(shared_vpn, "members", lambda rt: ["a"])

    def recreate(c, app_id, **kw):
        moved["a"] = (2,)
        return shared_vpn.Change(None, ["a"], ["a"])

    monkeypatch.setattr(shared_vpn, "reconcile", recreate)
    monkeypatch.setattr(shared_vpn, "cascade", lambda c, change: None)
    shared_vpn._redeploy_job(StubCtx(rt), {})
    assert queued == [("edge.apply", {}), ("links.sync", {"app": "a"})]


# --- 3: portainer's undeclared Edge tunnel port 8000 -------------------------------------------------


def test_portainer_declares_its_tunnel_and_https_ports_so_gluetuns_listeners_move():
    from test_vpn_every_app import render, services, tunnel, member

    from stackhull.apps import vpn

    m = manifest("portainer")
    assert {8000, 9443} <= vpn.main_ports(m) and vpn.moves_listeners(vpn.main_ports(m))
    assert vpn.problems(m, {"enabled": True}, False) == []
    g = tunnel(member("prowlarr"), member("portainer"))["services"][vpn.SHARED_SERVICE]["environment"]
    assert {k: g[k] for k in vpn.MOVED_LISTENERS} == vpn.MOVED_LISTENERS
    plain = services(render("portainer", {"enabled": False}, exposure="domain"))["portainer"]
    assert "8000" not in str(plain.get("ports", "")) and "listens" not in plain  # never rendered or published


# --- 4: chrome and firefox share Selkies' ports and X display :1 (firefox moves) ---------------------


def test_both_browsers_count_their_selkies_ports_and_firefox_moves_them_on_the_shared_vpn():
    from stackhull.apps import vpn

    ff, chrome = manifest("firefox"), manifest("chrome")
    assert chrome.vpn_shared is None and ff.vpn_shared is not None
    assert vpn.main_ports(ff) == {3000, 3001}
    # chrome's pinned release also keeps nginx's loopback-only /api proxy open in its namespace
    assert vpn.main_ports(chrome) == {3000, 3001, 8082}
    assert vpn.main_ports(ff, shared=True) == {3010, 3011}
    assert vpn.clashes(ff, {"chrome": vpn.main_ports(chrome, shared=True)}) == []


def test_each_browser_counts_only_the_ports_its_pinned_release_opens():
    from test_vpn_every_app import render, services

    from stackhull.apps import vpn

    ff, chrome = manifest("firefox"), manifest("chrome")
    # firefox's pin uses the single-port base: Selkies starts with --port (CUSTOM_PORT) and --https-port only.
    # chrome's pin ships the nginx proxy that answers /api on 127.0.0.1:8082, so its namespace holds it too
    assert tuple(chrome.containers.main.listens) == (3000, 8082)
    assert tuple(ff.containers.main.listens) == (3000,)
    assert "ports" not in services(render("chrome", {"enabled": False}, exposure="domain"))["chrome"]
    assert dict(ff.vpn_shared.ports) == {3000: 3010, 3001: 3011}
    assert set(ff.vpn_shared.env) == {"CUSTOM_PORT", "CUSTOM_HTTPS_PORT"}
    assert vpn.moves(ff, {"vpn": {"enabled": True}}) == {3000: 3010, 3001: 3011}


# --- 5: a custom app that could get around the tunnel is refused, each with its own reason ---------------


def _custom(**kw):
    from stackhull.apps import custom

    return custom.to_manifest(custom.CustomAppDefinition(slug="demo", image="example/demo", web_port=8080, **kw))


@pytest.mark.parametrize(("kw", "name"), [
    ({"privileged": True}, "VPN_PRIVILEGED"),
    ({"cap_add": ("ALL",)}, "VPN_CAP_ALL"),
    ({"cap_add": ("cap_net_admin",)}, "VPN_NET_ADMIN"),
    ({"cap_add": ("NET_RAW",)}, "VPN_NET_RAW"),
    ({"cap_add": ("CHOWN", "SYS_ADMIN")}, "VPN_SYS_ADMIN"),
])  # fmt: skip
def test_a_custom_app_that_could_bypass_the_tunnel_is_refused(kw, name):
    from stackhull.apps import custom, vpn

    m = _custom(**kw)
    why = getattr(custom, name)
    assert "vpn" not in m.capabilities and m.vpn_unsupported == why
    assert vpn.problems(m, WG, False) == [("vpn", why)]  # an old own group, coerced
    assert vpn.problems(m, {"enabled": True, "mode": "shared"}, False) == [("vpn", why)]


def test_each_custom_refusal_has_its_own_message():
    from stackhull.apps import custom

    names = ("VPN_HOST", "VPN_PRIVILEGED", "VPN_CAP_ALL", "VPN_NET_ADMIN", "VPN_NET_RAW", "VPN_SYS_ADMIN", "VPN_DNS")
    assert len({getattr(custom, n) for n in names}) == len(names)
    assert "vpn" in _custom(cap_add=("CHOWN", "NET_BIND_SERVICE")).capabilities  # harmless capabilities keep it


# --- 6, 9: Plex runs remote access after the sections, never fails on it, and uses the edge's host ----------


class _SignInPlex:
    """A fresh claim: ``/:/prefs`` and the sections answer 401 until the sections were polled once more."""

    def __init__(self, prefs, put_status=200):
        self.prefs, self.headers, self.puts, self.calls, self.put_status = dict(prefs), {}, [], [], put_status
        self.signed_in = False

    def get(self, path):
        from test_vpn_every_app import _Resp

        self.calls.append(path)
        if not self.signed_in:
            self.signed_in = path == "/library/sections" and self.calls.count(path) >= 2
            return _Resp(401)
        if path == "/:/prefs":
            return _Resp(200, {"MediaContainer": {"Setting": [{"id": k, "value": v} for k, v in self.prefs.items()]}})
        return _Resp(200, {"MediaContainer": {"Directory": [{"key": "1"}]}})

    def post(self, path):
        from test_vpn_every_app import _Resp

        return _Resp(201)

    def request(self, method, path):
        from test_vpn_every_app import _Resp

        self.puts.append(path)
        if self.put_status != 200:
            return _Resp(self.put_status)
        for pair in path.split("?", 1)[1].split("&"):
            k, _, v = pair.partition("=")
            self.prefs[k] = v.replace("%3A", ":")
        return _Resp(200)


def _plex(http, files, vpn_on=True, host=None, log=None):
    log = [] if log is None else log
    return SimpleNamespace(
        secrets=SimpleNamespace(get=lambda name: SimpleNamespace(reveal=lambda: "token-synthetic")), http=http,
        files=files, settings=SimpleNamespace(domain="example.com", libraries=["movies"]),
        app=SimpleNamespace(options={"vpn": {"enabled": vpn_on, "mode": "shared"}}, exposure="domain", host=host),
        progress=lambda msg: log.append(("progress", msg)),
        activity=SimpleNamespace(log=lambda action, detail=None: log.append((action, detail))))  # fmt: skip


@pytest.fixture
def plex_mod(monkeypatch):
    from test_vpn_every_app import plex

    monkeypatch.setattr(plex, "SIGNIN_WAIT_S", 5.0)
    return plex


def test_plex_sets_remote_access_only_after_the_sections_answered(plex_mod):
    from test_vpn_every_app import _Files

    http, files = _SignInPlex({"customConnections": "", "PublishServerOnPlexOnlineKey": "1"}), _Files()
    plex_mod.configure(_plex(http, files))
    assert http.calls.index("/:/prefs") > http.calls.index("/library/sections")
    assert http.prefs["customConnections"] == "https://plex.example.com:443"


def test_a_failed_remote_access_step_is_logged_and_never_fails_the_install(plex_mod):
    from test_vpn_every_app import _Files

    http, files, log = _SignInPlex({"customConnections": "", "PublishServerOnPlexOnlineKey": "1"}, 500), _Files(), []
    http.signed_in = True
    plex_mod.configure(_plex(http, files, log=log))  # no raise
    assert ("plex.remote_access", {"ok": False, "error": "PUT /:/prefs answered 500"}) in log
    assert any(k == "progress" and "remote-access" in m for k, m in log if k == "progress")
    assert files.read("config", plex_mod.VPN_FAILED) is not None
    http.put_status, log[:] = 200, []
    plex_mod.configure(_plex(http, files, log=log))  # the next run gets through and clears it
    assert ("plex.remote_access", {"ok": True}) in log and files.read("config", plex_mod.VPN_FAILED) is None


def test_a_preference_plex_did_not_list_is_never_put_back_empty(plex_mod):
    from test_vpn_every_app import _Files

    http, files = _SignInPlex({"PublishServerOnPlexOnlineKey": "1"}), _Files()
    http.signed_in = True
    plex_mod.configure(_plex(http, files))
    assert __import__("json").loads(files.read("config", plex_mod.VPN_SAVED)) == {"PublishServerOnPlexOnlineKey": "1"}
    http.puts.clear()
    plex_mod.configure(_plex(http, files, vpn_on=False))
    assert http.puts == ["/:/prefs?PublishServerOnPlexOnlineKey=1"]  # customConnections is left as it is


def test_plex_advertises_the_host_the_edge_routes_it_on(plex_mod):
    from test_vpn_every_app import _Files

    http, files = _SignInPlex({"customConnections": "", "PublishServerOnPlexOnlineKey": "1"}), _Files()
    http.signed_in = True
    plex_mod.configure(_plex(http, files, host="watch.media.example.com"))
    assert http.prefs["customConnections"] == "https://watch.media.example.com:443"


def test_app_fqdn_follows_the_certificate_domain_and_the_route_host(monkeypatch):
    m = SimpleNamespace(id="plex", http_host="watch")
    rt = SimpleNamespace(settings=SimpleNamespace(edge=SimpleNamespace(domain="example.com")))
    monkeypatch.setattr(edge, "_cert_domain", lambda rt, app_id: None)
    assert edge.app_fqdn(rt, m) == "watch.example.com"
    monkeypatch.setattr(edge, "_cert_domain", lambda rt, app_id: "media.example.com")
    assert edge.app_fqdn(rt, m) == "watch.media.example.com"
    monkeypatch.setattr(edge, "_cert_domain", lambda rt, app_id: None)
    rt.settings.edge.domain = None
    assert edge.app_fqdn(rt, m) is None


def test_the_doctor_names_the_edge_host_and_a_failed_plex_step(life, monkeypatch):
    from stackhull.core import activity
    from stackhull.net import preflight

    base = life.build(a={"port": 1})
    records.upsert_app(base.db, "plex", options={"vpn": WG}, exposure="domain", auth_mode="none")
    ctx = SimpleNamespace(db=base.db, paths=None, registry=SimpleNamespace(get=manifest),
                          settings=SimpleNamespace(edge=SimpleNamespace(domain="example.com")))  # fmt: skip
    monkeypatch.setattr(preflight, "_vpn_apps", lambda ctx: ["plex"])
    monkeypatch.setattr(edge, "_cert_domain", lambda rt, app_id: "media.example.com")
    assert preflight.vpn_notes(ctx) == [preflight.PLEX_NOTE.format(host="plex.media.example.com")]
    activity.record(base.db, actor="system", action="hook.plex.remote_access", target="plex",
                    detail={"ok": False, "error": "PUT /:/prefs answered 500"})  # fmt: skip
    res = preflight.check_vpn_notes(ctx)
    assert res.status == "warn" and "PUT /:/prefs answered 500" in res.summary
    activity.record(base.db, actor="system", action="hook.plex.remote_access", target="plex", detail={"ok": True})
    assert preflight.check_vpn_notes(ctx).status == "ok"


def test_a_hook_reads_the_host_the_edge_routes_its_app_on(life, port, monkeypatch):
    from stackhull.lifecycle.hookctx import build_context

    rt = installed(life, port)
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"domain": "example.com"})})
    assert build_context(StubCtx(rt), "a", mode="install").app.host == "a.example.com"
    monkeypatch.setattr(edge, "_cert_domain", lambda rt, app_id: "media.example.com")
    assert build_context(StubCtx(rt), "a", mode="install").app.host == "a.media.example.com"


# --- 7: the network options preview and check judge the binds with the stored VPN ---------------------------


def test_the_network_preview_and_check_bind_to_the_moved_port(life, monkeypatch):
    from stackhull.lifecycle import alloc

    base = life.build(a={"port": 1})
    m = manifest("vaultwarden")
    records.upsert_app(base.db, "vaultwarden", options={"vpn": {"enabled": True, "mode": "shared"}},
                       exposure="lan", auth_mode="none")  # fmt: skip
    seen = []
    real = alloc.desired_binds

    def spy(m, options, exposure, settings, tcp=None, **kw):  # kw: the grandfather flag of the record
        out = real(m, options, exposure, settings, tcp, **kw)
        seen.append({b.container_port for b in out if b.container == "main"})
        return out

    monkeypatch.setattr(alloc, "desired_binds", spy)
    monkeypatch.setattr(alloc, "_check_addresses", lambda *a: None)
    monkeypatch.setattr(alloc, "PortAllocator", lambda *a: SimpleNamespace(check=lambda *a: [], snapshot=lambda: None))
    monkeypatch.setattr(alloc, "HostListenerProbe", lambda host: None)
    rt = SimpleNamespace(db=base.db, settings=base.settings, docker=None, host=None)
    alloc.preview_lines(rt, m, {})
    alloc.validate_network_options(rt, m, {})
    assert seen == [{8090}, {8090}]  # the shared VPN's alternate port, not the own 8080


# --- 10: crossseed keeps 2468 in every mode (operator decision) ---------------------------------------


def test_crossseed_keeps_2468_and_no_longer_moves_or_reads_a_port_from_config_js():
    from stackhull.apps import vpn

    m = manifest("crossseed")
    assert m.vpn_shared is None
    moved = vpn.effective(m, {"vpn": {"enabled": True, "mode": "shared"}})
    assert (moved.http_port, moved.health.probe().port, [p.port for p in moved.provides]) == (2468, 2468, [2468])
    assert "CS_CROSSSEED_PORT" not in moved.containers.main.env
    assert "CS_CROSSSEED_PORT" not in (BUNDLED / "crossseed" / "files" / "config.js.j2").read_text()
    assert not hasattr(shared_vpn, "file_problems")  # the config.js join refusal is gone with the move


OLD_CONFIG = (
    "const user = {};\n"
    'const cs = { /* BEGIN CS MANAGED */\n  "apiKey": "key-synthetic"\n/* END CS MANAGED */ };\n'
    "module.exports = { ...user, ...cs,\n  torznab: [...(user.torznab ?? []), ...cs.torznab] };\n"
)


def test_crossseed_joins_the_shared_vpn(bundled):
    """An older config.js (no port line) no longer refuses the join."""
    from pathlib import Path

    from stackhull.apps import vpn
    from stackhull.lifecycle import options
    from stackhull.render.compose import config_dir

    from _panel_helpers import install

    opts = {"mount_sources": {"main:/config": str(bundled.paths.root / "crossseed-config")}}
    m = install(bundled, "crossseed", exposure="internal", options=opts)
    path = Path(config_dir(m, bundled.settings.paths.config_root, opts)) / "config.js"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(OLD_CONFIG, encoding="utf-8")
    errs = options.validate(bundled, m, {"vpn": {"enabled": True, "mode": "shared"}})
    assert not [msg for msg in errs.get("vpn.mode", []) if "config.js" in msg or "port" in msg], errs
    assert vpn.clashes(manifest("crossseed"), {}) == []


# --- nit: a declared listener on a port gluetun keeps is refused, for an old own group too ------------------------------


@pytest.mark.parametrize("taken", [18000, 19999, 53])
@pytest.mark.parametrize("group", [WG, {"enabled": True, "mode": "shared"}], ids=["legacy-own", "shared"])
def test_a_main_that_listens_on_a_port_gluetun_keeps_is_refused(taken, group):
    from stackhull.apps import vpn

    m = manifest("prowlarr")
    main = m.containers.main.model_copy(update={"listens": (*m.containers.main.listens, taken)})
    m = m.model_copy(update={"containers": m.containers.model_copy(update={"main": main})})
    assert taken in vpn.MOVED_PORTS | {vpn.DNS_PORT}
    assert ("vpn", f"port {taken} is used by the gluetun sidecar; prowlarr cannot be routed through it") in (
        vpn.problems(m, group, False))


# --- 11: no format string in the gate scripts spans a line --------------------------------------------------


def test_no_gate_printf_format_holds_a_literal_newline():
    import re
    from pathlib import Path

    gate = Path(__file__).parents[1] / "gate"
    bad = [f"{f.name}:{n}" for f in sorted(gate.glob("*.sh"))
           for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
           if re.search(r"\bprintf\s+'[^']*$", line)]  # fmt: skip
    assert bad == []


@pytest.mark.parametrize(("group", "behind"), [
    ({"enabled": "true"}, True), ({"enabled": "false"}, False), ({"enabled": True}, True), ({"enabled": 0}, False),
    ("true", False), (None, False)])  # fmt: skip
def test_plex_reads_a_stored_vpn_enabled_as_is_on_does(plex_mod, group, behind):
    ctx = SimpleNamespace(app=SimpleNamespace(options={"vpn": group}, exposure="domain"))
    assert plex_mod._behind_vpn(ctx) is behind
