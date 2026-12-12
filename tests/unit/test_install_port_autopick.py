"""A first install moves a taken lan web port to the next free one; nothing else ever moves.

The VM gate's stack plan "downloads" put qBittorrent and SABnzbd on a LAN port (no domain), both on 8080, and the
second one dead-ended: a plan has no screen to choose a port.
"""

from __future__ import annotations

import pytest
from _lifecycle_helpers import QuietHost, StubCtx, serve, write_app
from _render_helpers import SETTINGS

from stackhull.core.settings import Settings
from stackhull.lifecycle import alloc, exposure_move, preview, records, status
from stackhull.lifecycle.hookctx import _installed_views
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

DOMAIN_DEFAULT = "exposure: { default: domain, allowed: [internal, lan, domain] }"
SHAPE = "tcp   LISTEN 0 4096 {addr}:{port} {peer}:* users:((\"{proc}\",pid=7,fd=3))"
NO_DOMAIN = Settings.model_validate({**SETTINGS, "edge": {}})
V6_OFF = Settings.model_validate({**SETTINGS, "network": {**SETTINGS["network"], "v6_mode": "off"}})
BOUND = {"container": "main", "container_port": 8080, "proto": "tcp", "family": "both"}


class ListeningHost(QuietHost):
    """A host whose ``ss`` reports the given listening sockets."""

    def __init__(self, *sockets):
        """``sockets`` are ``(address, port, process)``; ``[::]`` is a v6-only socket."""
        self.text = "\n".join(
            SHAPE.format(addr=a, port=p, peer="[::]" if a == "[::]" else "10.0.0.9", proc=who) for a, p, who in sockets)

    def run(self, argv):
        """Answer ``ss -Hlntup`` with the sockets."""
        return (0, self.text) if argv[:1] == ["ss"] else None


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def build(life, tmp_path, server):
    """``build(a=8080, b=8080, ..., settings=None, domain_default=False, ports=None, requires=None)``: apps by web port."""

    def make(*, settings=None, domain_default=False, ports=None, requires=None, **web_ports):
        root = tmp_path / "apps"
        for app_id, web in web_ports.items():
            write_app(root, app_id, port=server.port, web_port=web, requires=(requires or {}).get(app_id, ()))
            path = root / app_id / "app.yml"
            text = path.read_text(encoding="utf-8")
            if domain_default:
                text = text.replace("exposure: { default: lan, allowed: [lan] }", DOMAIN_DEFAULT)
            if ports and app_id in ports:
                text = text.replace("    mounts: []", "    mounts: []\n    ports:\n" + ports[app_id])
            path.write_text(text, encoding="utf-8")
        rt = life.build()
        rt.settings = settings or rt.settings
        return rt

    return make


def stored(rt, app_id):
    return records.get_app(rt.db, app_id).options


def host_ports(rt, app_id):
    rows = rt.db.connection().execute("SELECT host_port, proto, family FROM ports WHERE app_id = ?", (app_id,))
    return sorted({(r["host_port"], r["proto"]) for r in rows})


def operator(port):
    """The options of an operator's own bind of the web port."""
    return {"network": {"binds": [{**BOUND, "host_port": port}]}}


def moved(port):
    """The options a first install stores for a moved web port: the same bind, marked ``auto``."""
    return {"network": {"binds": [{**BOUND, "host_port": port, "auto": True}]}}


def test_the_second_lan_app_on_the_same_web_port_gets_the_next_port_and_keeps_it(build):
    rt = build(a=8080, b=8080, c=8080)
    install_app(StubCtx(rt), "a")
    assert stored(rt, "a") == {} and host_ports(rt, "a") == [(8080, "tcp")]  # the first one is not touched
    ctx = StubCtx(rt)
    install_app(ctx, "b")
    assert "b: 8080/tcp host port 8080 is taken by a; using 8081" in ctx.lines
    assert stored(rt, "b") == moved(8081)  # recorded as a bind, so every redeploy keeps it
    assert host_ports(rt, "b") == [(8081, "tcp")]
    again = StubCtx(rt)
    install_app(again, "b")  # an installed app: a redeploy, never a move
    assert "using" not in again.text and stored(rt, "b") == moved(8081) and host_ports(rt, "b") == [(8081, "tcp")]
    install_app(StubCtx(rt), "c")
    assert stored(rt, "c") == moved(8082) and host_ports(rt, "c") == [(8082, "tcp")]  # 8081 is b's


def test_an_operator_bind_that_clashes_is_never_moved(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    chosen = operator(8080)
    with pytest.raises(LifecycleError, match=r"8080/tcp is already assigned to a; the next free port is 8081"):
        install_app(StubCtx(rt), "b", choices={"options": chosen})
    assert stored(rt, "b") == chosen and host_ports(rt, "b") == []


def test_an_installed_apps_redeploy_never_moves_a_web_port(build):
    rt = build(a=8080)
    install_app(StubCtx(rt), "a")
    rt.host = ListeningHost(("192.168.1.5", 8080, "nginx"))  # something grabbed a's port after the install
    with pytest.raises(LifecycleError, match="8080/tcp is held by nginx"):
        install_app(StubCtx(rt), "a")
    assert stored(rt, "a") == {} and host_ports(rt, "a") == [(8080, "tcp")]  # the rows are put back, nothing moved


# -- the install preview reads the same clash, before anything is installed ---------------------


def test_the_preview_names_the_held_web_port_and_the_port_it_will_move_to(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    found = preview.port_conflicts(rt, rt.registry.get("b"), {}, "lan")
    hit = next(c for c in found if c["host_port"] == 8080)
    assert (hit["resolution"], hit["move_to"]) == ("moved", 8081)
    assert hit["kind"] == "app" and hit["holder"] == "a" and hit["message"] == "8080/tcp is already assigned to a"
    assert hit["next_free"] is None
    # read-only: a preview never creates the app row or the port rows the install would
    assert records.get_app(rt.db, "b") is None and host_ports(rt, "b") == []


def test_the_preview_lists_a_blocking_clash_with_the_installs_own_hint(build):
    rt = build(a=8080, b=8080, ports={"a": "      - { container: 9000, proto: tcp, default_host: 9000 }",
                                      "b": "      - { container: 9000, proto: tcp, default_host: 9000 }"})
    install_app(StubCtx(rt), "a")
    found = preview.port_conflicts(rt, rt.registry.get("b"), {}, "lan")
    assert {(c["host_port"], c["proto"], c["resolution"]) for c in found} == {
        (8080, "tcp", "moved"), (9000, "tcp", "blocked")}
    blocked = next(c for c in found if c["resolution"] == "blocked")
    assert blocked["kind"] == "app" and blocked["holder"] == "a" and blocked["next_free"] == 9001
    assert blocked["message"] == "9000/tcp is already assigned to a"


def test_a_host_listener_on_a_web_port_moves_it_too(build):
    rt = build(a=8080)
    rt.host = ListeningHost(("192.168.1.5", 8080, "nginx"))
    ctx = StubCtx(rt)
    install_app(ctx, "a")
    assert "a: 8080/tcp host port 8080 is taken by nginx; using 8081" in ctx.lines
    assert stored(rt, "a") == moved(8081) and host_ports(rt, "a") == [(8081, "tcp")]


def test_the_candidate_skips_a_port_the_app_itself_binds_and_one_taken_on_v6_only(build):
    ports = {"a": "      - { container: 9000, proto: tcp, default_host: 8081 }"}
    rt = build(a=8080, ports=ports)
    rt.host = ListeningHost(("192.168.1.5", 8080, "nginx"), ("[::]", 8082, "caddy"))
    ctx = StubCtx(rt)
    install_app(ctx, "a")
    assert "a: 8080/tcp host port 8080 is taken by nginx; using 8083" in ctx.lines  # 8081 is a's own, 8082 is v6-held
    assert host_ports(rt, "a") == [(8081, "tcp"), (8083, "tcp")]
    assert stored(rt, "a") == moved(8083)  # the declared 9000 default was free and is not recorded


def test_a_manifest_default_host_port_that_clashes_still_fails_with_its_hint(build):
    """Only the web port moves: a protocol-fixed default (a peer port, RustDesk's range) is never guessed at."""
    ports = {"b": "      - { container: 6881, proto: udp, default_host: 6881 }"}
    rt = build(a=8001, b=8002, ports={**ports, "a": ports["b"]})
    install_app(StubCtx(rt), "a")
    with pytest.raises(LifecycleError, match=r"6881/udp is already assigned to a; the next free port is \d+"):
        install_app(StubCtx(rt), "b")
    assert stored(rt, "b") == {} and host_ports(rt, "b") == []


def test_with_ipv6_off_the_move_is_a_both_entry_and_a_v6_only_socket_is_ignored(build):
    rt = build(a=8080, settings=V6_OFF)
    rt.host = ListeningHost(("192.168.1.5", 8080, "nginx"), ("[::]", 8081, "caddy"))
    install_app(StubCtx(rt), "a")
    assert stored(rt, "a") == moved(8081)  # v6 is not bound here, so 8081 is free
    families = {r["family"] for r in rt.db.connection().execute("SELECT family FROM ports WHERE app_id = 'a'")}
    assert families == {"v4"}


def test_no_free_port_leaves_the_options_and_the_clash_fails_as_before(build):
    rt = build(a=65535)
    rt.host = ListeningHost(("192.168.1.5", 65535, "nginx"))
    with pytest.raises(LifecycleError, match="65535/tcp is held by nginx"):
        install_app(StubCtx(rt), "a")
    assert stored(rt, "a") == {}


def test_a_stack_plan_on_a_host_with_no_domain_installs_every_downloader(build):
    """The gate's plan (qBittorrent, SABnzbd, FlareSolverr): all land on a LAN port, two of them on 8080."""
    rt = build(torrent=8080, usenet=8080, solver=8191, settings=NO_DOMAIN, domain_default=True)
    for app_id in ("torrent", "usenet", "solver"):  # one install job each, in plan order
        install_app(StubCtx(rt), app_id)
        assert records.get_app(rt.db, app_id).installed
    assert records.get_app(rt.db, "usenet").exposure == "lan"
    assert host_ports(rt, "torrent") == [(8080, "tcp")]
    assert host_ports(rt, "usenet") == [(8081, "tcp")] and stored(rt, "usenet") == moved(8081)
    assert host_ports(rt, "solver") == [(8191, "tcp")]


def test_a_required_app_moves_its_taken_web_port_too(build):
    rt = build(web=8080, base=8080, requires={"web": ["base"]})
    install_app(StubCtx(rt), "web", with_requires=True)  # base first, then web: both want 8080
    assert host_ports(rt, "base") == [(8080, "tcp")]
    assert host_ports(rt, "web") == [(8081, "tcp")] and stored(rt, "web") == moved(8081)


def test_a_domain_app_has_no_lan_port_so_nothing_moves(build):
    rt = build(a=8080, b=8080, domain_default=True)
    install_app(StubCtx(rt), "a")  # the fixture host has a domain: both install on a domain, no host port at all
    install_app(StubCtx(rt), "b")
    assert host_ports(rt, "a") == [] and host_ports(rt, "b") == [] and stored(rt, "b") == {}


def test_a_stored_lan_web_port_bind_replaces_the_default_and_is_valid_to_save(build):
    rt = build(a=8080)
    m = rt.registry.get("a")
    options = moved(8081)
    assert [(b.host_port, b.family) for b in alloc.desired_binds(m, options, "lan", rt.settings)] == [
        (8081, "v4"), (8081, "v6")]
    assert alloc.validate_network_options(rt, m, options["network"]) == {}  # the panel saves the group back as it is


@pytest.mark.parametrize("exposure", ["domain", "internal"])
def test_a_moved_lan_web_port_is_published_only_while_the_app_is_on_lan(build, exposure):
    rt = build(a=8080)
    assert web_ports(rt, moved(8081), "lan") == [8081]
    assert web_ports(rt, moved(8081), exposure) == []  # off lan the web port is behind the edge: no host port past SSO
    assert web_ports(rt, moved(8081), "lan") == [8081]  # and back on lan the same stored port returns


def web_ports(rt, options, exposure, *, legacy=False):
    m = rt.registry.get("a")
    binds = alloc.desired_binds(m, options, exposure, rt.settings, publish_legacy=legacy)
    return sorted({b.host_port for b in binds if b.container_port == 8080})


def test_an_operators_own_web_port_bind_is_published_wherever_the_exposure_publishes(build):
    rt = build(a=8080)
    for exposure in ("lan", "domain"):
        assert web_ports(rt, operator(8081), exposure) == [8081]  # unchanged: only an `auto` entry is conditional
    assert web_ports(rt, operator(8081), "internal") == []  # nothing is published on internal
    assert web_ports(rt, operator(8081), "internal", legacy=True) == [8081]  # but a grandfathered app keeps it


def test_a_moved_app_switched_to_a_domain_drops_its_host_port_and_back_to_lan_gets_it_again(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    install_app(StubCtx(rt), "b")
    assert host_ports(rt, "b") == [(8081, "tcp")] and stored(rt, "b") == moved(8081)
    m, app = rt.registry.get("b"), records.get_app(rt.db, "b")
    for exposure, want in (("domain", []), ("lan", [(8081, "tcp")])):
        alloc.allocate_app(rt, m, app.options, exposure)
        assert host_ports(rt, "b") == want
        assert stored(rt, "b") == moved(8081)  # the stored entry itself is never edited


def test_validation_accepts_auto_true_and_rejects_anything_but_a_bool(build):
    rt = build(a=8080, ports={"a": "      - { container: 9000, proto: tcp, default_host: 9000 }"})
    m = rt.registry.get("a")
    entry = moved(8081)["network"]["binds"][0]
    assert alloc.validate_network_options(rt, m, {"binds": [entry]}) == {}
    # only `true` marks a move: `false` is the operator's entry, which needs a manifest row (see below)
    assert alloc.validate_network_options(rt, m, {"binds": [{**entry, "auto": False}]}) == {
        "network.binds[0]": ["a does not declare 8080/tcp on main"]}
    declared = {"container": "main", "container_port": 9000, "proto": "tcp", "host_port": 9001,
                "family": "both"}  # a manifest row, so only the marker itself is in question
    for bad in ("yes", 1, None):
        errors = alloc.validate_network_options(rt, m, {"binds": [{**declared, "auto": bad}]})
        assert errors == {"network.binds[0].auto": ["must be true or false"]}, bad


@pytest.mark.parametrize("exposure", ["domain", "internal"])
def test_an_operators_web_port_bind_off_lan_is_refused_and_an_auto_one_validates(build, exposure):
    rt = build(a=8080, domain_default=True)
    install_app(StubCtx(rt), "a", choices={"exposure": exposure})
    m = rt.registry.get("a")
    entry = operator(8081)["network"]["binds"][0]
    assert alloc.validate_network_options(rt, m, {"binds": [entry]}) == {
        "network.binds[0]": ["a does not declare 8080/tcp on main"]}  # as before this PR (needs a manifest row)
    assert alloc.validate_network_options(rt, m, {"binds": [{**entry, "auto": True}]}) == {}


def test_a_moved_apps_link_and_installed_view_use_the_moved_port(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    install_app(StubCtx(rt), "b")
    m, app = rt.registry.get("b"), records.get_app(rt.db, "b")
    assert status.app_links(rt, m, "lan", app.options)["lan_port"] == 8081  # not 8080, which is a's UI
    assert status.app_links(rt, m, "lan")["lan_port"] == 8080  # the manifest's number when there are no options
    edge = rt.settings.edge
    lan_host = edge.lan_domain or f"{edge.panel_host}.{edge.domain}"
    views = {v.id: v for v in _installed_views(rt)}
    assert (views["b"].url, views["b"].lan_port) == (f"http://{lan_host}:8081", 8081)
    assert (views["a"].url, views["a"].lan_port) == (f"http://{lan_host}:8080", 8080)
    tiles = {t["id"]: t for t in status.app_summaries(rt, links=True)["apps"]}  # GET /api/apps: the dashboard tile
    assert (tiles["b"]["lan_port"], tiles["a"]["lan_port"]) == (8081, 8080)
    address = {o["exposure"]: o for o in exposure_move.view(rt, m, app)["options"]}  # the Address control's text
    assert address["lan"]["lan_port"] == 8081


def test_a_retry_picks_again_when_the_old_moved_port_has_been_taken(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    records.upsert_app(rt.db, "b", options=moved(8081), exposure="lan", auth_mode="sso")  # a failed first try left this
    rt.host = ListeningHost(("192.168.1.5", 8081, "nginx"))  # and someone took 8081 since
    ctx = StubCtx(rt)
    install_app(ctx, "b")
    assert "b: 8080/tcp host port 8080 is taken by a; using 8082" in ctx.lines
    assert stored(rt, "b") == moved(8082) and host_ports(rt, "b") == [(8082, "tcp")]


def test_a_lan_web_port_on_an_edge_port_moves_off_it_even_with_no_traefik(build):
    rt = build(a=80)
    ctx = StubCtx(rt)
    install_app(ctx, "a")
    assert "a: 80/tcp host port 80 is taken by traefik (the edge port); using 1024" in ctx.lines
    assert host_ports(rt, "a") == [(1024, "tcp")]
    assert stored(rt, "a")["network"]["binds"][0]["host_port"] == 1024


def test_a_retry_keeps_a_stored_moved_port_that_is_still_free(build):
    rt = build(a=8080, b=8080)
    install_app(StubCtx(rt), "a")
    records.upsert_app(rt.db, "b", options=moved(9100), exposure="lan", auth_mode="sso")  # edited in the panel
    ctx = StubCtx(rt)
    install_app(ctx, "b")
    assert not [x for x in ctx.lines if "is taken by" in x]
    assert stored(rt, "b") == moved(9100) and host_ports(rt, "b") == [(9100, "tcp")]
