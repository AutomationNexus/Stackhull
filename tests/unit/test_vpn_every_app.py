"""WP-84a: a VPN for every app that can take one (ADR-077).

Fixed alternate ports on the shared VPN, gluetun's listeners moved off a member's reserved port,
the refusal reasons, custom apps, the WP-18 binds of a moved member and Plex's remote-access preferences.
The shared tunnel is the only VPN mode (D22): an old per-app ("own") group renders as a member.
"""

from __future__ import annotations

import importlib.util
import json
from itertools import combinations
from types import SimpleNamespace

import pytest
import yaml
from test_render_vpn import BUNDLED, DIGEST, SETTINGS, STATE, WG, compare, services

from stackhull.apps import custom, vpn
from stackhull.apps.manifest import HttpProbe, TcpProbe, VpnSharedSpec, load_manifest
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.net.ports import HostBind
from stackhull.render.compose import RenderContext, RenderError, SharedMember, render_app, render_shared_vpn

TUNNEL = {k: v for k, v in WG.items() if k != "enabled"}
SHARED = {"enabled": True, "mode": "shared"}
KEY = frozenset({"wireguard_private_key"})
TODAY = ("prowlarr", "qbittorrent", "jackett", "autobrr")  # the VPN apps that already existed
ENABLED = ("bazarr radarr sonarr whisparr lidarr seerr wizarr tautulli maintainerr profilarr heimdall code-server portainer "
           "threadfin chrome firefox byparr flaresolverr trawl crossseed vaultwarden paperless "
           "snappymail stash plex jellyfin").split()  # fmt: skip
EXCLUDED = {
    "traefik": "It takes every remote connection",
    "sftpgo": "Remote SFTP clients connect straight to it",
    "wg-easy": "It is a VPN server, and Docker rejects its sysctls/NET_ADMIN in a container: namespace",
    "stalwart": "Mail needs a clean sending IP; VPN providers block port 25",
    "adguard": "It is the DNS server for your LAN and DoH clients: behind the VPN, a tunnel drop or a gluetun restart would stop name resolution for every device",
    "betterdesk": "Remote RustDesk clients connect straight to its ports 21115-21119; behind a VPN its replies would leave through the tunnel.",
    "cortendesk": "Remote RustDesk clients connect straight to its ports 21115-21117; behind a VPN its replies would leave through the tunnel.",
    "rustdesk": "Remote RustDesk clients connect straight to its ports 21115-21117; behind a VPN its replies would leave through the tunnel.",
}
LISTENERS = ("HTTP_CONTROL_SERVER_ADDRESS", "HEALTH_SERVER_ADDRESS")
INNER = ("10.98.7.0/24", "fd00:1:2:3::/80")  # the stored subnets of a sidecar network (ADR-079); documentation-style


def manifest(app_id):
    return load_manifest(BUNDLED / app_id / "app.yml")


def render(app_id, group, exposure="lan"):
    """Render ``app_id`` with ``group`` as ``options.vpn``; every container gets a digest (sidecars too)."""
    m = manifest(app_id)
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": group}
    names = {mf.app: mf.app for c in m.all_containers.values() for mf in c.mounts_from}
    ctx = RenderContext(settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        app_names=names, options=options, exposure=exposure, binds=desired_binds(m, options, exposure, settings),
                        vpn_secrets=frozenset({"wireguard_private_key"}), vpn_subnets=INNER)  # fmt: skip
    return render_app(m, ctx, {})


def exposure_of(app_id):
    return manifest(app_id).exposure.default


def member(app_id, options=None, exposure=None, *, legacy=False):
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": SHARED, **(options or {})}
    exposure = exposure or exposure_of(app_id)
    m = manifest(app_id)
    binds = desired_binds(m, options, exposure, settings, publish_legacy=legacy)
    ctx = RenderContext(settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        options=options, exposure=exposure, binds=binds, vpn_subnets=INNER)  # fmt: skip
    return SharedMember.of(m, ctx)


def tunnel(*members):
    return yaml.safe_load(render_shared_vpn(TUNNEL, list(members), Settings.model_validate(SETTINGS), KEY).compose_yaml)


# --- the capability and the refusals -----------------------------------------------------------------


@pytest.mark.parametrize("app_id", ENABLED)
def test_a_newly_enabled_app_joins_the_shared_tunnel(app_id):
    for group in (SHARED, WG):  # WG: an old own group, coerced on read (D22)
        svcs = services(render(app_id, group, exposure=exposure_of(app_id)))
        assert svcs[app_id]["network_mode"] == f"container:{vpn.SHARED_CONTAINER}"
        assert f"{app_id}-{vpn.GLUETUN}" not in svcs


@pytest.mark.parametrize(("app_id", "why"), sorted(EXCLUDED.items()))
def test_an_excluded_app_is_refused_with_its_reason(app_id, why):
    m = manifest(app_id)
    assert "vpn" not in m.capabilities and m.vpn_unsupported == why
    assert vpn.problems(m, WG, False) == [("vpn", why)]
    assert vpn.problems(m, SHARED, False) == [("vpn", why)]
    with pytest.raises(RenderError, match=why.split(",")[0]):
        render(app_id, WG, exposure=m.exposure.allowed[0])


def test_the_api_shows_the_reason_on_the_detail_and_the_preview():
    from stackhull.api.routers.apps import AppDetail, InstallPreview

    assert "vpn_unsupported" in AppDetail.model_fields and "vpn_unsupported" in InstallPreview.model_fields
    assert vpn.unsupported(manifest("adguard")) == EXCLUDED["adguard"] and vpn.unsupported(manifest("radarr")) is None


def test_a_manifest_cannot_both_take_a_vpn_and_give_a_reason(tmp_path):
    text = (BUNDLED / "prowlarr" / "app.yml").read_text(encoding="utf-8") + 'vpn_unsupported: "no"\n'
    (tmp_path / "app.yml").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="vpn_unsupported"):
        load_manifest(tmp_path / "app.yml")


# --- fixed alternate ports ------------------------------------------------------------------------------


def test_the_alternate_port_applies_whenever_the_vpn_is_on():
    m = manifest("vaultwarden")
    assert vpn.moves(m, {}) == {} and vpn.moves(m, {"vpn": {"enabled": False}}) == {} and vpn.effective(m, {}) is m
    assert vpn.moves(m, {"vpn": WG}) == {8080: 8090}  # an old own group is on the shared tunnel too (D22)
    off = services(render("vaultwarden", {"enabled": False}, exposure="domain"))["vaultwarden"]
    assert off["environment"]["ROCKET_PORT"] == "8080"
    shared = services(render("vaultwarden", SHARED, exposure="domain"))["vaultwarden"]
    assert shared["environment"]["ROCKET_PORT"] == "8090"
    moved = vpn.effective(m, {"vpn": SHARED})
    assert (moved.http_port, moved.health.probe().port, moved.containers.main.web_port) == (8090, 8090, 8090)
    assert vpn.effective(moved, {"vpn": SHARED}) == moved  # idempotent: the moves are applied once
    assert moved.containers.main.env["ROCKET_PORT"] == "8090"
    fs = vpn.effective(manifest("flaresolverr"), {"vpn": SHARED})
    assert [p.port for p in fs.provides] == [8195] and fs.containers.main.env["PORT"] == "8195"


def test_both_probes_move_with_the_main_port():
    m = manifest("maintainerr").model_copy(update={
        "vpn_shared": VpnSharedSpec(ports={6246: 6247}, env={"PORT": "6247"})})
    moved = vpn.effective(m, {"vpn": SHARED})
    assert [p.port for p in moved.health.probes()] == [6247, 6247]  # tcp and http: both are main's
    assert {moved.health.tcp.port, moved.health.http.port, moved.containers.main.web_port} == {6247}
    assert vpn.main_ports(m, shared=True) == {6247}


def test_a_probe_port_alone_is_judged_against_the_tunnel():
    """A probe may name a port main does not: it is main's, so the tunnel's moved listeners still clash."""
    base = manifest("maintainerr")
    health = base.health.model_copy(update={
        "tcp": TcpProbe(container="main", port=18000),
        "http": HttpProbe(container="main", port=18000, path="/api/health/ready"),
    })
    m = base.model_copy(update={"health": health})
    assert 18000 not in vpn.main_ports(base)
    assert 18000 in vpn.main_ports(m)
    assert vpn.problems(m, {"enabled": True}, attached=False) == [
        ("vpn", "port 18000 is used by the gluetun sidecar; maintainerr cannot be routed through it")]


def test_the_shared_member_set_has_no_clash():
    reg = Registry.load()
    members = {m.id: vpn.main_ports(m, shared=True) for m in reg.all() if "vpn" in m.capabilities}
    assert set(ENABLED) | set(TODAY) == set(members)
    gluetun = vpn.MOVED_PORTS | {vpn.DNS_PORT}
    assert all(not (ports & gluetun) for ports in members.values()), members  # 53 and the moved listeners
    pairs = [(a, b, members[a] & members[b]) for a, b in combinations(sorted(members), 2) if members[a] & members[b]]
    # WP-86: firefox moves off chrome's Selkies ports and display, paperless off portainer's 8000. WP-89: portainer
    # moves off 9000, but heimdall's and snappymail's php-fpm both hold it and neither can move, so that pair clashes
    assert pairs == [("heimdall", "snappymail", {9000})], pairs
    assert not vpn.MOVED_PORTS & vpn.RESERVED_PORTS and vpn.DNS_PORT not in vpn.MOVED_PORTS


def test_the_moves_of_every_manifest_stay_clear_of_the_tunnel():
    for m in Registry.load().all():
        if m.vpn_shared is not None:
            assert not set(m.vpn_shared.ports.values()) & (vpn.RESERVED_PORTS | vpn.MOVED_PORTS | {vpn.DNS_PORT}), m.id


def test_a_clash_with_a_moved_member_is_judged_on_its_moved_ports():
    assert vpn.clashes(manifest("qbittorrent"), {"vaultwarden": vpn.main_ports(manifest("vaultwarden"), True)}) == []
    assert vpn.clashes(manifest("vaultwarden"), {"qbittorrent": vpn.main_ports(manifest("qbittorrent"), True)}) == []
    assert vpn.clashes(manifest("trawl"), {"byparr": vpn.main_ports(manifest("byparr"), True),
                                           "flaresolverr": vpn.main_ports(manifest("flaresolverr"), True)}) == []  # fmt: skip


# --- gluetun's listeners ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("app_id", "moved"), [("paperless", False), ("stash", True)])
def test_a_reserved_port_member_moves_gluetuns_listeners(app_id, moved):
    m = manifest(app_id)
    assert vpn.moves_listeners(vpn.main_ports(m, shared=False))  # both hold 8000 or 9999 off the VPN
    env = tunnel(member(app_id))["services"][vpn.SHARED_SERVICE]["environment"]
    # paperless has moved to 8010 on cs-vpn (WP-86) and moves nothing; stash keeps 9999 and moves them
    assert ({k: env.get(k) for k in LISTENERS} == vpn.MOVED_LISTENERS) is moved


def test_the_off_proxy_ports_move_nothing():
    """HTTPPROXY and SHADOWSOCKS are off: snappymail's 8888 (and 8388) neither move the listeners nor clash."""
    assert vpn.RESERVED_PORTS == {8000, 9999}
    env = tunnel(member("snappymail"))["services"][vpn.SHARED_SERVICE]["environment"]
    assert env["HTTP_CONTROL_SERVER_ADDRESS"] == "127.0.0.1:8000" and "HEALTH_SERVER_ADDRESS" not in env
    assert env["HTTPPROXY"] == "off" and env["SHADOWSOCKS"] == "off"
    assert not {"HTTPPROXY_LISTENING_ADDRESS", "SHADOWSOCKS_LISTENING_ADDRESS"} & set(env)
    assert not vpn.moves_listeners({8888, 8388})


def test_without_a_reserved_port_the_listeners_stay():
    g = tunnel(member("prowlarr"), member("qbittorrent"))["services"][vpn.SHARED_SERVICE]["environment"]
    assert g["HTTP_CONTROL_SERVER_ADDRESS"] == "127.0.0.1:8000" and "HEALTH_SERVER_ADDRESS" not in g


def test_a_port_on_a_moved_listener_or_53_is_refused(tmp_path):
    for port in sorted(vpn.MOVED_PORTS | {vpn.DNS_PORT}):
        text = (BUNDLED / "prowlarr" / "app.yml").read_text(encoding="utf-8").replace("9696", str(port))
        (tmp_path / "app.yml").write_text(text, encoding="utf-8")
        bad = vpn.problems(load_manifest(tmp_path / "app.yml"), SHARED, False)
        assert any(str(port) in msg for _, msg in bad), (port, bad)


# --- today's apps and the new goldens ---------------------------------------------------------------------


@pytest.mark.parametrize("app_id", TODAY)
def test_todays_vpn_apps_render_unchanged(app_id):
    shared = render(app_id, SHARED, exposure=exposure_of(app_id)).compose_yaml
    compare(f"{app_id}-vpn-shared-unchanged", shared)
    assert render(app_id, WG, exposure=exposure_of(app_id)).compose_yaml == shared  # D22: own renders as shared


def test_todays_shared_tunnel_renders_unchanged():
    members = [member(a) for a in TODAY]
    result = render_shared_vpn(TUNNEL, members, Settings.model_validate(SETTINGS), KEY)
    compare("vpn-shared-tunnel-unchanged", result.compose_yaml)


def test_the_new_goldens():
    compare("firefox-vpn-shared", render("firefox", SHARED, exposure="domain").compose_yaml)
    compare("paperless-vpn-shared", render("paperless", SHARED, exposure="domain").compose_yaml)  # WP-86
    compare("trawl-vpn-shared", render("trawl", SHARED, exposure=exposure_of("trawl")).compose_yaml)  # WP-150
    members = [member("qbittorrent"), member("vaultwarden"), member("paperless")]
    compare("vpn-shared-moved", render_shared_vpn(TUNNEL, members, Settings.model_validate(SETTINGS), KEY).compose_yaml)


# --- WP-18 binds on a member -------------------------------------------------------------------------------


def test_a_bind_on_a_member_is_published_on_the_tunnel_and_follows_the_moved_port():
    binds = {"network": {"binds": [{"container_port": 8080, "proto": "tcp", "host_port": 18080, "family": "v4"}]}}
    for where, legacy in (("lan", False), ("internal", True)):  # a grandfathered internal member keeps it (D49)
        g = tunnel(member("vaultwarden", binds, where, legacy=legacy))["services"][vpn.SHARED_SERVICE]
        assert [(p["target"], p["published"]) for p in g["ports"]] == [(8090, "18080")]
    # WP-323a (D52): an internal member publishes nothing on the tunnel
    assert "ports" not in tunnel(member("vaultwarden", binds, "internal"))["services"][vpn.SHARED_SERVICE]
    lan = tunnel(member("vaultwarden", None, "lan"))["services"][vpn.SHARED_SERVICE]
    assert {(p["target"], p["published"]) for p in lan["ports"]} == {(8090, "8080")}  # the lan port keeps its number


# --- custom apps -------------------------------------------------------------------------------------------


def _custom(**kw):
    return custom.to_manifest(custom.CustomAppDefinition(slug="demo", image="example/demo", **kw))


def test_a_custom_app_takes_a_vpn_unless_it_cannot():
    assert vpn.problems(_custom(web_port=8080), SHARED, False) == []
    assert vpn.problems(_custom(network_mode="host"), SHARED, False) == [("vpn", custom.VPN_HOST)]
    assert vpn.problems(_custom(cap_add=("NET_ADMIN",)), SHARED, False) == [("vpn", custom.VPN_NET_ADMIN)]
    assert vpn.problems(_custom(web_port=53), SHARED, False) == [("vpn", custom.VPN_DNS)]


# --- Plex behind the VPN -----------------------------------------------------------------------------------

_spec = importlib.util.spec_from_file_location("vpn_plex_hooks", BUNDLED / "plex" / "hooks.py")
plex = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plex)


class _Resp:
    def __init__(self, status, body=None):
        self.status, self._body = status, body if body is not None else {"MediaContainer": {}}

    def json(self):
        return self._body


class _Plex:
    """A Plex with a ``/:/prefs`` store; a fresh server has no library sections to create here."""

    def __init__(self, prefs):
        self.prefs, self.headers, self.puts = dict(prefs), {}, []

    def get(self, path):
        if path == "/:/prefs":
            return _Resp(200, {"MediaContainer": {"Setting": [{"id": k, "value": v} for k, v in self.prefs.items()]}})
        return _Resp(200, {"MediaContainer": {"Directory": [{"key": "1"}]}})  # sections exist: nothing to create

    def request(self, method, path):
        assert method == "PUT" and path.startswith("/:/prefs?")
        for pair in path.split("?", 1)[1].split("&"):
            k, _, v = pair.partition("=")
            self.prefs[k] = v.replace("%3A", ":")
        self.puts.append(path)
        return _Resp(200)


class _Files:
    def __init__(self):
        self.data = {}

    def read(self, root, rel):
        return self.data.get((root, rel))

    def write(self, root, rel, data, **_):
        self.data[(root, rel)] = data.encode() if isinstance(data, str) else data

    def remove(self, root, rel):
        return self.data.pop((root, rel), None) is not None


def _plex_ctx(http, files, vpn_on, exposure="domain"):
    return SimpleNamespace(
        secrets=SimpleNamespace(get=lambda name: SimpleNamespace(reveal=lambda: "token-synthetic")), http=http,
        files=files, settings=SimpleNamespace(domain="example.com", libraries=["movies"]),
        app=SimpleNamespace(options={"vpn": {"enabled": vpn_on, "mode": "shared"}}, exposure=exposure),
        progress=lambda msg: None, activity=SimpleNamespace(log=lambda action, detail=None: None))  # fmt: skip


def test_the_plex_hook_sets_and_restores_its_remote_access_preferences():
    http, files = _Plex({"customConnections": "http://192.168.1.10:32400", "PublishServerOnPlexOnlineKey": True}), _Files()
    plex.configure(_plex_ctx(http, files, True))
    assert http.prefs["customConnections"] == "https://plex.example.com:443"
    assert http.prefs["PublishServerOnPlexOnlineKey"] == "0"
    saved = json.loads(files.read("config", plex.VPN_SAVED))
    assert saved == {"customConnections": "http://192.168.1.10:32400", "PublishServerOnPlexOnlineKey": "1"}
    plex.configure(_plex_ctx(http, files, True))  # a second run keeps the operator's values, not ours
    assert json.loads(files.read("config", plex.VPN_SAVED)) == saved and len(http.puts) == 1
    plex.configure(_plex_ctx(http, files, False))
    assert http.prefs["customConnections"] == "http://192.168.1.10:32400"
    assert http.prefs["PublishServerOnPlexOnlineKey"] == "1"
    assert files.read("config", plex.VPN_SAVED) is None


def test_the_plex_hook_leaves_a_lan_plex_alone():
    http, files = _Plex({"customConnections": "", "PublishServerOnPlexOnlineKey": "1"}), _Files()
    plex.configure(_plex_ctx(http, files, True, exposure="lan"))
    assert http.puts == [] and files.data == {}


def test_render_app_uses_the_moved_ports():
    m = manifest("byparr")
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": SHARED}
    ctx = RenderContext(settings=settings, state=STATE, digests={"main": DIGEST}, rev=1, options=options,
                        exposure="internal", binds=desired_binds(m, options, "internal", settings))  # fmt: skip
    env = yaml.safe_load(render_app(m, ctx, {}).compose_yaml)["services"]["byparr"]["environment"]
    assert env["PORT"] == "8196"


# --- WP-150: sidecars of a VPN app get no direct egress (ADR-079) ---------------------------------------------

# WP-267: the exporters are sidecars too, but they never join the app's VPN sidecar network, so these WP-150
# rules are scoped to the sidecars that do (paperless, trawl).
WITH_SIDECARS = sorted(m.id for m in Registry.load().all() if "vpn" in m.capabilities and m.vpn_sidecars)


def test_the_catalog_has_the_sidecar_apps_the_wp_names():
    assert WITH_SIDECARS == ["paperless", "trawl"]


@pytest.mark.parametrize("group", [WG, SHARED], ids=["legacy-own", "shared"])
@pytest.mark.parametrize("app_id", WITH_SIDECARS)
def test_no_sidecar_has_a_gateway_network_or_a_published_port(app_id, group):
    doc = yaml.safe_load(render(app_id, group, exposure=exposure_of(app_id)).compose_yaml)
    net = f"cs-{app_id}-vpn"
    assert doc["networks"][net]["internal"] is True and doc["networks"][net]["name"] == net
    assert doc["networks"][net]["ipam"]["config"] == [{"subnet": s} for s in INNER]
    for key in manifest(app_id).sidecars:
        sc = doc["services"][f"{app_id}-{key}"]
        assert list(sc["networks"]) == [net] and "ports" not in sc and "network_mode" not in sc
        assert sc["networks"][net]["aliases"] == [f"{app_id}-{key}"]
    internal = {n for n, d in doc["networks"].items() if d.get("internal")}
    assert all(set(sc["networks"]) <= internal for k, sc in doc["services"].items()
               if k.startswith(f"{app_id}-") and k.removeprefix(f"{app_id}-") in manifest(app_id).sidecars)  # fmt: skip
    assert f"{app_id}-{vpn.GLUETUN}" not in doc["services"]  # cs-vpn-gluetun joins the network instead (D22)


@pytest.mark.parametrize("app_id", WITH_SIDECARS)
def test_no_sidecar_subnet_is_a_gluetun_outbound_route(app_id):
    # WP-154: gluetun routes every outbound subnet via its default interface; a subnet connected on another
    # interface failed its start on a real daemon (IPv6) or hijacked the connected route (IPv4). Its firewall
    # already accepts output to each interface's own subnet, so gluetun only has to be on the network.
    t = tunnel(member(app_id), member("qbittorrent"))
    g = t["services"][vpn.SHARED_SERVICE]
    assert not set(INNER) & set(g["environment"]["FIREWALL_OUTBOUND_SUBNETS"].split(","))
    assert f"cs-{app_id}-vpn" in g["networks"]
    assert t["networks"][f"cs-{app_id}-vpn"] == {"external": True, "name": f"cs-{app_id}-vpn"}


def test_a_member_without_sidecars_adds_nothing_to_the_tunnel():
    g = tunnel(member("qbittorrent"))["services"][vpn.SHARED_SERVICE]
    assert list(g["networks"]) == ["stackhull"]
    assert not any(s in g["environment"]["FIREWALL_OUTBOUND_SUBNETS"] for s in INNER)


@pytest.mark.parametrize("app_id", WITH_SIDECARS)
def test_the_vpn_off_render_is_unchanged_and_has_no_internal_network(app_id):
    doc = yaml.safe_load(render_app_off(app_id).compose_yaml)
    assert list(doc["networks"]) == ["stackhull"]
    for svc in doc["services"].values():
        assert list(svc["networks"]) == ["stackhull"]


def render_app_off(app_id):
    m = manifest(app_id)
    settings = Settings.model_validate(SETTINGS)
    ctx = RenderContext(settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        exposure="lan", binds=desired_binds(m, {}, "lan", settings), vpn_subnets=INNER)  # fmt: skip
    return render_app(m, ctx, {})


def test_a_sidecar_that_publishes_a_port_is_refused():
    m = manifest("paperless")
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": WG}
    binds = [*desired_binds(m, options, "lan", settings),
             HostBind("tcp", 16379, "v4", "0.0.0.0", "redis", 6379)]  # fmt: skip
    ctx = RenderContext(settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        options=options, exposure="lan", binds=binds, vpn_subnets=INNER,
                        vpn_secrets=frozenset({"wireguard_private_key"}))  # fmt: skip
    with pytest.raises(RenderError, match="sidecar redis cannot be isolated"):
        render_app(m, ctx, {})
