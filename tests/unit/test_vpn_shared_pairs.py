"""Firefox and paperless move on the shared VPN, so every VPN-capable app can share one tunnel.

chrome keeps Selkies' defaults and firefox moves its ports by env (its X display is first-come); portainer keeps 8000 and
paperless moves its web server by ``PAPERLESS_PORT``. Both moves apply in shared mode only.
in every mode (operator decision 2026-11-04), so crossseed keeps 2468 and the two never clash.
"""

from __future__ import annotations

import pytest
from test_render_vpn import WG, services
from test_vpn_every_app import SHARED, manifest, member, render, tunnel

from stackhull.apps import vpn
from stackhull.apps.registry import Registry

SELKIES = {"CUSTOM_PORT": "3010", "CUSTOM_HTTPS_PORT": "3011"}
OFF = {"enabled": False}


def vpn_apps():
    return [m for m in Registry.load().all() if "vpn" in m.capabilities]


def test_every_vpn_capable_app_but_one_php_fpm_app_can_be_a_shared_member_at_once():
    apps = vpn_apps()
    ports = {m.id: vpn.main_ports(m, shared=True) for m in apps}
    assert {"chrome", "firefox", "paperless", "portainer"} <= set(ports)
    for m in apps:
        # heimdall and snappymail both run php-fpm on 9000, which neither can move: one of them is refused
        others = {a: p for a, p in ports.items() if a not in (m.id, "snappymail" if m.id != "snappymail" else "heimdall")}
        assert vpn.clashes(m, others) == [], m.id  # the 422 on vpn.mode a join would get
        assert vpn.problems(m, SHARED, False) == [], m.id
    g = tunnel(*(member(a) for a in ("chrome", "firefox", "paperless", "portainer")))
    env = g["services"][vpn.SHARED_SERVICE]["environment"]
    assert {k: env[k] for k in vpn.MOVED_LISTENERS} == vpn.MOVED_LISTENERS  # portainer's 8000, not paperless'


# --- firefox -----------------------------------------------------------------------------------------------


def test_firefox_moves_its_selkies_ports_and_chrome_keeps_its_own():
    ff, chrome = manifest("firefox"), manifest("chrome")
    assert chrome.vpn_shared is None and vpn.main_ports(chrome, shared=True) == {3000, 3001, 8082}
    moved = vpn.effective(ff, {"vpn": SHARED})
    main = moved.containers.main
    assert {k: main.env[k] for k in SELKIES} == SELKIES
    assert (main.web_port, moved.health.probe().port, tuple(main.listens)) == (3011, 3011, (3010,))
    http = moved.routes.http
    assert (http.port, http.backend_scheme, http.tls_verify) == (3011, "https", False)
    assert vpn.main_ports(ff, shared=True) == {3010, 3011}
    assert vpn.clashes(ff, {"chrome": vpn.main_ports(chrome, shared=True)}) == []
    assert vpn.clashes(chrome, {"firefox": vpn.main_ports(ff, shared=True)}) == []


def test_firefoxs_shared_render_carries_the_two_port_env_vars_and_its_other_renders_none():
    shared = services(render("firefox", SHARED, exposure="domain"))["firefox"]["environment"]
    assert {k: shared[k] for k in SELKIES} == SELKIES
    env = services(render("firefox", OFF, exposure="domain"))["firefox"]["environment"]
    assert not set(SELKIES) & set(env)
    assert services(render("firefox", WG, exposure="domain"))["firefox"]["environment"] == shared  # own is shared
    assert vpn.moves(manifest("firefox"), {"vpn": OFF}) == {} and vpn.moves(manifest("firefox"), {}) == {}


# --- paperless ----------------------------------------------------------------------------------------------


def test_paperless_moves_to_8010_and_drops_its_image_healthcheck_on_the_shared_vpn_only():
    m = manifest("paperless")
    assert vpn.moves(m, {"vpn": OFF}) == {} and vpn.moves(m, {}) == {}
    assert vpn.moves(m, {"vpn": WG}) == {8000: 8010}  # an old own group is on the shared VPN too
    moved = vpn.effective(m, {"vpn": SHARED})
    main = moved.containers.main
    assert (moved.http_port, moved.health.probe().port, main.web_port, main.env["PAPERLESS_PORT"]) == (8010, 8010, 8010, "8010")
    assert main.image_healthcheck == "disable"  # the image HEALTHCHECK curls a hard-coded localhost:8000
    assert vpn.main_ports(m, shared=True) == {8010} and not vpn.moves_listeners(vpn.main_ports(m, shared=True))
    svc = services(render("paperless", SHARED, exposure="domain"))["paperless"]
    assert svc["environment"]["PAPERLESS_PORT"] == "8010" and svc["healthcheck"] == {"disable": True}
    off = services(render("paperless", OFF, exposure="domain"))["paperless"]
    assert "PAPERLESS_PORT" not in off["environment"] and "healthcheck" not in off


def test_paperless_and_portainer_share_the_tunnel_and_portainer_keeps_8000():
    pt, pl = manifest("portainer"), manifest("paperless")
    assert tuple(pt.containers.main.listens) == (8000, 9443) and 8000 not in pt.vpn_shared.ports  # only 9000 moves
    assert vpn.clashes(pl, {"portainer": vpn.main_ports(pt, shared=True)}) == []
    assert vpn.clashes(pt, {"paperless": vpn.main_ports(pl, shared=True)}) == []


@pytest.mark.parametrize(("app_id", "moved"), [("paperless", False), ("portainer", True), ("stash", True)])
def test_the_shared_tunnel_moves_gluetuns_listeners_only_for_a_member_still_on_a_reserved_port(app_id, moved):
    g = tunnel(member("prowlarr"), member(app_id))["services"][vpn.SHARED_SERVICE]["environment"]
    if moved:
        assert {k: g[k] for k in vpn.MOVED_LISTENERS} == vpn.MOVED_LISTENERS
    else:
        assert g["HTTP_CONTROL_SERVER_ADDRESS"] == "127.0.0.1:8000" and "HEALTH_SERVER_ADDRESS" not in g
