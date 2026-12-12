"""WP-89: listeners an image opens but no route, probe or bind uses count in the shared-VPN clash check.

Campaign D leg (b): heimdall's php-fpm (127.0.0.1:9000), snappymail's php-fpm (9000) and portainer's web server
(9000) shared one namespace, and the join was accepted because only portainer's 9000 was visible. One namespace
has one loopback, so a 127.0.0.1 listener clashes too. Portainer moves to 9010 by its ``--bind`` flag on the
shared VPN; heimdall's and snappymail's php-fpm are set in files, so the second of the two is refused.
"""

from __future__ import annotations

import pytest
import yaml
from test_render_vpn import WG, compare, services
from test_vpn_every_app import BUNDLED, SHARED, manifest, member, render, tunnel

from stackhull.apps import vpn
from stackhull.apps.manifest import ManifestError, load_manifest

OFF = {"enabled": False}
PHP_FPM = ("heimdall", "snappymail")


def shared(app_id):
    return vpn.main_ports(manifest(app_id), shared=True)


@pytest.mark.parametrize(("app_id", "hidden"), [
    ("heimdall", {443, 9000}), ("snappymail", {9000}), ("trawl", {8192}),
    ("plex", {8324, 32401, 32410, 32412, 32413, 32414, 32469, 32600})])  # fmt: skip
def test_the_reviewed_hidden_listeners_are_declared(app_id, hidden):
    assert hidden <= set(manifest(app_id).containers.main.listens)
    assert hidden <= shared(app_id) and hidden <= vpn.main_ports(manifest(app_id))  # every mode, never moved


@pytest.mark.parametrize(("first", "second"), [PHP_FPM, PHP_FPM[::-1]])
def test_heimdall_and_snappymail_are_refused_on_9000_in_either_order(first, second):
    bad = vpn.clashes(manifest(second), {first: shared(first)})
    assert bad == [("vpn.mode", f"port 9000 is also used by {first}, which is on the shared VPN; {second} cannot join it: use the app's alternate port (vpn_shared.ports) or turn this app's VPN off")]


@pytest.mark.parametrize("other", PHP_FPM)
def test_portainer_and_a_php_fpm_app_share_the_tunnel_in_either_order(other):
    assert vpn.clashes(manifest("portainer"), {other: shared(other)}) == []
    assert vpn.clashes(manifest(other), {"portainer": shared("portainer")}) == []
    assert shared("portainer") == {8000, 9010, 9443} and 9000 in vpn.main_ports(manifest("portainer"))
    tunnel(member("portainer"), member(other))  # renders: no port the two share


def test_portainer_binds_9010_on_the_shared_vpn_only():
    m = manifest("portainer")
    base = list(m.containers.main.command)
    moved = vpn.effective(m, {"vpn": SHARED})
    assert (moved.http_port, moved.health.probe().port, moved.containers.main.web_port) == (9010, 9010, 9010)
    assert tuple(moved.containers.main.listens) == (8000, 9443)  # the Edge tunnel and HTTPS stay
    svc = services(render("portainer", SHARED, exposure="domain"))["portainer"]
    assert svc["command"] == [*base, "--bind", ":9010"]
    assert services(render("portainer", OFF, exposure="domain"))["portainer"]["command"] == base
    assert services(render("portainer", WG, exposure="domain"))["portainer"]["command"] == svc["command"]  # D22
    compare("portainer-vpn-shared", render("portainer", SHARED, exposure="domain").compose_yaml)


def test_portainers_route_follows_its_moved_port():
    from _render_helpers import settings as make_settings

    from stackhull.render.traefik import AppEdge, render_edge

    m = vpn.effective(manifest("portainer"), {"vpn": SHARED})
    out = render_edge(make_settings(), [AppEdge(m, "domain", "app")], ("172.30.0.1", 8800))
    text = next(v for k, v in out.files.items() if k.endswith("portainer.yml"))
    assert yaml.safe_load(text)["http"]["services"]["app-portainer"]["loadBalancer"]["servers"] == [
        {"url": "http://portainer:9010"}]  # fmt: skip


@pytest.mark.parametrize(("edit", "why"), [
    (("    command: [--admin-password-file, /credentials/portainer.pass]\n", ""), "needs containers.main.command"),
    (('args: [--bind, ":9010"]', "args: []"), "needs env or args"),
    (('args: [--bind, ":9010"]', 'args: ["--bind={{ x }}"]'), "literal")])  # fmt: skip
def test_vpn_shared_args_are_checked(tmp_path, edit, why):
    text = (BUNDLED / "portainer" / "app.yml").read_text(encoding="utf-8")
    assert edit[0] in text
    (tmp_path / "app.yml").write_text(text.replace(*edit), encoding="utf-8")
    with pytest.raises(ManifestError, match=why):
        load_manifest(tmp_path / "app.yml")
