"""RustDesk Server as a remote-desktop member with key-pair-only recipes."""

from __future__ import annotations

import re

import pytest
from _forward_helpers import widen, with_domain
from _panel_helpers import install

from stackhull.apps.registry import Registry
from stackhull.apps.switch import members, recipe
from stackhull.dns import desired
from stackhull.render.traefik import AppEdge, render_edge

M = Registry.load().get("rustdesk")


def test_it_joins_the_remote_desktop_group():
    reg = Registry.load()
    assert M.switch is not None and M.switch.group == "remote-desktop" and M.switch.exclusive is True
    assert {"betterdesk", "cortendesk", "rustdesk"} <= set(members(reg, "remote-desktop"))
    assert M.vpn_unsupported


def test_two_containers_and_the_published_ports():
    assert M.containers.main.command == ("hbbs",) and M.sidecars["relay"].command == ("hbbr",)
    assert M.containers.main.image == M.sidecars["relay"].image == "rustdesk/rustdesk-server"
    assert M.containers.main.tag == M.sidecars["relay"].tag
    assert re.fullmatch(r"\d+\.\d+\.\d+", M.containers.main.tag)
    got = sorted((p.container, p.proto, p.forward) for c in M.all_containers.values() for p in c.ports)
    assert got == [(21115, "tcp", "required"), (21116, "tcp", "required"),
                   (21116, "udp", "required"), (21117, "tcp", "required")]  # fmt: skip
    assert M.containers.main.web_port is None  # no 21118/21119, no console
    assert M.health is not None and M.health.tcp is not None and M.health.tcp.port == 21116
    assert M.exposure.allowed == ("internal", "lan")


def test_both_containers_share_the_key_directory():
    for c in M.all_containers.values():
        assert [(x.kind, x.subpath, x.target) for x in c.mounts] == [("config", "server", "/root")]
        assert c.env["KEY"] == "_"  # encrypted connections only


@pytest.mark.parametrize("source", ["betterdesk", "cortendesk"])
def test_the_recipes_carry_the_key_pair_only(source):
    r = recipe(Registry.load(), source, "rustdesk")
    assert r is not None and r.hook is False
    assert [f.src.rsplit("/", 1)[-1] for f in r.files] == ["id_ed25519", "id_ed25519.pub"]
    assert all(f.required and f.kind == "file" and f.dst.startswith("server/") for f in r.files)
    assert set(r.carries) == {"server key pair"}


def test_the_way_back_to_cortendesk_carries_the_key_pair_only():
    r = recipe(Registry.load(), "rustdesk", "cortendesk")
    assert r is not None and r.hook is False
    assert [(f.src, f.dst) for f in r.files] == [
        ("server/id_ed25519", "rustdesk/id_ed25519"), ("server/id_ed25519.pub", "rustdesk/id_ed25519.pub")]
    assert all(f.required for f in r.files)


def test_the_group_name_resolves_but_gets_no_router(bundled, monkeypatch):
    widen(monkeypatch)
    with_domain(bundled)
    install(bundled, "rustdesk", exposure="lan")
    import ipaddress

    from stackhull.dns import facts as F

    f = F.Facts(F.Fact("192.0.2.50", False), ipaddress.IPv6Address("2001:db8::1"), {(443, "tcp"): "ok"})
    names = {r.name for r in desired.desired_records(bundled, f).records}
    assert "desk.example.com" in names  # clients use it as the ID and relay host
    from stackhull.lifecycle.edge import edge_apps

    apps = [a for a in edge_apps(bundled) if a.manifest.id == "rustdesk"]
    assert apps and apps[0].extra_hosts == ("desk",)
    settings = bundled.settings.model_copy(
        update={"edge": bundled.settings.edge.model_copy(update={"domain": "example.com"})})
    out = render_edge(settings, [AppEdge(M, "lan", "app", extra_hosts=("desk",))], ("172.30.0.1", 8800))
    assert not any("rustdesk" in n for n in out.files)  # a member without a web port has no router
