"""CortenDesk as a remote-desktop member with a recipe from BetterDesk."""

from __future__ import annotations

import re

from stackhull.apps.registry import Registry
from stackhull.apps.switch import members, recipe

MAIN = Registry.load().get("cortendesk").containers.main


def test_it_joins_the_remote_desktop_group_beside_betterdesk():
    reg = Registry.load()
    sw = reg.get("cortendesk").switch
    assert sw is not None and sw.group == "remote-desktop" and sw.exclusive is True
    assert {"betterdesk", "cortendesk"} <= set(members(reg, "remote-desktop"))


def test_the_published_ports_are_exactly_what_clients_need():
    got = sorted((p.container, p.proto, p.forward) for p in MAIN.ports)
    assert got == [(21115, "tcp", "required"), (21116, "tcp", "required"),
                   (21116, "udp", "required"), (21117, "tcp", "required")]  # fmt: skip
    assert all(p.default_host == p.container for p in MAIN.ports)  # no 21118/21119, no console port
    assert MAIN.web_port == 8080


def test_the_pin_is_an_exact_release_and_the_next_major_is_blocked():
    assert re.fullmatch(r"\d+\.\d+\.\d+", MAIN.tag)
    assert MAIN.image == "ghcr.io/marcpope/cortendesk"
    assert MAIN.update is not None and MAIN.update.blocks
    assert MAIN.update.blocks[0].from_below == "2.0.0"


def test_it_is_outside_the_vpn_with_a_reason():
    assert Registry.load().get("cortendesk").vpn_unsupported


def test_the_betterdesk_recipe_carries_the_key_pair_only():
    reg = Registry.load()
    r = recipe(reg, "betterdesk", "cortendesk")
    assert r is not None and r.hook is False
    by_src = {f.src: f for f in r.files}
    # BetterDesk's db_v2.sqlite3 also holds console password hashes, TOTP secrets and API tokens
    assert set(by_src) == {"server/id_ed25519", "server/id_ed25519.pub"}
    assert all(f.required for f in r.files)
    assert all(f.kind == "file" and f.dst.startswith("rustdesk/") for f in r.files)
    assert set(r.carries) == {"server key pair"}
    assert set(r.drops) == {"device list (devices re-register)", "console accounts", "address book", "audit logs"}
    back = recipe(reg, "cortendesk", "betterdesk")  # the way back carries the key pair only too
    assert back is not None and back.hook is False and set(back.carries) == {"server key pair"}
    assert [(f.src, f.dst, f.required) for f in back.files] == [
        ("rustdesk/id_ed25519", "server/id_ed25519", True), ("rustdesk/id_ed25519.pub", "server/id_ed25519.pub", True)]


def test_every_recipe_destination_is_inside_the_apps_own_config_mount():
    m = Registry.load().get("cortendesk")
    roots = [x for x in MAIN.mounts if x.kind == "config"]
    assert [(x.subpath, x.target) for x in roots] == [(None, "/data")]
    for f in m.switch.from_["betterdesk"].files:
        assert not f.dst.startswith("/") and ".." not in f.dst.split("/")
