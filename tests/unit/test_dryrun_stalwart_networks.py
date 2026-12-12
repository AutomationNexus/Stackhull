"""The dry-run compares v1's Stalwart ``trusted-networks`` (global and per-listener keys)."""

from __future__ import annotations

from test_migrate_dryrun import build_v1, codes, go, section
from v1_fixture import add_app


def stalwart(tmp_path, toml):
    fx = build_v1(tmp_path)
    cfg = fx.config_root / "Stalwart"
    cfg.mkdir()
    (cfg / "config.toml").write_text(toml, encoding="utf-8")
    add_app(fx, "Stalwart", mounts=((cfg, "/opt/stalwart"),))
    return go(fx, tmp_path)


def test_listener_keys_are_read_and_a_wider_network_blocks(tmp_path):
    rep = stalwart(tmp_path, 'server.listener.smtp.proxy.trusted-networks = ["10.8.0.0/16"]\n')
    assert rep.plan.v1_values["stalwart_trusted_networks"] == ["10.8.0.0/16"]
    assert "stalwart_trusted_networks" in codes(rep)
    assert section(rep, 4).data["stalwart_trusted_networks"]["ok"] is False


def test_listener_networks_inside_the_rendered_set_pass(tmp_path):
    rep = stalwart(
        tmp_path,
        'server.listener.smtp.proxy.trusted-networks = ["172.30.0.0/24"]\n'
        'server.listener.imaptls.proxy.trusted-networks = ["172.30.0.0/24", "2001:db8:30::/80"]\n',
    )
    assert "stalwart_trusted_networks" not in codes(rep)
    assert section(rep, 4).data["stalwart_trusted_networks"]["ok"] is True


def test_no_trusted_networks_is_ok(tmp_path):
    rep = stalwart(tmp_path, 'server.hostname = "mail"\n')
    assert "stalwart_trusted_networks" not in codes(rep)


def test_the_added_networks_are_the_adopted_bridge_subnets(tmp_path):
    """v1 Stalwart has no trusted-networks keys, so the redesign's additions are the bridge's own subnets."""
    from v1_fixture import V4, V6

    rep = stalwart(tmp_path, 'server.hostname = "mail"\n')
    s4 = section(rep, 4).data
    st = s4["stalwart_trusted_networks"]
    assert st["v1"] == [] and st["ok"] is True
    assert st["added"] == st["rendered"] == s4["network"]["derived_trusted_proxy_cidrs"] == [V4, V6]


def test_the_numbered_form_is_read_as_a_list(tmp_path):
    """v1 writes ``trusted-networks.0000``; it is compared, not ignored."""
    rep = stalwart(
        tmp_path,
        'server.listener.smtp.proxy.trusted-networks.0000 = "172.30.0.0/24"\n'
        'server.listener.smtp.proxy.trusted-networks.0001 = "10.8.0.0/16"\n',
    )
    assert rep.plan.v1_values["stalwart_trusted_networks"] == ["172.30.0.0/24", "10.8.0.0/16"]
    assert "stalwart_trusted_networks" in codes(rep)
