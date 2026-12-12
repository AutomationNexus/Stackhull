"""The ``net.wildcard_published`` doctor check (warn, doctor only, names and ports only)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _forward_helpers import bind
from _render_helpers import SETTINGS

from stackhull.apps.registry import Registry
from stackhull.core import checks
from stackhull.core.settings import Settings
from stackhull.lifecycle import records
from stackhull.net import preflight

BUNDLED = Registry.load()
PUB4 = "192.168.1.5"
KEYS = ["legacy", "drift", "wildcard", "p2p", "required_published", "host_network"]


def settings(**net):
    return Settings.model_validate({**SETTINGS, "network": {**SETTINGS["network"], **net}})


class Reg:
    """The bundled catalog plus fixture manifests."""

    def __init__(self, extra=None):
        self.extra = extra or {}

    def get(self, app_id):
        return self.extra[app_id] if app_id in self.extra else BUNDLED.get(app_id)


@pytest.fixture
def env(fresh_db, state_dir):
    db = fresh_db(state_dir.db)

    def put(app_id, exposure, *rows, legacy=False, options=None):
        records.upsert_app(db, app_id, options=options or {}, exposure=exposure, auth_mode="sso")
        records.mark_installed(db, app_id, 1)
        if legacy:
            records.set_publish_legacy(db, app_id, True)
        for container, cport, proto, family, ip, port in rows:
            bind(SimpleNamespace(db=db), app_id, container, cport, proto, host_port=port, host_ip=ip, family=family)

    def run(s=None, extra=None, db_=db):
        ctx = SimpleNamespace(db=db_, settings=s or settings(), registry=Reg(extra))
        return preflight.check_wildcard_published(ctx)

    return SimpleNamespace(put=put, run=run, db=db)


SFTP = ("main", 2222, "tcp", "v4", "0.0.0.0", 2222)


def test_legacy_lists_an_internal_app_with_grandfathered_rows(env):
    env.put("sftpgo", "internal", SFTP, ("main", 2222, "tcp", "v6", "::", 2222), legacy=True)
    res = env.run()
    assert res.status == "warn" and res.id == "net.wildcard_published"
    assert res.data["legacy"] == [{"app": "sftpgo", "port": 2222, "proto": "tcp", "families": ["v4", "v6"]}]
    assert res.data["drift"] == []
    assert "cs app close-ports" in res.hint and "sftpgo" in res.summary


def test_drift_lists_an_internal_app_whose_redeploy_is_pending(env):
    env.put("sftpgo", "internal", SFTP)
    res = env.run()
    assert res.data["drift"] == [{"app": "sftpgo", "port": 2222, "proto": "tcp", "families": ["v4"]}]
    assert res.data["legacy"] == [] and "cs redeploy" in res.hint


def test_wildcard_needs_a_publish_address_and_a_wildcard_row(env):
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "0.0.0.0", 80))
    assert env.run() is None  # no publish address: the wildcard is the rule
    res = env.run(settings(publish_ip_v4=PUB4))
    assert res.data["wildcard"] == [{"app": "heimdall", "port": 80, "proto": "tcp", "families": ["v4"]}]
    assert PUB4 in res.hint and PUB4 not in json.dumps(res.data)
    env.db.connection().execute("UPDATE ports SET host_ip = ?", (PUB4,))
    assert env.run(settings(publish_ip_v4=PUB4)) is None  # already on the address


def test_p2p_lists_a_shared_vpn_member_that_publishes_the_p2p_port(env):
    rows = [("main", 42069, "tcp", "v4", "0.0.0.0", 42069)]
    env.put("qbittorrent", "lan", *rows, options={"vpn": {"enabled": True, "mode": "shared"}})
    res = env.run()
    assert res.data["p2p"] == [{"app": "qbittorrent", "port": 42069, "proto": "tcp"}]
    off = env.db.connection()
    off.execute("UPDATE apps SET options_json = '{}'")
    assert env.run() is None  # off the VPN the port follows the exposure


def test_required_published_lists_an_internal_row_of_a_required_forward_port_only(env):
    env.put("sftpgo", "internal", SFTP, legacy=True)
    res = env.run()
    assert res.data["required_published"] == [{"app": "sftpgo", "port": 2222, "proto": "tcp"}]
    assert "move the app to lan/domain first" in res.hint
    env.db.connection().execute("DELETE FROM ports")
    assert env.run() is None  # a manifest-only required port with no row is not listed


def test_a_lan_app_is_not_a_required_published_entry(env):
    env.put("sftpgo", "lan", SFTP)
    assert env.run() is None


def test_host_network_lists_a_custom_host_network_app_as_information(env):
    main = SimpleNamespace(network_mode="host", web_port=8123, ports=[])
    custom = SimpleNamespace(group="custom", all_containers={"main": main})
    env.put("mycustom", "internal")
    res = env.run(extra={"mycustom": custom})
    assert res.status == "ok" and res.data["host_network"] == [{"app": "mycustom", "port": 8123, "proto": "tcp"}]


def test_a_clean_baseline_is_silent_and_a_missing_db_is_none(env):
    assert env.run() is None
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "0.0.0.0", 80))
    assert env.run() is None
    assert preflight.check_wildcard_published(SimpleNamespace(db=None, settings=settings(), registry=None)) is None


def test_the_detail_has_six_keys_two_shapes_and_no_address(env):
    env.put("sftpgo", "internal", SFTP, ("main", 2222, "tcp", "v6", "2001:db8::7", 2223), legacy=True)
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "0.0.0.0", 80))
    res = env.run(settings(publish_ip_v4=PUB4))
    assert list(res.data) == KEYS
    for k in KEYS[:3]:
        assert all(set(e) == {"app", "port", "proto", "families"} for e in res.data[k])
    for k in KEYS[3:]:
        assert all(set(e) == {"app", "port", "proto"} for e in res.data[k])
    blob = json.dumps(res.data)
    assert "0.0.0.0" not in blob and "2001:db8" not in blob and PUB4 not in blob


def test_it_is_registered_for_the_doctor_only_at_order_43():
    reg = checks._REGISTRY["net.wildcard_published"]
    assert reg.phases == {"doctor"} and reg.order == 43 and reg.fn is preflight.check_wildcard_published
    assert reg.order > checks._REGISTRY["vpn.port_forward"].order


# -- fix round 1: exempt rows, remapped ports, an old publish address, an explicit operator bind


def test_exempt_rows_are_not_listed_while_the_wildcard_is_their_rule(env):
    env.put("sftpgo", "domain", SFTP, ("main", 1111, "tcp", "v4", PUB4, 1111))
    env.put("traefik", "lan", ("main", 80, "tcp", "v4", "0.0.0.0", 80))
    assert env.run(settings(publish_ip_v4=PUB4)) is None  # forward: required and the edge stay wildcard


def test_a_row_on_an_old_publish_address_is_listed(env):
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "192.168.1.6", 80))
    res = env.run(settings(publish_ip_v4=PUB4))
    assert res.data["wildcard"] == [{"app": "heimdall", "port": 80, "proto": "tcp", "families": ["v4"]}]
    assert "do not bind the publish address" in res.summary and "shared-VPN members" in res.hint


@pytest.mark.parametrize("ip", ["0.0.0.0", "192.168.1.9"])
def test_an_explicit_operator_bind_ip_is_never_reported(env, ip):
    entry = {"container": "main", "container_port": 80, "proto": "tcp", "host_port": 80, "host_ip_v4": ip}
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", ip, 80), options={"network": {"binds": [entry]}})
    assert env.run(settings(publish_ip_v4=PUB4)) is None


def test_a_remapped_shared_vpn_p2p_port_is_matched_by_its_manifest_port(env, monkeypatch):
    from stackhull.apps import vpn

    monkeypatch.setattr(vpn, "moves", lambda m, o: {42069: 52069})  # the stored container port is the remapped one
    opts = {"vpn": {"enabled": True, "mode": "shared"}}
    env.put("qbittorrent", "lan", ("main", 52069, "tcp", "v4", "0.0.0.0", 42069), options=opts)
    res = env.run()
    assert res.data["p2p"] == [{"app": "qbittorrent", "port": 42069, "proto": "tcp"}]


# -- fix round 2: canonical explicit IPs, tcp/udp on one port, a host-network app with no port


def _entry(ip_key, ip, proto="tcp", port=80):
    return {"container": "main", "container_port": port, "proto": proto, "host_port": port, ip_key: ip}


def test_a_non_canonical_explicit_v6_address_is_matched_by_its_canonical_row(env):
    entry = _entry("host_ip_v6", "2001:DB8:30::0009")
    env.put("heimdall", "lan", ("main", 80, "tcp", "v6", "2001:db8:30::9", 80), options={"network": {"binds": [entry]}})
    assert env.run(settings(publish_ip_v6="2001:db8:30::5")) is None


def test_a_padded_explicit_v4_address_is_matched_by_its_canonical_row(env):
    entry = _entry("host_ip_v4", " 192.168.1.9")
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "192.168.1.9", 80), options={"network": {"binds": [entry]}})
    assert env.run(settings(publish_ip_v4=PUB4)) is None


def test_a_tcp_and_a_udp_bind_on_one_port_keep_their_own_explicit_ips(env):
    binds = [_entry("host_ip_v4", "192.168.1.8", "tcp", 53), _entry("host_ip_v4", "192.168.1.9", "udp", 53)]
    env.put("adguard", "lan", ("main", 53, "tcp", "v4", "192.168.1.8", 53), ("main", 53, "udp", "v4", "192.168.1.9", 53),
            options={"network": {"binds": binds}})
    res = env.run(settings(publish_ip_v4=PUB4))
    assert res is None or res.data["wildcard"] == []


def test_a_host_network_app_with_no_port_omits_the_port(env):
    main = SimpleNamespace(network_mode="host", web_port=None, ports=[])
    custom = SimpleNamespace(group="custom", all_containers={"main": main})
    env.put("mycustom", "internal")
    res = env.run(extra={"mycustom": custom})
    assert res.data["host_network"] == [{"app": "mycustom", "proto": "tcp"}]


def test_the_message_without_a_publish_address_names_the_expected_address(env):
    env.put("heimdall", "lan", ("main", 80, "tcp", "v4", "192.168.1.6", 80))
    res = env.run(settings())
    assert "their expected address" in res.summary and "publish address" not in res.summary
    assert "Redeploy them to bind their expected address" in res.hint
