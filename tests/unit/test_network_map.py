"""``lifecycle.network_map.build`` — the configured picture, its helpers, its redaction and its cost."""

from __future__ import annotations

import json
import time
import zlib
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from _cli_helpers import build_runtime, configure

from stackhull.apps.manifest import parse_manifest
from stackhull.core import redaction
from stackhull.core.db import now_iso
from stackhull.lifecycle import net_grants, network_map, records, stack_net

CORE = "stackhull"
DB_CALL_BOUND = 1386  # measured 924 calls for 60 apps (2 binds, 1 link each, 3 grants) plus a 50% margin


def _write(root, app_id: str, group: str, *, caps: tuple[str, ...] = (), main: dict | None = None) -> None:
    doc = {
        "id": app_id, "name": app_id, "group": group, "manifest_version": 1,
        "capabilities": list(caps),
        "containers": {"main": {"image": f"example.com/{app_id}", "tag": "1", "runs_as": "image",
                                "web_port": 20000 + zlib.crc32(app_id.encode()) % 10000, **(main or {})}},
        "exposure": {"default": "internal", "allowed": ["internal", "domain"]},
        "health": {"http": {"container": "main", "port": 1, "path": "/"}, "timeout": 3},
    }
    d = root / app_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "app.yml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def _install(rt, app_id: str, options: dict | None = None) -> None:
    records.upsert_app(rt.db, app_id, options=options or {}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)


@pytest.fixture
def rt(state_dir, tmp_path):
    root = tmp_path / "apps"
    _write(root, "firefox", "remote", main={"extra_hosts": [{"name": "plex", "target": "plex"}]})
    _write(root, "rustdesk", "remote")
    _write(root, "plex", "media")
    _write(root, "qbittorrent", "downloads", caps=("vpn",),
           main={"ports": [{"container": 6881, "proto": "tcp", "default_host": None, "p2p": True},
                           {"container": 6882, "proto": "tcp", "default_host": 6882}]})
    _write(root, "loki", "observe", main={"link_networks": ["observe"]})
    _write(root, "ntfy", "remote", main={"link_networks": ["observe"]})  # declares it, installed per test
    _write(root, "traefik", "builtin")
    out = configure(build_runtime(state_dir, tmp_path))
    stack_net.allocate_all(out)
    stack_net.ensure_all(out, None)
    stack_net.set_phase(out.db, "done")
    for app_id in ("firefox", "plex", "qbittorrent", "loki", "traefik"):
        _install(out, app_id)
    for app_id, group in (("firefox", "remote"), ("plex", "media"), ("qbittorrent", "downloads"),
                          ("loki", "observe")):
        stack_net.set_app_state(out.db, app_id, group, f"cs-{group}", "segmented")
    yield out
    out.db.close()


@pytest.fixture
def legacy(state_dir, tmp_path):
    root = tmp_path / "apps"
    _write(root, "firefox", "remote")
    _write(root, "plex", "media")
    out = configure(build_runtime(state_dir, tmp_path))
    for app_id in ("firefox", "plex"):
        _install(out, app_id)
    yield out
    out.db.close()


def _apps(body):
    return {a["id"]: a for a in body["apps"]}


def _nets(body):
    return {n["name"]: n for n in body["networks"]}


def _vias(app):
    return {(mb["network"], mb["via"]) for mb in app["memberships"]}


def _link(rt, consumer, provider, *, mode="auto", status="ok", capability=None):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO links(consumer, provider, capability, mode, status) VALUES (?,?,?,?,?)",
                     (consumer, provider, capability or f"cap-{provider}", mode, status))  # fmt: skip


def _when(minutes: int) -> str:
    at = datetime.now(UTC) + timedelta(minutes=minutes)
    return at.isoformat(timespec="seconds").replace("+00:00", "Z")


def _grant(rt, tool, app, network, *, minutes=60, revoked=False) -> int:
    with rt.db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO net_grants(tool, app, network, expires_at, created_at, actor, revoked_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (tool, app, network, _when(minutes), now_iso(), "operator", now_iso() if revoked else None))
    return int(cur.lastrowid)


def _port_row(rt, app_id, container, port, proto, family, host_ip, host_port):
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (app_id, container, port, proto, family, host_ip, host_port, now_iso()))


# -- 2. a segmented host ------------------------------------------------------------------------


def test_a_segmented_host_lists_core_and_stack_networks(rt):
    body = network_map.build(rt)
    nets = _nets(body)
    assert (body["core"], body["phase"], body["errors"]) == (CORE, "done", [])
    assert nets[CORE]["kind"] == "core" and nets[CORE]["home_apps"] == ["traefik"]
    for name, stack in (("cs-remote", "remote"), ("cs-media", "media")):
        row = nets[name]
        assert (row["kind"], row["stack"]) == ("stack", stack)
        assert row["v4_subnet"].endswith("/24") and row["v6_subnet"].startswith("2001:db8:")
    apps = _apps(body)
    assert (apps["firefox"]["home"], apps["firefox"]["segment"]) == ("cs-remote", "segmented")
    assert (apps["plex"]["home"], apps["plex"]["segment"]) == ("cs-media", "segmented")
    assert nets["cs-remote"]["home_apps"] == ["firefox"]
    assert nets["cs-media"]["home_apps"] == ["plex"]


# -- 3. a legacy host ---------------------------------------------------------------------------


def test_a_legacy_host_keeps_every_app_on_core(legacy):
    body = network_map.build(legacy)
    assert [n["name"] for n in body["networks"]] == [CORE]
    assert body["networks"][0]["kind"] == "core"
    assert (body["phase"], body["errors"]) == ("pending", [])
    for app in body["apps"]:
        assert app["home"] == CORE and app["segment"] is None


# -- 4. live joins: links -----------------------------------------------------------------------


def test_a_link_joins_the_consumer_to_the_providers_stack(rt):
    _link(rt, "qbittorrent", "plex")
    body = network_map.build(rt)
    found = [mb for mb in _apps(body)["qbittorrent"]["memberships"] if mb["via"] == "provider"]
    assert found == [{"network": "cs-media", "via": "provider", "live": True, "provider": "plex",
                      "grant_id": None, "expires_at": None, "seconds_left": None}]
    assert "qbittorrent" in _nets(body)["cs-media"]["visitors"]


def test_off_inactive_same_stack_and_custom_links_join_nothing(rt):
    _install(rt, "rustdesk")
    stack_net.set_app_state(rt.db, "rustdesk", "remote", "cs-remote", "segmented")
    custom = parse_manifest(yaml.safe_dump({
        "id": "customone", "name": "customone", "group": "custom", "manifest_version": 1,
        "containers": {"main": {"image": "example.com/customone", "tag": "1", "runs_as": "image"}},
        "exposure": {"default": "internal", "allowed": ["internal"]},
        "health": {"http": {"container": "main", "port": 1, "path": "/"}, "timeout": 3},
    }), "customone/app.yml")
    rt.registry.set_custom({"customone": custom})
    _install(rt, "customone")
    _link(rt, "qbittorrent", "plex", mode="off", capability="off")
    _link(rt, "qbittorrent", "plex", status="inactive", capability="inactive")
    _link(rt, "firefox", "rustdesk")  # the consumer's own stack: nothing to join
    _link(rt, "firefox", "customone")  # a custom provider contributes no join
    body = network_map.build(rt)
    for app_id in ("qbittorrent", "firefox"):
        assert not [mb for mb in _apps(body)[app_id]["memberships"] if mb["via"] == "provider"]
    for name in ("cs-media", "cs-remote", "cs-custom"):
        assert "qbittorrent" not in _nets(body)[name]["visitors"]


# -- 5. live joins: grants ----------------------------------------------------------------------


def test_an_active_grant_joins_the_tool_and_is_listed(rt):
    grant_id = _grant(rt, "firefox", "plex", "cs-media")
    body = network_map.build(rt)
    found = [mb for mb in _apps(body)["firefox"]["memberships"] if mb["via"] == "grant"]
    assert len(found) == 1
    assert found[0]["network"] == "cs-media" and found[0]["live"] is True
    assert found[0]["grant_id"] == grant_id and found[0]["seconds_left"] > 0 and found[0]["expires_at"]
    assert [(g["id"], g["tool"], g["app"], g["network"], g["reachable_apps"]) for g in body["grants"]] == [
        (grant_id, "firefox", "plex", "cs-media", ["plex"])]


def test_expired_revoked_and_own_home_grants_join_nothing(rt):
    _grant(rt, "firefox", "plex", "cs-media", minutes=-5)
    _grant(rt, "firefox", "plex", "cs-media", revoked=True)
    own = _grant(rt, "firefox", "plex", "cs-remote")  # the tool's own home: listed, but no membership
    body = network_map.build(rt)
    assert [g["id"] for g in body["grants"]] == [own]
    assert not [mb for mb in _apps(body)["firefox"]["memberships"] if mb["via"] == "grant"]


# -- 6. compose networks ------------------------------------------------------------------------


def test_link_net_extra_hosts_and_edge_are_compose_joins(rt):
    _install(rt, "ntfy")
    stack_net.set_app_state(rt.db, "ntfy", "remote", "cs-remote", "segmented")
    body = network_map.build(rt)
    nets, apps = _nets(body), _apps(body)
    assert nets["cs-observe"]["kind"] == "link"
    assert ("cs-observe", "link_net") in _vias(apps["ntfy"]) and "ntfy" in nets["cs-observe"]["visitors"]
    assert ("cs-media", "extra_hosts") in _vias(apps["firefox"])
    traefik = apps["traefik"]
    edge = {mb["network"] for mb in traefik["memberships"] if mb["via"] == "edge"}
    stack_nets = {n["name"] for n in body["networks"] if n["kind"] in ("stack", "link", "custom")}
    assert edge == stack_nets
    assert not any(mb["live"] for mb in traefik["memberships"])


# -- 7. the shared VPN --------------------------------------------------------------------------


def test_the_vpn_block_is_exact_and_carries_no_credential(rt):
    secret = "synthetic-wg-key-0123456789"
    rt.secrets.set("vpn.wireguard_private_key", secret, kind="password", owner_app="vpn")
    for app_id in ("firefox", "plex"):
        records.upsert_app(rt.db, app_id, options={"vpn": {"enabled": True}}, exposure="internal",
                           auth_mode="none")  # fmt: skip
    records.upsert_app(
        rt.db, "vpn", exposure="internal", auth_mode="none",
        options={"vpn": {"port_forwarding": True}, "members": ["firefox", "plex"]})  # as shared_vpn stores it
    body = network_map.build(rt)
    assert body["vpn"] == {"deployed": True, "members": ["firefox", "plex"],
                           "deployed_members": ["firefox", "plex"],
                           "networks": ["cs-media", "cs-remote"], "port_forwarding": True}  # fmt: skip
    apps = _apps(body)
    assert apps["firefox"]["vpn"] and ("cs-remote", "tunnel") in _vias(apps["firefox"])
    assert apps["plex"]["vpn"] and ("cs-media", "tunnel") in _vias(apps["plex"])
    assert secret not in json.dumps(body)


# -- 8. ports, wildcards, p2p and the publish addresses ------------------------------------------


def test_ports_flags_p2p_and_echo_the_publish_addresses(rt):
    _port_row(rt, "qbittorrent", "main", 6881, "tcp", "v4", "0.0.0.0", 6881)
    _port_row(rt, "qbittorrent", "main", 6881, "tcp", "v6", "::", 6881)
    _port_row(rt, "qbittorrent", "main", 6882, "tcp", "v4", "0.0.0.0", 6882)
    _port_row(rt, "plex", "main", 32400, "tcp", "v4", "192.0.2.10", 32400)
    _port_row(rt, "plex", "main", 32400, "tcp", "v6", "2001:db8:30::10", 32400)
    records.set_publish_legacy(rt.db, "plex", True)
    body = network_map.build(rt)
    apps = _apps(body)
    qbit = {(p["container_port"], p["family"]): p for p in apps["qbittorrent"]["ports"]}
    assert [qbit[(6881, "v4")]["wildcard"], qbit[(6881, "v6")]["wildcard"]] == [True, True]
    assert qbit[(6881, "v4")]["p2p"] is True and qbit[(6881, "v6")]["p2p"] is True
    assert qbit[(6882, "v4")]["p2p"] is False  # declared, but not a p2p port
    assert apps["qbittorrent"]["wildcard_published"] is True
    assert apps["plex"]["ports"][0]["wildcard"] is False and apps["plex"]["ports"][1]["wildcard"] is False
    assert apps["plex"]["wildcard_published"] is False and apps["plex"]["publish_legacy"] is True
    assert apps["firefox"]["publish_legacy"] is False
    assert body["host"] == {"publish_ip_v4": None, "publish_ip_v6": None}
    rt.store.update("network", {"publish_ip_v4": "192.0.2.10", "publish_ip_v6": "2001:db8:30::10"},
                    actor="operator")  # fmt: skip
    assert network_map.build(rt)["host"] == {"publish_ip_v4": "192.0.2.10",
                                             "publish_ip_v6": "2001:db8:30::10"}  # fmt: skip


def test_a_tunnel_with_a_deployed_member_is_deployed_and_an_empty_one_is_not(rt):
    records.upsert_app(rt.db, "qbittorrent", options={"vpn": {"enabled": True}}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    records.upsert_app(rt.db, "vpn", exposure="internal", auth_mode="none",
                       options={"vpn": {"provider": "example"}, "members": ["qbittorrent"]})  # fmt: skip
    assert network_map.build(rt)["vpn"]["deployed"] is True
    records.upsert_app(rt.db, "vpn", exposure="internal", auth_mode="none",
                       options={"vpn": {"provider": "example"}, "members": []})  # fmt: skip
    assert network_map.build(rt)["vpn"]["deployed"] is False


def test_a_vpn_member_has_the_tunnel_join_only_no_provider_or_grant(rt):
    records.upsert_app(rt.db, "qbittorrent", options={"vpn": {"enabled": True}}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    _link(rt, "qbittorrent", "plex")
    _grant(rt, "qbittorrent", "plex", "cs-media")
    mine = _apps(network_map.build(rt))["qbittorrent"]
    assert mine["vpn"] is True
    vias = {mb["via"] for mb in mine["memberships"]}
    assert "tunnel" in vias and not vias & {"provider", "grant"}


def test_cs_custom_is_kind_custom(rt):
    custom = parse_manifest(yaml.safe_dump({
        "id": "customone", "name": "customone", "group": "custom", "manifest_version": 1,
        "containers": {"main": {"image": "example.com/customone", "tag": "1", "runs_as": "image"}},
        "exposure": {"default": "internal", "allowed": ["internal"]},
        "health": {"http": {"container": "main", "port": 1, "path": "/"}, "timeout": 3},
    }), "customone/app.yml")
    rt.registry.set_custom({"customone": custom})
    stack_net.allocate_all(rt)
    row = _nets(network_map.build(rt))["cs-custom"]
    assert (row["kind"], row["stack"]) == ("custom", "custom")


def test_a_link_net_nobody_installed_declares_is_not_listed(rt):
    with rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0 WHERE id = ?", ("loki",))
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM stack_networks WHERE network = ?", ("cs-observe",))
    body = network_map.build(rt)  # ntfy (also declares observe) is in the catalog but not installed
    assert "loki" not in _apps(body) and "cs-observe" not in _nets(body)


def test_an_observe_app_shows_home_once_not_a_second_link_net_join(rt):
    loki = _apps(network_map.build(rt))["loki"]
    assert [mb["via"] for mb in loki["memberships"] if mb["network"] == "cs-observe"] == ["home"]


# -- 9. redaction -------------------------------------------------------------------------------


def _keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _keys(value)
    elif isinstance(node, list):
        for value in node:
            yield from _keys(value)


def test_no_secret_and_the_error_text_is_redacted_and_cut(rt):
    secret = "registered-secret-value-123456"
    assert redaction.register_secret_value(secret)
    try:
        stack_net.set_app_state(rt.db, "firefox", "remote", "cs-remote", "failed",
                                error=f"login failed password=hunter2 token abc123 {secret}")  # fmt: skip
        stack_net.set_app_state(rt.db, "plex", "media", "cs-media", "failed", error="x" * 2000)
        body = network_map.build(rt)
        text = json.dumps(body)
        rows = {r["app_id"]: r for r in body["segmentation"]["apps"]}
        assert secret not in text and "hunter2" not in text
        assert "password=****" in rows["firefox"]["last_error"]
        assert len(rows["plex"]["last_error"]) == network_map.LAST_ERROR_MAX
        assert not ({k.lower() for k in _keys(body)} & {"secret", "password", "token", "credential"})
    finally:
        redaction.reset()


# -- 10. no Docker ------------------------------------------------------------------------------


class _NoDocker:
    def __getattr__(self, name):
        raise AssertionError(f"the network map touched Docker (rt.docker.{name})")


def test_the_builder_never_touches_docker(rt):
    rt.docker = _NoDocker()
    body = network_map.build(rt)
    assert body["errors"] == [] and len(body["apps"]) == 5


# -- 11. one broken source degrades only its section --------------------------------------------


def test_a_broken_grant_source_empties_grants_only(rt, monkeypatch):
    _link(rt, "qbittorrent", "plex")

    def boom(db, now=None):
        raise RuntimeError("grants-db-secret-boom")

    monkeypatch.setattr(net_grants, "active", boom)
    body = network_map.build(rt)
    assert body["grants"] == []
    assert body["errors"] == [{"source": "grants", "message": "could not read grants"}]
    assert body["apps"] and body["networks"]
    assert "grants-db-secret-boom" not in json.dumps(body)
    assert ("cs-media", "provider") in _vias(_apps(body)["qbittorrent"])


def test_an_app_with_no_manifest_is_skipped_with_one_error(rt):
    _install(rt, "ghost")
    body = network_map.build(rt)
    assert "ghost" not in _apps(body)
    assert {"source": "app:ghost", "message": "could not read app:ghost"} in body["errors"]
    assert _apps(body)["firefox"]["home"] == "cs-remote"


# -- 13. deterministic --------------------------------------------------------------------------


def test_two_calls_are_equal_apart_from_the_stamp_and_every_list_is_sorted(rt):
    _link(rt, "qbittorrent", "plex")
    _grant(rt, "firefox", "plex", "cs-media")
    _port_row(rt, "plex", "main", 32400, "tcp", "v6", "::", 32401)
    _port_row(rt, "plex", "main", 32400, "tcp", "v4", "0.0.0.0", 32400)
    first, second = network_map.build(rt), network_map.build(rt)
    first.pop("generated_at"), second.pop("generated_at")
    assert first == second
    assert [n["name"] for n in first["networks"]] == sorted(n["name"] for n in first["networks"])
    assert [a["id"] for a in first["apps"]] == sorted(a["id"] for a in first["apps"])
    for app in first["apps"]:
        assert [(mb["network"], mb["via"]) for mb in app["memberships"]] == sorted(
            (mb["network"], mb["via"]) for mb in app["memberships"])
        assert [(p["host_port"], p["proto"], p["family"]) for p in app["ports"]] == sorted(
            (p["host_port"], p["proto"], p["family"]) for p in app["ports"])


# -- 14. cost -----------------------------------------------------------------------------------


def test_sixty_apps_stay_under_the_measured_db_call_bound(state_dir, tmp_path):
    root = tmp_path / "apps"
    for i in range(60):
        _write(root, f"app{i:02d}", "downloads", main={"ports": [{"container": 7000 + i, "proto": "tcp",
                                                                  "default_host": 7000 + i}]})
    out = configure(build_runtime(state_dir, tmp_path))
    stack_net.allocate_all(out)
    stack_net.ensure_all(out, None)
    stack_net.set_phase(out.db, "done")
    for i in range(60):
        _install(out, f"app{i:02d}")
        stack_net.set_app_state(out.db, f"app{i:02d}", "downloads", "cs-downloads", "segmented")
        _port_row(out, f"app{i:02d}", "main", 7000 + i, "tcp", "v4", "0.0.0.0", 7000 + i)
        _port_row(out, f"app{i:02d}", "main", 7000 + i, "tcp", "v6", "::", 7000 + i)
        _link(out, f"app{i:02d}", f"app{(i + 1) % 60:02d}")
    for i in range(3):
        _grant(out, f"app{i:02d}", f"app{i + 10:02d}", "cs-downloads")
    real, counter = out.db.connection(), {"calls": 0}

    class Counting:
        def execute(self, *args, **kwargs):
            counter["calls"] += 1
            return real.execute(*args, **kwargs)

    out.db.connection = lambda: Counting()
    started = time.perf_counter()
    body = network_map.build(out)
    elapsed = time.perf_counter() - started
    print(f"network map, 60 apps: {counter['calls']} DB calls, {elapsed * 1000:.0f} ms")
    assert len(body["apps"]) == 60 and body["errors"] == []
    assert counter["calls"] <= DB_CALL_BOUND, (counter["calls"], elapsed)
    out.db.close()
