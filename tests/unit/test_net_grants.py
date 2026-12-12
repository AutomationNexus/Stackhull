"""Timed network grants — storage, guards, live membership, expiry, activity and the doctor check."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from test_stack_net_lifecycle import APP, CORE, link, put, segment  # noqa: F401 - the helpers are reused

from stackhull.lifecycle import link_net, net_grants, records, stack_net
from stackhull.net import preflight

APPS = {"sonarr": ("arr", 8989), "plex": ("media", 32400), "firefox": ("remote", 9000),
        "notes": ("remote", 9001), "legacy": ("arr", 9002), "loki": ("observe", 3100),
        "tautulli": ("media", 8181), "traefik": ("builtin", 80)}  # fmt: skip
EXTRA = {"firefox": "    extra_hosts: [{ name: plex.example, target: plex }]\n"}  # a static dependency
STACKED = (("sonarr", "arr"), ("plex", "media"), ("tautulli", "media"), ("firefox", "remote"), ("notes", "remote"), ("loki", "observe"))


@pytest.fixture
def grt(life, tmp_path, monkeypatch):
    """A migrated host: every stack net exists and every app but ``legacy``/``traefik`` is on its stack net."""
    for app_id, (group, port) in APPS.items():
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True)
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=EXTRA.get(app_id, "")), encoding="utf-8")
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    rt = life.build()
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt, None)
    for app_id, stack in STACKED:
        put(rt, app_id, [f"cs-{stack}"])
        segment(rt, app_id, stack)
    put(rt, "traefik", [CORE])
    put(rt, "legacy", [CORE])
    return rt


@pytest.fixture
def clock(monkeypatch):
    """Freeze the grant clock and its ISO comparisons."""
    box = SimpleNamespace(now=datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC))

    def iso() -> str:
        return box.now.isoformat(timespec="seconds").replace("+00:00", "Z")

    monkeypatch.setattr(net_grants, "_now", lambda: box.now)
    monkeypatch.setattr(net_grants, "now_iso", iso)
    box.tick = lambda **kw: setattr(box, "now", box.now + timedelta(**kw))
    box.iso = iso
    return box


def nets_of(rt, name):
    return set(rt.docker.inspect_container(name)["NetworkSettings"]["Networks"])


def connects(rt, network):
    return [c for c in rt.docker.calls if c.method == "network_connect" and c.args.get("network") == network]


def disconnects(rt, network):
    return [c for c in rt.docker.calls if c.method == "network_disconnect" and c.args.get("network") == network]


def acts(rt, prefix="net.grant."):
    return [dict(r) for r in rt.db.connection().execute(
        "SELECT * FROM activity WHERE action LIKE ? ORDER BY id", (prefix + "%",))]  # fmt: skip


def ctx(rt):
    return SimpleNamespace(db=rt.db, docker=rt.docker, registry=rt.registry, settings=rt.settings,
                           paths=rt.paths, secrets=rt.secrets, host=rt.host)  # fmt: skip


# ---- storage ------------------------------------------------------------------------------------------------------


def test_the_migration_creates_the_table_and_index(grt):
    cols = [r["name"] for r in grt.db.connection().execute("PRAGMA table_info(net_grants)")]
    assert cols == ["id", "tool", "app", "network", "expires_at", "created_at", "actor", "revoked_at"]
    names = {r[0] for r in grt.db.connection().execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert "idx_net_grants_expires" in names


# ---- the state machine --------------------------------------------------------------------------------------------


def test_grant_extends_never_stacks_then_revokes_and_expires(grt, clock):
    first = net_grants.create(grt, "firefox", "plex", 60, actor="operator")
    assert (first["tool"], first["app"], first["network"]) == ("firefox", "plex", "cs-media")
    assert first["seconds_left"] == 3600 and first["reachable_apps"] == ["plex", "tautulli"]
    assert first["expires_at"] == "2026-12-01T13:00:00Z"

    clock.tick(minutes=10)
    shorter = net_grants.create(grt, "firefox", "plex", 30)  # a shorter request never shortens it
    assert shorter["id"] == first["id"] and shorter["expires_at"] == first["expires_at"]

    longer = net_grants.create(grt, "firefox", "plex", 120)  # 14:10 wins over 13:00
    assert longer["id"] == first["id"] and longer["expires_at"] == "2026-12-01T14:10:00Z"
    assert len(net_grants.rows(grt.db)) == 1  # extended, never stacked

    revoked = net_grants.revoke(grt, first["id"], actor="operator")
    assert revoked["seconds_left"] == 0 and net_grants.active(grt.db) == []
    with pytest.raises(net_grants.GrantRefused, match="not active"):
        net_grants.revoke(grt, first["id"])

    clock.tick(minutes=5)
    second = net_grants.create(grt, "firefox", "plex", 15)
    clock.tick(minutes=16)  # past its expiry
    gone = net_grants.expire(grt)
    assert [r["id"] for r in gone] == [second["id"]]
    assert net_grants.active(grt.db) == []
    assert net_grants.expire(grt) == []  # processed once

    actions = [r["action"] for r in acts(grt)]
    assert actions.count("net.grant.created") == 4 and "net.grant.revoked" in actions
    assert "net.grant.expired" in actions


def test_activity_rows_name_apps_and_network_never_an_address(grt, clock):
    net_grants.create(grt, "firefox", "plex", 60, actor="operator")
    (row,) = acts(grt)
    detail = json.loads(row["detail_json"])
    assert detail["tool"] == "firefox" and detail["network"] == "cs-media" and detail["actor"] == "operator"
    assert row["target"] == "firefox"
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", row["detail_json"])


# ---- live membership ----------------------------------------------------------------------------------------------


def test_desired_includes_an_active_grant_and_reapply_joins_without_aliases(grt, clock):
    tool = grt.registry.get("firefox")
    assert "cs-media" not in stack_net._desired(grt, tool)
    net_grants.create(grt, "firefox", "plex", 60)
    assert "cs-media" in stack_net._desired(grt, tool)
    (call,) = [c for c in connects(grt, "cs-media") if c.args["container"] == "cs-firefox"]
    assert call.args["aliases"] == []  # a visitor: nothing resolves to it on the granted net
    assert "cs-media" in nets_of(grt, "cs-firefox")


def test_expiry_and_revoke_disconnect_and_revoked_or_expired_are_not_desired(grt, clock):
    # sonarr (cs-arr): a net firefox holds only by this grant (its static ``extra_hosts`` target is on cs-media,
    # so a grant there could never be disconnected and would not prove anything)
    net_grants.create(grt, "firefox", "sonarr", 60)
    net_grants.revoke(grt, net_grants.active(grt.db)[0]["id"])
    assert disconnects(grt, "cs-arr") and "cs-arr" not in nets_of(grt, "cs-firefox")
    assert "cs-arr" not in stack_net._desired(grt, grt.registry.get("firefox"))

    again = net_grants.create(grt, "firefox", "sonarr", 5)  # cs-arr once more: only the grant joins it
    clock.tick(minutes=6)
    net_grants.expire(grt)
    assert "cs-arr" not in nets_of(grt, "cs-firefox")
    assert net_grants.row(grt.db, again["id"])["revoked_at"] is not None


def test_render_hash_of_the_tool_is_unchanged_across_grant_and_revoke(grt, clock):
    """The rendered app IS the grant's tool and has a static ``extra_hosts`` target: a grant never moves its hash."""
    from stackhull.lifecycle import options

    link(grt, "firefox", "plex")  # plex is a provider: its stack net is in firefox's link-derived reach
    with grt.db.transaction() as conn:
        conn.execute("INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                     " VALUES ('plex', 'main', 'cs-media', 'v4', '10.2.0.20', '2026-01-01')")
    refs = {"main": {"repo": "example.com/x", "digest": "sha256:" + "a" * 64}}
    records.activate(grt.db, records.insert_deployment(grt.db, "firefox", image_refs=refs, render_hash="old"))
    m = grt.registry.get("firefox")
    before = options._hash(grt, m, {}, "internal")
    assert before  # it renders with the static target resolved, so the comparison means something
    peers = stack_net.peer_addresses(grt, m, ["plex", "sonarr"])
    assert set(peers) == {"plex"}

    g = net_grants.create(grt, "firefox", "sonarr", 60)  # a second net: sonarr's static would resolve via _desired
    with grt.db.transaction() as conn:
        conn.execute("INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                     " VALUES ('sonarr', 'main', 'cs-arr', 'v4', '10.3.0.20', '2026-01-01')")
    assert "cs-arr" in stack_net._desired(grt, m)
    assert options._hash(grt, m, {}, "internal") == before
    assert set(stack_net.peer_addresses(grt, m, ["plex", "sonarr"])) == {"plex"}  # the grant gives no static peer
    net_grants.revoke(grt, g["id"])
    assert options._hash(grt, m, {}, "internal") == before


# ---- guards -------------------------------------------------------------------------------------------------------


def refuse(grt, tool, app, minutes=60, match=""):
    with pytest.raises(net_grants.GrantRefused, match=match):
        net_grants.create(grt, tool, app, minutes)


def test_a_tool_or_app_that_is_not_installed_is_refused(grt):
    refuse(grt, "nope", "plex", match="not installed")
    refuse(grt, "firefox", "nope", match="not installed")


def test_the_same_app_twice_is_refused(grt):
    refuse(grt, "firefox", "firefox", match="same app")


def test_a_shared_vpn_tool_is_refused(grt):
    records.upsert_app(grt.db, "sonarr", options={"vpn": {"enabled": True}}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    refuse(grt, "sonarr", "plex", match="shared VPN")


def test_the_edge_and_observe_are_refused(grt):
    refuse(grt, "firefox", "traefik", match="edge")
    refuse(grt, "firefox", "loki", match="observe")


def test_a_legacy_app_or_the_same_home_is_refused(grt):
    refuse(grt, "firefox", "legacy", match="core network")
    refuse(grt, "firefox", "notes", match="already share cs-remote")


def test_the_edge_as_a_tool_is_refused(grt):
    refuse(grt, "traefik", "plex", match="edge")


def test_a_target_network_that_carries_a_vpn_member_is_refused(grt):
    """plex is not on the VPN, sonarr is and shares cs-media: the tunnel joins cs-media, so joining it is far wider."""
    put(grt, "sonarr", ["cs-media"])
    segment(grt, "sonarr", "media")  # sonarr now lives with plex
    records.upsert_app(grt.db, "sonarr", options={"vpn": {"enabled": True}}, exposure="internal", auth_mode="none")
    records.mark_installed(grt.db, "sonarr", 1)
    assert "cs-media" in stack_net.vpn_nets(grt, grt.registry.get("sonarr"))
    refuse(grt, "firefox", "plex", match=r"cs-media carries VPN member sonarr.*every VPN member")
    assert net_grants.rows(grt.db) == []



def test_a_leaving_vpn_member_still_carried_by_the_tunnel_is_refused(grt):
    """Re-review: stored off but still in the last cs-vpn render, gluetun is still on cs-media until the re-render."""
    put(grt, "sonarr", ["cs-media"])
    segment(grt, "sonarr", "media")
    records.mark_installed(grt.db, "sonarr", 1)  # stored group: no VPN (it is leaving the tunnel)
    records.upsert_app(grt.db, "vpn", options={"members": ["sonarr"]}, exposure="internal", auth_mode="none")
    refuse(grt, "firefox", "plex", match=r"cs-media carries VPN member sonarr")
    assert net_grants.rows(grt.db) == []

def test_extending_records_the_latest_requested_app(grt, clock):
    first = net_grants.create(grt, "firefox", "plex", 60)
    again = net_grants.create(grt, "firefox", "tautulli", 120)  # same network, another app on it
    assert again["id"] == first["id"] and again["app"] == "tautulli"
    assert net_grants.row(grt.db, first["id"])["app"] == "tautulli"
    assert json.loads(acts(grt)[-1]["detail_json"])["app"] == "tautulli"


@pytest.mark.parametrize("minutes", [0, -1, 1441])
def test_a_duration_outside_the_bounds_is_refused(grt, minutes):
    refuse(grt, "firefox", "plex", minutes=minutes, match="outside 1m..24h")


def test_parse_minutes_accepts_m_and_h_only():
    assert net_grants.parse_minutes("15m") == 15
    assert net_grants.parse_minutes("2h") == 120
    for bad in ("", "1d", "h", "1 h 2"):
        with pytest.raises(net_grants.GrantRefused):
            net_grants.parse_minutes(bad)


# ---- the job and the doctor ---------------------------------------------------------------------------------------


def test_the_expiry_job_disconnects_and_logs(grt, clock):
    net_grants.create(grt, "firefox", "sonarr", 5)  # cs-arr: held only by the grant (see the note above)
    clock.tick(minutes=6)
    done = StubCtx(grt)
    net_grants._job(done, {})
    assert done.lines == ["expired grants: 1"]
    assert "cs-arr" not in nets_of(grt, "cs-firefox")
    assert [r["action"] for r in acts(grt)].count("net.grant.expired") == 1


def test_startup_submits_the_expiry_only_when_a_grant_exists(grt, clock):
    seen = []
    grt.runner = SimpleNamespace(accepting=True, submit=lambda kind, params, actor: seen.append((kind, params, actor)))
    net_grants.start_triggers(grt)
    assert seen == []  # no grant row: no job on every start
    net_grants.create(grt, "firefox", "plex", 60)
    net_grants.start_triggers(grt)
    assert seen == [(net_grants.KIND, {"source": "startup"}, "system")]


def test_the_doctor_lists_an_active_grant_and_does_not_flag_its_member(grt, clock):
    net_grants.create(grt, "firefox", "plex", 60)
    res = preflight.check_grants(ctx(grt))
    assert res.status == "warn" and "firefox has temporary access" in res.summary and "cs-media" in res.summary
    stack = preflight.check_stack_networks(ctx(grt))
    assert stack is None or "carries cs-firefox" not in stack.summary


def test_the_doctor_fails_an_expired_grant_still_joined(grt, clock):
    net_grants.create(grt, "firefox", "sonarr", 5)  # cs-arr: nothing static keeps firefox there
    clock.tick(minutes=6)  # the job has not run: the join is still live
    res = preflight.check_grants(ctx(grt))
    assert res.status == "fail"
    assert "grant expired but firefox is still on cs-arr" in res.summary
    assert "net.grant_expire" in res.hint
    stack = preflight.check_stack_networks(ctx(grt))
    assert stack is None or "carries cs-firefox" not in stack.summary  # the specific check owns the message


def test_the_doctor_ignores_an_old_row_covered_by_a_newer_active_grant(grt, clock):
    net_grants.create(grt, "firefox", "plex", 5)
    clock.tick(minutes=6)
    net_grants.expire(grt)  # the old row is stamped; the join is gone
    net_grants.create(grt, "firefox", "plex", 60)  # a new grant: firefox is on cs-media again, legitimately
    assert "cs-media" in nets_of(grt, "cs-firefox")
    res = preflight.check_grants(ctx(grt))
    assert res.status == "warn" and "expires in" in res.summary and "still on" not in res.summary


def test_the_doctor_ignores_a_join_the_tools_own_link_keeps(grt, clock):
    net_grants.create(grt, "firefox", "plex", 5)
    link(grt, "firefox", "plex")  # firefox also links to plex: cs-media is link-derived, reapply never removes it
    clock.tick(minutes=6)
    net_grants.expire(grt)
    assert "cs-media" in nets_of(grt, "cs-firefox")  # still joined, by the link
    assert preflight.check_grants(ctx(grt)) is None


def test_the_doctor_ignores_a_join_an_extra_hosts_target_keeps(grt, clock):
    """Firefox's ``extra_hosts`` target plex makes cs-media a static compose membership, so an expired
    grant to cs-media leaves the join behind by design: it is compose's, not the grant's, and not a leak."""
    net_grants.create(grt, "firefox", "plex", 5)
    clock.tick(minutes=6)
    net_grants.expire(grt)
    assert "cs-media" in nets_of(grt, "cs-firefox")
    assert preflight.check_grants(ctx(grt)) is None


def test_the_doctor_still_fails_a_row_neither_linked_nor_covered(grt, clock):
    net_grants.create(grt, "firefox", "sonarr", 5)  # cs-arr
    link(grt, "firefox", "tautulli")  # a link on a DIFFERENT network must not excuse the cs-arr join
    clock.tick(minutes=6)
    res = preflight.check_grants(ctx(grt))
    assert res.status == "fail" and "still on cs-arr" in res.summary
