"""The per-app "own" VPN mode is removed; every VPN app uses the one shared tunnel.

Covers the 1590 migration (and :func:`vpn.app_group`, which mirrors it on read), the per-app ``PUT``
422s, the stale ``cs-<app>-gluetun`` removal by name, and the ``vpn.legacy_own`` doctor check.
"""

from __future__ import annotations

import json

import pytest
from _lifecycle_helpers import StubCtx
from test_shared_vpn import MANAGED, member
from test_shared_vpn import port as _port
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.core.checks import CheckContext
from stackhull.core.db import Database, load_migrations
from stackhull.lifecycle import health, options, records, redeploy, shared_vpn
from stackhull.lifecycle.install import install_app
from stackhull.net import preflight

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn
port = _port  # a served HTTP port for a real redeploy's gate
ALL = load_migrations()
BEFORE = [m for m in ALL if m[0] < 1590]
SQL = dict(ALL)[1590]

OWN = {"enabled": True, "mode": "own", "provider": "mullvad", "type": "wireguard", "server_countries": ["DE"],
       "lan_subnets": ["172.16.0.0/12"], "endpoint_port": 51820}  # fmt: skip
GROUPS = {
    "own": OWN,
    "implicit": {"enabled": True, "provider": "mullvad"},  # no mode: the old default was own
    "shared": {"enabled": True, "mode": "shared", "lan_subnets": ["172.20.0.0/16"]},
    "off": {"enabled": False},
    "offown": {"enabled": False, "mode": "own", "provider": "mullvad"},
    "kept": {"enabled": True, "provider": "pia", "legacy_own": {"provider": "mullvad"}},  # an existing one wins
}
WANT = {
    "own": {"enabled": True, "legacy_own": {k: v for k, v in OWN.items() if k not in ("enabled", "mode")}},
    "implicit": {"enabled": True, "legacy_own": {"provider": "mullvad"}},
    "shared": {"enabled": True, "mode": "shared", "lan_subnets": ["172.20.0.0/16"]},  # the marker stays
    "off": {"enabled": False},
    "offown": {"enabled": False, "legacy_own": {"provider": "mullvad"}},
    "kept": {"enabled": True, "legacy_own": {"provider": "mullvad"}},
}
TUNNEL = {"provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}
# review item 7 of #614: the rows where the migration and app_group could part
EDGES = {
    "panel_off": {"enabled": False, "mode": "own", "provider": None, "type": None, "server_countries": [],
                  "server_cities": [], "server_hostnames": [], "wireguard_addresses": [], "lan_subnets": [],
                  "endpoint_host": "", "endpoint_family": None},  # empty values only: not own, nothing moves
    "lan_only": {"enabled": True, "lan_subnets": ["172.21.0.0/16"]},  # mode-less: the old own default
    "own_lan": {"enabled": True, "mode": "own", "lan_subnets": ["172.22.0.0/16"]},
    "shared_tunnel": {"enabled": True, "mode": "shared", "provider": "pia", "lan_subnets": ["172.23.0.0/16"]},
    "shared_empty": {"enabled": True, "mode": "shared", "lan_subnets": []},
    "mode_null": {"enabled": True, "mode": None, "server_countries": ["DE"]},
    "odd_mode": {"enabled": True, "mode": "bogus", "lan_subnets": ["172.24.0.0/16"]},
    "enabled_one": {"enabled": 1, "provider": "pia"},  # not a JSON true: reads as on (fail closed)
    "enabled_str": {"enabled": "true"},
    "enabled_odd_str": {"enabled": " On\n"},
    "enabled_real": {"enabled": 0.5},
    "enabled_zero": {"enabled": 0},
    "enabled_false_str": {"enabled": "false"},
    "enabled_junk": {"enabled": "maybe"},
    "enabled_list": {"enabled": [True]},
    "enabled_null": {"enabled": None},
    "echoes": {"enabled": True, "mode": "shared", "wireguard_private_key": {"set": True},
               "openvpn_password": "synthetic-leftover"},  # credential echoes are dropped, never moved
    "nested": {"enabled": False, "endpoint_port": 0, "server_hostnames": ["a.example.com"], "x": {"y": [1, None]},
               "legacy_own": {"provider": "old", "type": None, "endpoint_port": 51820}},  # its keys win, nulls too
    "empty_legacy": {"enabled": True, "legacy_own": {}},
    "scalar_legacy": {"enabled": True, "legacy_own": "junk", "endpoint_ip": "192.0.2.7"},
}  # fmt: skip


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate(BEFORE)  # an install from before the own mode was removed
    yield d
    d.close()


def rows(d):
    return {r[0]: json.loads(r[1]) for r in d.connection().execute("SELECT id, options_json FROM apps")}


def put(d, app_id, opts):
    records.upsert_app(d, app_id, options=opts, exposure="lan", auth_mode="none")


# --- the 1590 migration --------------------------------------------------------------------------------------


def test_the_migration_moves_every_own_setting_under_legacy_own(db):
    for app_id, group in GROUPS.items():
        put(db, app_id, {"vpn": group, "other": 1})
    put(db, "vpn", {"vpn": TUNNEL})
    put(db, "novpn", {"other": 2})
    assert db.migrate() == [1590, 1870, 1890, 1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    got = rows(db)
    assert {a: got[a]["vpn"] for a in GROUPS} == WANT
    assert all(got[a]["other"] == 1 for a in GROUPS)  # the rest of options is untouched
    assert got["vpn"] == {"vpn": TUNNEL}  # the shared tunnel itself is never touched
    assert got["novpn"] == {"other": 2}


def test_the_migration_and_app_group_agree_on_every_edge_row(db):
    """Review item 7 of #614: the SQL runs on a real sqlite db and must give exactly what app_group gives."""
    for app_id, group in {**GROUPS, **EDGES}.items():
        put(db, app_id, {"vpn": group})
    db.migrate()
    got = rows(db)
    for app_id, group in {**GROUPS, **EDGES}.items():
        assert got[app_id]["vpn"] == vpn.app_group(group), app_id
        assert vpn.app_group(got[app_id]["vpn"]) == got[app_id]["vpn"], app_id  # a fixed point
    assert got["panel_off"]["vpn"] == {"enabled": False}
    assert got["lan_only"]["vpn"] == {"enabled": True, "legacy_own": {"lan_subnets": ["172.21.0.0/16"]}}
    assert got["shared_tunnel"]["vpn"] == {"enabled": True, "mode": "shared", "lan_subnets": ["172.23.0.0/16"],
                                           "legacy_own": {"provider": "pia"}}  # fmt: skip
    assert got["enabled_one"]["vpn"] == {"enabled": True, "legacy_own": {"provider": "pia"}}
    on = {a for a, g in got.items() if a.startswith("enabled_") and g["vpn"]["enabled"] is True}
    assert on == {"enabled_one", "enabled_str", "enabled_odd_str", "enabled_real"}
    assert got["echoes"]["vpn"] == {"enabled": True}
    assert got["nested"]["vpn"]["legacy_own"] == {"provider": "old", "type": None, "endpoint_port": 51820,
                                                  "server_hostnames": ["a.example.com"], "x": {"y": [1, None]}}


def test_the_migration_is_idempotent(db):
    for app_id, group in {**GROUPS, **EDGES}.items():
        put(db, app_id, {"vpn": group})
    db.migrate()
    once = rows(db)
    db.connection().executescript(SQL)  # a second run of the same file
    assert rows(db) == once


def test_the_migration_never_deletes_an_app_s_vpn_credentials(srt):
    srt.secrets.set("a.vpn_wireguard_private_key", "synthetic-own-key", kind="password", owner_app="a")
    srt.db.connection().executescript(SQL)
    assert srt.secrets.exists("a.vpn_wireguard_private_key")  # the secret store is not in the database table


@pytest.mark.parametrize("app_id", list(GROUPS))
def test_app_group_coerces_on_read_exactly_as_the_migration_does(app_id):
    assert vpn.app_group(GROUPS[app_id]) == WANT[app_id]
    assert vpn.app_group(WANT[app_id]) == WANT[app_id]  # a migrated group is left as it is


def test_a_stored_own_group_is_a_shared_member_and_never_renders_an_own_tunnel():
    assert vpn.is_shared(vpn.app_group(OWN))
    assert not vpn.is_shared(vpn.app_group(GROUPS["offown"]))
    assert "lan_subnets" not in vpn.app_group(OWN)  # an own group's subnets never widen the shared tunnel


# --- the per-app PUT ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("body", "path"), [
    ({"enabled": True, "mode": "own"}, "vpn.mode"),
    ({"enabled": True, "provider": "mullvad"}, "vpn.provider"),
    ({"enabled": True, "server_countries": ["DE"]}, "vpn.server_countries"),
    ({"enabled": True, "wireguard_private_key": "synthetic"}, "vpn.wireguard_private_key"),
    ({"enabled": True, "legacy_own": {}}, "vpn.legacy_own"),
])  # fmt: skip
def test_a_put_with_an_own_tunnel_setting_is_a_422_that_points_at_the_shared_tunnel(body, path):
    errs = vpn.validate(object(), body, {"enabled": False}, lambda f: False, False)
    assert path in errs
    if path != "vpn.legacy_own":
        assert "shared VPN" in errs[path][0] and "Settings → Shared VPN" in errs[path][0]  # the panel page first
        assert errs[path][0].index("Settings") < errs[path][0].index("PUT /api/vpn")  # the API hint is secondary


@pytest.mark.parametrize("body", [
    {"enabled": True, "mode": "shared"},
    {"enabled": True, "mode": None, "provider": None, "server_countries": None},  # the panel's own-form clear
    {"enabled": False, "wireguard_private_key": {"set": False}},  # a credential echo is ignored
    {**EDGES["panel_off"], "wireguard_private_key": "", "openvpn_user": {"set": True}},  # review #1 of #614
    {"mode": "own", "provider": ""},  # stored off (validate's default here): a no-op
])  # fmt: skip
def test_the_panel_s_shared_and_clearing_bodies_are_not_own_settings(body):
    assert vpn.own_problems(body, {"enabled": False}) == []


def test_the_panel_s_vpn_off_body_is_stored_as_off():
    """Review #1 of #614: vpnOut's body for an app whose VPN is off, over an old own group and a member."""
    body = {**EDGES["panel_off"], "wireguard_private_key": {"set": False}}
    assert vpn.merge_app(None, body) == {"enabled": False}
    assert vpn.merge_app({"enabled": True, "mode": "shared", "lan_subnets": ["172.20.0.0/16"]}, body) == {
        "enabled": False}
    assert vpn.merge_app(OWN, body) == {**WANT["own"], "enabled": False}  # legacy_own is kept, inert


@pytest.mark.parametrize(("body", "stored"), [
    ({"enabled": True, "mode": "own"}, None),  # an own group that is on
    ({"mode": "own"}, {"enabled": True}),  # on through the stored group
    ({"enabled": False, "mode": "bogus"}, None),
    ({"enabled": "yes"}, None),
    ({"enabled": True, "foo": 1}, None),
])  # fmt: skip
def test_a_body_that_turns_an_own_group_on_or_is_not_a_group_is_refused(body, stored):
    assert vpn.own_problems(body, stored)


def test_merge_app_stores_no_mode_and_keeps_an_old_own_group_inert():
    assert vpn.merge_app(None, {"enabled": True, "mode": "shared"}) == {"enabled": True}
    lan = {"enabled": True, "mode": None, "lan_subnets": ["172.20.0.0/16"]}  # the panel's non-shared form
    assert vpn.merge_app(None, lan) == {"enabled": True, "mode": "shared", "lan_subnets": ["172.20.0.0/16"]}
    assert vpn.merge_app(vpn.merge_app(None, lan), {"lan_subnets": []}) == {"enabled": True}
    assert vpn.merge_app(OWN, {"enabled": False}) == {**WANT["own"], "enabled": False}


def test_the_options_view_shows_every_vpn_group_as_shared(srt):
    member(srt, "a", OWN)
    app = records.get_app(srt.db, "a")
    shown = options.view(srt, "a", dict(app.options))["vpn"]
    assert shown["mode"] == "shared" and shown["enabled"] is True  # the panel reads mode (model.ts isShared)
    assert "provider" not in shown


# --- the stale cs-<app>-gluetun ----------------------------------------------------------------------------


def stale(rt, app_id="a", project=None, status="running"):
    rt.docker.add_container(f"cs-{app_id}-gluetun", project=project or f"cs-{app_id}", service=f"{app_id}-gluetun",
                            labels=MANAGED, status=status)  # fmt: skip


@pytest.mark.parametrize("status", ["running", "exited"])
def test_a_stale_own_gluetun_is_stopped_and_removed_by_name(srt, status):
    ctx = StubCtx(srt)
    stale(srt, status=status)
    assert redeploy.remove_stale_gluetun(ctx, "a")
    assert srt.docker.inspect_container("cs-a-gluetun") is None
    called = [(c.method, c.args.get("name")) for c in srt.docker.calls
              if c.method in ("stop_container", "remove_container")]  # fmt: skip
    assert called == ([("stop_container", "cs-a-gluetun")] if status == "running" else []) + [
        ("remove_container", "cs-a-gluetun")]
    assert not redeploy.remove_stale_gluetun(ctx, "a")  # nothing left: a no-op


def test_another_project_s_container_of_that_name_is_left_alone(srt):
    ctx = StubCtx(srt)
    stale(srt, project="someone-else")
    assert not redeploy.remove_stale_gluetun(ctx, "a")
    assert srt.docker.inspect_container("cs-a-gluetun") is not None
    assert any("left alone" in line for line in ctx.lines)


def test_stop_stops_a_stale_gluetun_but_keeps_it_and_never_uses_remove_orphans(srt, monkeypatch):
    ctx = StubCtx(srt)
    member(srt, "a", {"enabled": True})
    monkeypatch.setattr(redeploy, "_need_installed", lambda rt, a: srt.registry.get(a))
    monkeypatch.setattr(redeploy, "_compose", lambda *a, **k: None)
    stale(srt)
    redeploy.stop_app(ctx, "a")
    assert not srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]  # stopped, kept
    assert "remove_container" not in {c.method for c in srt.docker.calls}
    assert not any(c.args.get("remove_orphans") for c in srt.docker.calls)


def test_the_shared_tunnel_is_never_a_stale_gluetun(srt):
    ctx = StubCtx(srt)
    srt.docker.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun", labels=MANAGED)
    assert not redeploy.remove_stale_gluetun(ctx, vpn.SHARED_ID)
    assert not redeploy.stop_stale_gluetun(ctx, vpn.SHARED_ID, "test")
    assert health.old_gluetun(srt, vpn.SHARED_ID) is None
    assert srt.docker.inspect_container("cs-vpn-gluetun")["State"]["Running"]
    assert {c.method for c in srt.docker.calls}.isdisjoint({"stop_container", "remove_container"})


def _redeploy(life, monkeypatch, port, gate):
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    stale(rt)
    order = []
    # a join: reconcile hands back its Change, so the unchanged render still runs up and the gate
    monkeypatch.setattr(shared_vpn, "reconcile", lambda c, app_id, **kw: shared_vpn.Change(app_id, [], []))
    monkeypatch.setattr(shared_vpn, "cascade", lambda c, change: None)
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: (order.append("gate"), gate())[0])
    for method in ("stop_container", "remove_container"):
        real = getattr(rt.docker, method)
        monkeypatch.setattr(rt.docker, method, lambda name, *a, _m=method, _r=real, **kw: (
            order.append((_m, name)), _r(name, *a, **kw))[1])  # fmt: skip
    return rt, StubCtx(rt), order  # the fake's up drops orphans like the real `up --remove-orphans`


def app_ups(rt):
    return [c.args for c in rt.docker.calls if c.method == "compose_up" and c.args["project"] == "cs-a"]


def test_a_redeploy_stops_the_stale_gluetun_before_its_up_and_the_up_drops_it(life, monkeypatch, port):
    rt, ctx, order = _redeploy(life, monkeypatch, port, lambda: None)
    rt.docker.calls.clear()
    redeploy.redeploy_app(ctx, "a")
    assert order.index(("stop_container", "cs-a-gluetun")) < order.index("gate")
    assert rt.docker.inspect_container("cs-a-gluetun") is None  # an orphan of cs-a: `up --remove-orphans`
    assert ("remove_container", "cs-a-gluetun") not in order  # nothing left for remove_stale_gluetun
    assert len(app_ups(rt)) == 1


def test_a_redeploy_whose_gate_fails_after_its_up_has_no_old_tunnel_to_go_back_to(life, monkeypatch, port):
    def fail():
        raise redeploy.LifecycleError("synthetic gate failure")

    rt, ctx, order = _redeploy(life, monkeypatch, port, fail)
    with pytest.raises(redeploy.LifecycleError):
        redeploy.redeploy_app(ctx, "a")
    assert ("remove_container", "cs-a-gluetun") not in order  # never removed by name before a passed gate
    assert rt.docker.inspect_container("cs-a-gluetun") is None  # the up's orphan cleanup took it
    assert "start_container" not in {c.method for c in rt.docker.calls if c.args.get("name") == "cs-a-gluetun"}


# --- the vpn.legacy_own doctor check -----------------------------------------------------------------------


def check(rt):
    return preflight.check_vpn_legacy_own(CheckContext(settings=rt.settings, docker=rt.docker, paths=None,
                                                       listen_port=0, host=None, secrets=rt.secrets, db=rt.db,
                                                       registry=rt.registry))  # fmt: skip


def test_the_doctor_names_apps_with_old_own_settings_or_credentials_only(srt):
    member(srt, "a", WANT["own"])
    member(srt, "b", {"enabled": True})
    member(srt, "c", {"enabled": False})
    assert check(srt).data == {"apps": ["a"]}  # the legacy_own key
    srt.secrets.set("c.vpn_wireguard_private_key", "synthetic-own-key", kind="password", owner_app="c")
    res = check(srt)
    assert (res.id, res.status, res.data) == ("vpn.legacy_own", "warn", {"apps": ["a", "c"]})
    text = res.summary + res.hint
    assert "synthetic-own-key" not in text and "mullvad" not in text  # app names only, never a value
    assert '{"vpn": {"legacy_own": null}}' in res.hint  # how to clear them (review #5 of #614)


def test_the_doctor_is_quiet_without_old_settings(srt):
    member(srt, "a", {"enabled": True})
    assert check(srt) is None


# --- the vpn.pending_join doctor check --------------------------------------------------------


def pending_check(rt):
    return preflight.check_vpn_pending_join(CheckContext(settings=rt.settings, docker=rt.docker, paths=None,
                                                         listen_port=0, host=None, secrets=rt.secrets, db=rt.db,
                                                         registry=rt.registry))  # fmt: skip


def test_the_doctor_names_apps_that_have_not_joined_the_shared_vpn(srt):
    member(srt, "a", {"enabled": True})  # stored on, never joined
    member(srt, "b", {"enabled": False})
    member(srt, "c", {"enabled": True})
    shared_vpn._record(srt, ["c"])  # c is on the shared tunnel
    old_id = "ef" * 32
    srt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun", labels=MANAGED,
                             inspect_extra={"Id": old_id})  # fmt: skip
    srt.docker.add_container("cs-a", project="cs-a", service="a", labels=MANAGED,
                             inspect_extra={"HostConfig": {"NetworkMode": f"container:{old_id}"}})  # fmt: skip
    res = pending_check(srt)
    assert (res.id, res.status) == ("vpn.pending_join", "warn")
    assert res.data == {"apps": ["a"], "on_old_tunnel": ["a"]}
    assert "redeploy" in res.hint.lower() and "join the shared VPN" in res.hint
    assert res.summary.endswith("still on their old per-app tunnel: a")  # named, not only in data
    assert "vpn.ipv6 checks the shared tunnel only" in res.hint
    assert "vpn.egress checks only its IPv4 route, DNS and sidecar routes, not IPv6" in res.hint
    srt.docker.containers["cs-a"].inspect_extra = {"HostConfig": {"NetworkMode": "stackhull"}}
    assert "old per-app tunnel:" not in pending_check(srt).summary  # pending, but not in its old tunnel


def test_the_pending_join_check_is_quiet_when_every_vpn_app_is_on_the_tunnel(srt):
    member(srt, "a", {"enabled": True})
    shared_vpn._record(srt, ["a"])
    assert pending_check(srt) is None


@pytest.mark.parametrize("value", [True, 1, 2.5, "true", "TRUE", " yes ", "1", "on"])
def test_an_odd_stored_enabled_that_looks_on_fails_closed_onto_the_tunnel(value):
    assert vpn.is_on(value) and vpn.is_shared({"enabled": value})
    assert vpn.app_group({"enabled": value}) == {"enabled": True}


@pytest.mark.parametrize("value", [False, 0, 0.0, "false", "0", "off", "", "maybe", None, [True], {"a": 1}])
def test_a_stored_enabled_that_does_not_look_on_is_off(value):
    assert not vpn.is_on(value) and not vpn.is_shared({"enabled": value})
    assert vpn.app_group({"enabled": value}) == {"enabled": False}


@pytest.mark.parametrize("value", [1, "true", "yes", 0, None])
def test_a_put_still_takes_a_json_boolean_only(value):
    problems = dict(vpn.own_problems({"enabled": value}))
    if value is None:
        assert "vpn.enabled" not in problems  # null is a clear
    else:
        assert problems["vpn.enabled"] == "must be true or false"


@pytest.mark.parametrize("old_health", ["healthy", "unhealthy"])
def test_a_join_that_fails_before_its_up_goes_back_onto_the_old_tunnel_or_stays_stopped(
        life, monkeypatch, port, old_health):  # fail closed  # fmt: skip
    """A redeploy-level join: the real ``_free_ports`` stops main and the old gluetun, then the app's pull fails.

    The rollback starts the old gluetun again (it was never removed), then main in it only when it is healthy.
    """
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    stale(rt)
    rt.docker.set_health("cs-a-gluetun", old_health)
    old_id = rt.docker.containers["cs-a-gluetun"].id
    rt.docker.containers["cs-a"].inspect_extra = {"HostConfig": {"NetworkMode": f"container:{old_id}"}}
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)

    def reconcile(ctx, app_id, **kw):  # the join's part that runs before the app's own steps
        change = shared_vpn.Change(app_id, [], [])
        shared_vpn._free_ports(ctx, change)
        return change

    monkeypatch.setattr(shared_vpn, "reconcile", reconcile)
    rt.docker.fail_next("compose_pull", rt.docker._result(False, ["synthetic pull failure"], None))
    ctx = StubCtx(rt)
    rt.docker.calls.clear()
    with pytest.raises(redeploy.LifecycleError):
        redeploy.redeploy_app(ctx, "a")
    assert not app_ups(rt) and "remove_container" not in {c.method for c in rt.docker.calls}
    gluetun, main = rt.docker.inspect_container("cs-a-gluetun"), rt.docker.inspect_container("cs-a")
    assert gluetun["Id"] == old_id and gluetun["State"]["Running"]  # the old tunnel is back, never removed
    assert main["HostConfig"]["NetworkMode"] == f"container:{old_id}"  # never moved onto a plain network
    assert main["State"]["Running"] is (old_health == "healthy")  # main starts only in a healthy old tunnel
    starts = [c.args["name"] for c in rt.docker.calls if c.method == "start_container"]
    assert starts == (["cs-a-gluetun", "cs-a"] if old_health == "healthy" else ["cs-a-gluetun"])
