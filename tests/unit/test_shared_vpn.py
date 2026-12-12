"""WP-76a: one shared VPN that apps join and leave (ADR-074): validation, render, membership, cascade, API."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _api_helpers import Api
from _cli_helpers import build_runtime, configure
from _lifecycle_helpers import StubCtx, serve
from _panel_helpers import APPS, TEMPLATE
from test_render_vpn import BUNDLED, DIGEST, SETTINGS, STATE, WG, compare, render, services

from stackhull.apps import vpn
from stackhull.apps.manifest import load_manifest
from stackhull.core.settings import Settings
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle import edge, health, options, records, redeploy, remove, shared_vpn
from stackhull.lifecycle.alloc import desired_binds
from stackhull.lifecycle.health import HealthGateFailed
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app
from stackhull.net import preflight
from stackhull.render import stack as stack_mod
from stackhull.render.compose import AppAddress, RenderContext, RenderError, SharedMember, render_shared_vpn

TUNNEL = {k: v for k, v in WG.items() if k != "enabled"}
SHARED = {"enabled": True, "mode": "shared"}
KEY = frozenset({"wireguard_private_key"})


def manifest(app_id):
    return load_manifest(BUNDLED / app_id / "app.yml")


# --- vpn.py: the group rules ---------------------------------------------------------------


def test_an_enabled_group_is_shared_and_the_tunnel_has_no_mode():  # D22
    assert "mode" not in vpn.VpnOptions.model_fields
    assert vpn.is_shared(SHARED) and vpn.is_shared({"enabled": True}) and vpn.is_shared(WG)
    assert not vpn.is_shared({"mode": "shared"}) and not vpn.is_shared({"enabled": False})
    with pytest.raises(ValueError):
        vpn.VpnOptions.model_validate({**TUNNEL, "mode": "shared"})


def test_a_shared_member_skips_the_tunnel_checks_but_keeps_the_namespace_rules():
    m = manifest("qbittorrent")
    assert vpn.problems(m, SHARED, False) == []  # no provider, no key: the tunnel has them
    assert vpn.problems(m, SHARED, True)[0][0] == "vpn"  # still no extra networks
    assert vpn.problems(m, WG, False) == []  # an old own group is coerced (D22): its settings are inert


def test_the_shared_group_refuses_per_app_keys_and_checks_the_tunnel():
    assert vpn.shared_problems({**TUNNEL, "enabled": True}, KEY.__contains__) == [
        ("vpn.enabled", "is set per app, not on the shared VPN")]
    assert vpn.shared_problems(TUNNEL, KEY.__contains__) == []
    assert ("vpn.wireguard_private_key", "is required; set it in the VPN settings") in vpn.shared_problems(
        TUNNEL, lambda f: False)
    v6 = {"provider": "custom", "type": "wireguard", "endpoint_ip": "2001:db8::1", "endpoint_port": 51820,
          "server_public_key": "A" * 43 + "=", "wireguard_addresses": ["10.64.0.2/32"]}  # fmt: skip
    assert ("vpn.wireguard_addresses", "an IPv6 endpoint needs an IPv6 tunnel address") in vpn.shared_problems(
        v6, KEY.__contains__)  # ADR-075 holds for the shared tunnel too


def test_a_port_clash_names_both_apps():
    got = vpn.clashes(manifest("qbittorrent"), {"other": {8080, 1}, "far": {9}})
    assert got == [("vpn.mode", "port 8080 is also used by other, which is on the shared VPN; qbittorrent cannot "
                                "join it: use the app's alternate port (vpn_shared.ports) or turn this "
                                "app's VPN off")]  # fmt: skip


# --- render ----------------------------------------------------------------------------------


def test_a_shared_member_golden_joins_the_shared_gluetun_and_keeps_nothing_of_its_own():
    result = render("qbittorrent", SHARED)
    compare("qbittorrent-vpn-shared", result.compose_yaml)
    svcs = services(result)
    assert set(svcs) == {"qbittorrent", "qbittorrent-exporter"}
    app = svcs["qbittorrent"]
    assert app["network_mode"] == f"container:{vpn.SHARED_CONTAINER}"
    assert not {"ports", "networks", "extra_hosts"} & set(app)
    assert app["depends_on"] == {"qbittorrent-exporter": {"condition": "service_started"}}
    # WP-267: the exporter is the one part that stays outside the namespace, on the Stackhull and observe networks
    assert set(svcs["qbittorrent-exporter"]["networks"]) == {"stackhull", "cs-observe"}


def test_a_shared_member_with_its_own_address_refuses_the_render():
    with pytest.raises(RenderError):
        render("qbittorrent", SHARED, addresses={"main": {"v4": "172.30.0.50"}})


def shared_member(app_id, exposure="lan", lan=()):
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": {**SHARED, **({"lan_subnets": list(lan)} if lan else {})}}
    m = manifest(app_id)
    ctx = RenderContext(settings=settings, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options=options,
                        exposure=exposure, binds=desired_binds(m, options, exposure, settings))  # fmt: skip
    return SharedMember.of(m, ctx)


def test_the_three_member_tunnel_golden_carries_the_union():
    members = [shared_member("qbittorrent"), shared_member("prowlarr", "internal", ["10.10.0.0/24", "192.168.1.0/24"]),
               shared_member("autobrr")]  # fmt: skip
    result = render_shared_vpn(TUNNEL, members, Settings.model_validate(SETTINGS), KEY)
    compare("vpn-shared-3", result.compose_yaml)
    doc = yaml.safe_load(result.compose_yaml)
    assert doc["name"] == "cs-vpn" and set(doc["services"]) == {vpn.SHARED_SERVICE}
    g = doc["services"][vpn.SHARED_SERVICE]
    assert g["container_name"] == "cs-vpn-gluetun"
    assert g["networks"]["stackhull"]["aliases"] == ["autobrr", "prowlarr", "qbittorrent"]
    assert g["environment"]["FIREWALL_OUTBOUND_SUBNETS"].count("192.168.1.0/24") == 1  # deduplicated
    assert "10.10.0.0/24" in g["environment"]["FIREWALL_OUTBOUND_SUBNETS"]
    published = {(p["target"], p["protocol"]) for p in g["ports"]}
    assert not {(42069, "tcp"), (42069, "udp")} & published  # a p2p port is never published (WP-323b)
    assert result.env_vars == {"CS_SECRET__VPN_WIREGUARD_PRIVATE_KEY": "vpn.wireguard_private_key"}
    assert render_shared_vpn(TUNNEL, members[::-1], Settings.model_validate(SETTINGS), KEY).compose_yaml \
        == result.compose_yaml  # member order never changes the render


def test_the_shared_tunnel_refuses_to_render_without_its_credentials():
    with pytest.raises(RenderError, match="shared vpn: vpn.wireguard_private_key"):
        render_shared_vpn(TUNNEL, [shared_member("qbittorrent")], Settings.model_validate(SETTINGS), frozenset())


# --- membership, reconcile and the cascade (fake docker) --------------------------------------


@pytest.fixture
def srt(life, monkeypatch):
    rt = life.build(a={"port": 1}, b={"port": 2}, c={"port": 3})
    records.upsert_app(rt.db, "vpn", options={"vpn": TUNNEL}, exposure="internal", auth_mode="none")
    rt.secrets.set("vpn.wireguard_private_key", "synthetic-wg-key", kind="password", owner_app="vpn")
    monkeypatch.setattr(shared_vpn, "_held", lambda: (shared_vpn.LOCK,))
    up, rt.docker.tunnel_health = rt.docker.compose_up, "healthy"  # gluetun's HEALTHCHECK, as the test sets it

    def compose_up(project, stack_dir, **kw):
        res = up(project, stack_dir, **kw)
        if str(project) == "cs-vpn" and res.ok and rt.docker.inspect_container(vpn.SHARED_CONTAINER):
            rt.docker.set_health(vpn.SHARED_CONTAINER, rt.docker.tunnel_health)
        return res

    monkeypatch.setattr(rt.docker, "compose_up", compose_up)
    return rt


MANAGED = {"io.stackhull.managed": "true"}


def member(rt, app_id, group=SHARED):
    records.upsert_app(rt.db, app_id, options={"vpn": dict(group)}, exposure="lan", auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)
    records.set_desired_state(rt.db, app_id, "running")


def gluetun(rt):
    return yaml.safe_load((rt.paths.stacks / "vpn" / "compose.yml").read_text())["services"][vpn.SHARED_SERVICE]


def test_join_join_leave_leave(srt):
    ctx, net = StubCtx(srt), srt.settings.network.name
    member(srt, "a")
    srt.db.connection().execute(
        "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
        " VALUES ('a', 'main', 8080, 'tcp', 'v4', '0.0.0.0', 18080, 'x')")  # fmt: skip
    srt.db.connection().commit()
    first = shared_vpn.reconcile(ctx, "a")
    assert first.others == [] and shared_vpn.deployed(srt) == ["a"]
    assert srt.docker.inspect_container(vpn.SHARED_CONTAINER)["State"]["Running"]
    assert gluetun(srt)["networks"][net]["aliases"] == ["a"]
    assert gluetun(srt)["ports"][0]["published"] == "18080"
    assert "synthetic-wg-key" not in (srt.paths.stacks / "vpn" / "compose.yml").read_text()
    member(srt, "b")
    assert shared_vpn.reconcile(ctx, "b").others == ["a"]
    assert gluetun(srt)["networks"][net]["aliases"] == ["a", "b"]
    assert shared_vpn.reconcile(ctx, "b") is None  # nothing moved: gluetun is not recreated
    assert shared_vpn.reconcile(ctx, "c") is None  # not a member: not involved
    assert shared_vpn.reconcile(ctx, "a", leaving=True).others == ["b"]
    assert shared_vpn.deployed(srt) == ["b"] and "ports" not in gluetun(srt)
    assert shared_vpn.reconcile(ctx, "b", leaving=True).others == []
    assert shared_vpn.deployed(srt) == [] and not (srt.paths.stacks / "vpn").exists()
    assert srt.docker.inspect_container(vpn.SHARED_CONTAINER) is None


def test_turning_the_vpn_off_leaves_the_tunnel(srt):
    member(srt, "a")
    member(srt, "b")
    ctx = StubCtx(srt)
    shared_vpn.reconcile(ctx, "a")
    shared_vpn.reconcile(ctx, "b")
    member(srt, "a", {"enabled": False})
    assert shared_vpn.reconcile(ctx, "a").others == ["b"] and shared_vpn.deployed(srt) == ["b"]


def test_the_tunnel_is_never_recreated_without_its_lock(srt, monkeypatch):
    member(srt, "a")
    monkeypatch.setattr(shared_vpn, "_held", lambda: ("app:a",))
    with pytest.raises(LifecycleError, match="needs the app:vpn lock"):
        shared_vpn.reconcile(StubCtx(srt), "a")
    assert not (srt.paths.stacks / "vpn").exists()


def test_a_join_stops_main_then_the_apps_old_own_gluetun_and_keeps_it(srt):  # D22, REV-614 #3
    member(srt, "a")
    old_id = "ab" * 32  # Docker records container:<64-hex id> for a compose service: network
    srt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun",
                             labels={"io.stackhull.managed": "true"}, inspect_extra={"Id": old_id})
    srt.docker.add_container("cs-a", project="cs-a", service="a", labels=MANAGED,
                             inspect_extra={"HostConfig": {"NetworkMode": f"container:{old_id}"}})
    change = shared_vpn.reconcile(StubCtx(srt), "a")
    calls = [(c.method, c.args.get("name") or c.args.get("project")) for c in srt.docker.calls]
    assert change.stopped == ["cs-a", "cs-a-gluetun"] and change.modes[shared_vpn.STALE] == old_id
    assert calls.index(("stop_container", "cs-a")) < calls.index(("stop_container", "cs-a-gluetun")) < calls.index(
        ("compose_up", "cs-vpn"))
    assert "remove_container" not in {c[0] for c in calls}  # only a redeploy whose gate passed removes it
    assert not srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]


def test_a_failed_up_puts_the_previous_tunnel_back(srt):
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    before = (srt.paths.stacks / "vpn" / "compose.yml").read_bytes()
    member(srt, "b")
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")
    assert (srt.paths.stacks / "vpn" / "compose.yml").read_bytes() == before
    assert shared_vpn.deployed(srt) == ["a"]


def test_the_cascade_restarts_and_gates_every_running_member_and_reports_all_failures(srt, monkeypatch):
    for a in ("a", "b", "c"):
        member(srt, a)
    records.set_desired_state(srt.db, "c", "stopped")
    seen = []

    def restart(ctx, app_id):
        seen.append(("restart", app_id))
        if app_id == "a":
            raise LifecycleError("cs-a did not restart")

    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", restart)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda ctx, m, **kw: seen.append(("gate", m.id)))
    with pytest.raises(LifecycleError, match="a: cs-a did not restart"):
        shared_vpn.cascade(StubCtx(srt), shared_vpn.Change("x", ["a", "b", "c"], []))
    assert seen == [("restart", "a"), ("restart", "b"), ("gate", "b")]  # c stays stopped (ADR-072)


def test_lock_names_cover_the_tunnel_and_every_other_member(srt):
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    member(srt, "b")
    assert shared_vpn.lock_names(srt, ["c"]) == []
    assert shared_vpn.lock_names(srt, ["c"], joining=True) == ["app:vpn", "app:a", "app:b"]
    assert shared_vpn.lock_names(srt, ["a"]) == ["app:vpn", "app:b"]
    assert redeploy._alloc_lock({"app": "a"}, srt) == ["network", "app:a", "app:vpn", "app:b"]
    assert remove._remove_locks({"app": "c"}, srt) == ["network", "app:c"]


@pytest.fixture
def port():
    srv, number = serve()
    yield number
    srv.shutdown()


def test_a_redeploy_runs_the_cascade_right_after_its_own_up(life, monkeypatch, port):
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    ctx = StubCtx(rt)
    monkeypatch.setattr(shared_vpn, "reconcile", lambda c, app_id, **kw: shared_vpn.Change(app_id, ["b"], ["b"]))
    monkeypatch.setattr(shared_vpn, "cascade", lambda c, change: c.steps.append("cascade"))
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: c.steps.append("gate"))
    redeploy_app(ctx, "a")  # an unchanged render still runs: the tunnel moved
    assert ctx.steps.index("up") < ctx.steps.index("cascade") < ctx.steps.index("gate")


def test_a_remove_leaves_the_tunnel_after_the_ports_are_released(life, monkeypatch, port):
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    seen = []
    monkeypatch.setattr(shared_vpn, "reconcile", lambda c, app_id, **kw: seen.append((app_id, kw)) or None)
    remove.remove_app(StubCtx(rt), "a")
    assert seen == [("a", {"leaving": True})]


# --- health and doctor -------------------------------------------------------------------------


def test_a_member_probes_through_the_shared_gluetun(srt):
    member(srt, "a")
    shared_vpn._record(srt, ["a"])  # the last cs-vpn render carried it
    assert health.gluetun_of(srt, "a") == vpn.SHARED_CONTAINER
    assert health.gluetun_of(srt, "c") == vpn.SHARED_CONTAINER  # the only tunnel there is (D22)
    net = srt.settings.network.name
    srt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE, networks=[net])
    info = {"HostConfig": {"NetworkMode": f"container:{vpn.SHARED_CONTAINER}"}, "NetworkSettings": {"Networks": {}}}
    assert health._address(srt, "cs-a", info) == "127.0.0.1"  # the namespace it joined


def test_doctor_fails_while_members_have_no_running_healthy_tunnel(srt):
    ctx = SimpleNamespace(db=srt.db, docker=srt.docker)
    assert preflight.check_vpn_shared(ctx) is None
    member(srt, "a")
    shared_vpn._record(srt, ["a"])
    got = preflight.check_vpn_shared(ctx)
    assert (got.id, got.status) == ("vpn.shared", "fail") and "missing" in got.summary
    srt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE)
    srt.docker.set_health(vpn.SHARED_CONTAINER, "healthy")
    assert preflight.check_vpn_shared(ctx).status == "ok"


# --- API -----------------------------------------------------------------------------------------


@pytest.fixture
def vapi(cli, state_dir, tmp_path, cheap_hash):
    """The panel fixture apps plus ``vpn2``, a second VPN-capable app with the same container port."""
    root = tmp_path / "apps"
    for i, (app_id, extra) in enumerate({**APPS, "vpn2": "capabilities: [vpn]"}.items()):
        (root / app_id).mkdir(parents=True)
        (root / app_id / "app.yml").write_text(
            TEMPLATE.format(id=app_id, web=22000 + i, host=7000 + i, extra=extra), encoding="utf-8")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    yield Api(rt)
    rt.db.close()


def paths(r):
    assert r.status_code == 422, r.text
    return {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}


def test_get_and_put_the_shared_tunnel(vapi):
    c = vapi.client()
    got = c.get("/api/vpn").json()
    assert got["members"] == [] and got["running"] is False and got["problems"]
    assert "vpn.enabled" in paths(c.put("/api/vpn", json={**TUNNEL, "enabled": True}))
    assert "vpn.wireguard_private_key" in paths(c.put("/api/vpn", json=TUNNEL))
    r = c.put("/api/vpn", json={**TUNNEL, "wireguard_private_key": "synthetic-wg-key"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["problems"] == [] and "vpn.wireguard_private_key" in body["changed"]
    assert body["options"]["wireguard_private_key"] == {"set": True}
    assert "synthetic-wg-key" not in r.text
    row = vapi.rt.db.connection().execute("SELECT options_json FROM apps WHERE id = 'vpn'").fetchone()
    assert "synthetic-wg-key" not in row[0] and json.loads(row[0])["vpn"]["provider"] == "mullvad"
    assert vapi.rt.secrets.exists("vpn.wireguard_private_key")


def test_joining_needs_a_tunnel_and_a_port_clash_is_a_422_naming_both_apps(vapi):
    from _panel_helpers import install

    c = vapi.client()
    install(vapi.rt, "gpuvpn")
    assert "not set up" in paths(c.put("/api/apps/gpuvpn/options", json={"vpn": SHARED}))["vpn.mode"]
    assert c.put("/api/vpn", json={**TUNNEL, "wireguard_private_key": "synthetic-wg-key"}).status_code == 200
    install(vapi.rt, "vpn2", options={"vpn": SHARED})
    msg = paths(c.put("/api/apps/gpuvpn/options", json={"vpn": SHARED}))["vpn.mode"]
    assert "also used by vpn2" in msg and "gpuvpn cannot join it" in msg
    assert c.get("/api/vpn").json()["members"] == ["vpn2"]


def test_redeploy_the_shared_tunnel_is_a_job(vapi):
    r = vapi.client().post("/api/vpn/redeploy")
    assert r.status_code == 202 and r.headers["Location"] == f"/api/jobs/{r.json()['job_id']}"


def test_a_static_address_on_a_shared_member_is_a_422_at_save(vapi):  # M4
    from _panel_helpers import install

    c = vapi.client()
    assert c.put("/api/vpn", json={**TUNNEL, "wireguard_private_key": "synthetic-wg-key"}).status_code == 200
    install(vapi.rt, "vpn2", options={"vpn": SHARED})
    assert "no address of its own" in paths(c.put("/api/apps/vpn2/options/network", json={"static_v4": "auto"}))[
        "vpn.mode"]  # fmt: skip
    assert "network" not in records.get_app(vapi.rt.db, "vpn2").options  # nothing stored


# --- the review fixes of PR #491 ------------------------------------------------------------------


def test_a_tunnel_that_turns_unhealthy_fails_the_join_and_is_put_back(srt):  # H1
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    before = (srt.paths.stacks / "vpn" / "compose.yml").read_bytes()
    member(srt, "b")
    srt.docker.tunnel_health = "unhealthy"
    with pytest.raises(HealthGateFailed, match="unhealthy"):
        shared_vpn.reconcile(ctx, "b")
    assert (srt.paths.stacks / "vpn" / "compose.yml").read_bytes() == before
    assert shared_vpn.deployed(srt) == ["a"]


def test_a_tunnel_that_never_becomes_healthy_times_out_and_the_join_is_rolled_back(srt, monkeypatch):  # H1
    ticks = iter(range(0, 100_000, 100))
    monkeypatch.setattr(shared_vpn, "_clock", lambda: next(ticks), raising=False)
    monkeypatch.setattr(shared_vpn, "_sleep", lambda s: None, raising=False)
    member(srt, "a")
    srt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun", labels=MANAGED)
    srt.docker.tunnel_health = "starting"
    with pytest.raises(HealthGateFailed, match="starting"):
        shared_vpn.reconcile(StubCtx(srt), "a")
    assert shared_vpn.deployed(srt) == [] and not (srt.paths.stacks / "vpn").exists()
    assert srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]  # back up: the join failed (REV-614)


def test_a_member_that_turned_its_vpn_off_stays_on_the_tunnel_until_its_own_job(srt):  # M1
    ctx = StubCtx(srt)
    for a in ("a", "b"):
        member(srt, a)
        shared_vpn.reconcile(ctx, a)
    member(srt, "a", {"enabled": False})  # stored off; a's own job has not run yet
    member(srt, "c")
    assert shared_vpn.reconcile(ctx, "c").others == ["a", "b"]
    assert shared_vpn.deployed(srt) == ["a", "b", "c"]
    assert health.gluetun_of(srt, "a") == vpn.SHARED_CONTAINER
    srt.docker.set_health(vpn.SHARED_CONTAINER, "unhealthy")
    got = preflight.check_vpn_shared(SimpleNamespace(db=srt.db, docker=srt.docker))
    assert "a, b, c have no network" in got.summary
    assert shared_vpn.reconcile(ctx, "a").others == ["b", "c"]  # its own job moves it
    assert not health.on_shared(srt, "a")


def test_the_cascade_skips_a_held_member_and_the_rollback_gates_the_mounts(srt, monkeypatch):  # M2, N1
    for a in ("a", "b"):
        member(srt, a)
    seen, ctx = [], StubCtx(srt)

    def mounts(ctx, app_id, **kw):
        seen.append(("mounts", app_id))
        if app_id == "a":
            raise LifecycleError("a is held: a required mount is missing")

    monkeypatch.setattr(shared_vpn, "require_app_mounts", mounts, raising=False)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: seen.append(("restart", a)))
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: seen.append(("gate", m.id)))
    shared_vpn.cascade(ctx, shared_vpn.Change("x", ["a", "b"], []))  # a hold is not a job failure (N1)
    assert seen == [("mounts", "a"), ("mounts", "b"), ("restart", "b"), ("gate", "b")]
    assert any("a: skipped, held" in line for line in ctx.lines)
    seen.clear()
    change = shared_vpn.Change("x", [], ["a", "b"], {})
    change.upped = True
    shared_vpn.rollback(ctx, change)
    assert seen == [("mounts", "a"), ("mounts", "b"), ("restart", "b")]


def test_a_mount_check_error_is_collected_and_the_cascade_goes_on(srt, monkeypatch):  # R1
    for a in ("a", "b"):
        member(srt, a)
    seen = []

    def mounts(ctx, app_id, **kw):
        if app_id == "a":
            raise OSError("stat failed")

    monkeypatch.setattr(shared_vpn, "require_app_mounts", mounts, raising=False)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: seen.append(("restart", a)))
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: seen.append(("gate", m.id)))
    with pytest.raises(LifecycleError, match=r"recreated: a: stat failed$"):
        shared_vpn.cascade(StubCtx(srt), shared_vpn.Change("x", ["a", "b"], []))
    assert seen == [("restart", "b"), ("gate", "b")]


def test_a_rolled_back_join_starts_the_old_own_gluetun_it_stopped_again(srt):  # M3, D22, REV-614 #3
    member(srt, "a")
    srt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun", labels=MANAGED)
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(StubCtx(srt), "a")
    calls = [(c.method, c.args.get("name")) for c in srt.docker.calls]
    assert ("start_container", "cs-a-gluetun") in calls and "remove_container" not in {c[0] for c in calls}
    assert srt.docker.inspect_container("cs-a-gluetun")["State"]["Running"]


def test_setting_a_members_edge_takes_the_tunnel_locks(srt):  # L3
    for a in ("a", "b"):
        member(srt, a)
        shared_vpn.reconcile(StubCtx(srt), a)
    assert {"app:vpn", "app:b"} <= set(edge._set_locks({"app": "a"}, srt))
    assert "app:vpn" not in edge._set_locks({"app": "c"}, srt)


def test_a_member_render_sees_the_static_addresses(srt, monkeypatch):  # L5
    member(srt, "a")
    srt.db.connection().execute(
        "INSERT INTO addresses(app_id, container, network, family, address, created_at)"
        " VALUES ('b', 'main', ?, 'v4', '172.30.0.9', 'x')", (srt.settings.network.name,))  # fmt: skip
    srt.db.connection().commit()
    monkeypatch.setattr(shared_vpn, "SharedMember", SimpleNamespace(of=lambda m, ctx: ctx))
    assert shared_vpn._member(srt, "a").app_addresses == {"b": AppAddress("172.30.0.9")}


def test_a_rollback_writes_the_stack_files_through_the_0600_atomic_write(srt, monkeypatch):  # L8
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    stack = srt.paths.stacks / "vpn"
    snap = {n: shared_vpn._read(stack / n) for n in shared_vpn._STACK_FILES}
    shutil.rmtree(stack)
    seen, real = [], stack_mod.atomic_write
    monkeypatch.setattr(stack_mod, "atomic_write", lambda p, d, mode=0o600: seen.append((p.name, mode)) or real(p, d, mode))
    shared_vpn.rollback(ctx, shared_vpn.Change("b", [], ["a"], snap))
    assert sorted(seen) == sorted((Path(n).name, 0o640 if n.startswith("files/") else 0o600)
                                  for n, d in snap.items() if d is not None)  # fmt: skip
    assert (stack / "compose.yml").read_bytes() == snap["compose.yml"]
    # S2: the filter is part of the snapshot, so the restored tunnel never runs one computed for the failed plan
    assert snap["files/post-rules.txt"] and (stack / "files" / "post-rules.txt").read_bytes() == snap["files/post-rules.txt"]
    if os.name == "posix":  # N1: files/ is left as _write_files leaves it, so gluetun can read the filter again
        assert (stack / "files").stat().st_mode & 0o777 == 0o750


def test_a_rollback_removes_a_port_filter_the_failed_attempt_added(srt):  # WP-294 S2
    ctx = StubCtx(srt)
    stack = srt.paths.stacks / "vpn"
    (stack / "files").mkdir(parents=True)
    (stack / "files" / "post-rules.txt").write_bytes(b"# the failed attempt's filter\n")
    snap = {"compose.yml": b"name: cs-vpn\n", ".env": b"", "files/post-rules.txt": None}  # no filter before
    shared_vpn.rollback(ctx, shared_vpn.Change("b", [], [], snap))
    assert not (stack / "files" / "post-rules.txt").exists() and (stack / "compose.yml").is_file()


def test_the_duplicate_key_warning_compares_against_the_shared_key(srt):  # L9
    srt.secrets.set("a.vpn_wireguard_private_key", "synthetic-wg-key", kind="password", owner_app="a")
    assert options._duplicate_key_apps(srt, "a") == ["the shared VPN"]
    srt.secrets.set("b.vpn_wireguard_private_key", "another-synthetic-key", kind="password", owner_app="b")
    assert options._duplicate_key_apps(srt, "b") == []


# --- the second review pass of PR #491 ------------------------------------------------------------


def errors(r):
    assert r.status_code == 422, r.text
    return [(".".join(e["loc"]), e["msg"]) for e in r.json()["detail"]["errors"]]


ADDRESS = ("vpn.mode", "a shared-VPN member has no address of its own; clear network.static_v4/static_v6")


def test_a_network_save_on_a_shared_member_reports_only_the_address_problem(vapi):  # M4 remainder
    from _panel_helpers import install

    c = vapi.client()
    install(vapi.rt, "vpn2", options={"vpn": SHARED})  # the tunnel is not set up: not a network-save problem
    static = {"static_v4": "auto"}
    assert errors(c.put("/api/apps/vpn2/options/network", json=static)) == [ADDRESS]
    assert errors(c.put("/api/apps/vpn2/options", json={"network": static})) == [ADDRESS]  # the general PUT too
    assert errors(c.put("/api/apps/gpuvpn/options", json={"network": static, "vpn": SHARED})).count(ADDRESS) == 1
    assert "network" not in records.get_app(vapi.rt.db, "vpn2").options


def test_an_update_refuses_a_pending_shared_vpn_change(srt):  # L4a
    from stackhull.lifecycle import alloc
    from stackhull.updates import apply

    def refused(app_id):
        with pytest.raises(apply._Step, match=f"redeploy {app_id} first: its shared-VPN change is pending") as got:
            apply._Update._render(SimpleNamespace(rt=srt, id=app_id))
        return got.value.cls == "render"

    member(srt, "a")
    alloc.allocate_app(srt, srt.registry.get("a"), {"vpn": SHARED}, "lan")
    assert refused("a")  # a pending joiner
    shared_vpn.reconcile(StubCtx(srt), "a")
    assert shared_vpn.member_pending(srt, "a") is False
    srt.db.connection().execute("UPDATE ports SET host_port = host_port + 1 WHERE app_id = 'a'")
    srt.db.connection().commit()
    assert refused("a")  # its rows moved away from what cs-vpn publishes
    srt.db.connection().execute("UPDATE ports SET host_port = host_port - 1 WHERE app_id = 'a'")
    srt.db.connection().commit()
    member(srt, "a", {"enabled": False})
    assert refused("a")  # a pending leaver
    assert shared_vpn.member_pending(srt, "c") is False  # not on the shared VPN at all


def test_a_rollback_after_a_failed_pull_restarts_no_member(srt):  # N2
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    before = (srt.paths.stacks / "vpn" / "compose.yml").read_bytes()
    member(srt, "b")
    srt.docker.calls.clear()
    srt.docker.fail_next("compose_pull", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")
    methods = [c.method for c in srt.docker.calls]
    assert "compose_up" not in methods and "compose_restart" not in methods  # Docker never changed
    assert (srt.paths.stacks / "vpn" / "compose.yml").read_bytes() == before
    assert shared_vpn.deployed(srt) == ["a"]


def test_a_rollback_waits_for_the_restored_tunnel_before_restarting_members(srt, monkeypatch):  # N2
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    member(srt, "b")
    seen = []

    def wait(c):
        seen.append("wait")
        raise HealthGateFailed("docker health starting")

    monkeypatch.setattr(shared_vpn, "_wait_tunnel", wait)
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: None)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: seen.append(("restart", a)))
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")
    assert seen == ["wait", ("restart", "a")]  # a failed wait is logged; the members still get their restart
    assert any("is not healthy" in line for line in ctx.lines)


def test_only_the_recorded_member_list_puts_an_app_on_the_shared_gluetun(srt):  # N3
    ctx = StubCtx(srt)
    member(srt, "a")
    assert not health.on_shared(srt, "a") and health.pending_join(srt, "a")  # stored, not applied yet
    assert health.gluetun_of(srt, "a") == vpn.SHARED_CONTAINER  # the namespace it is to join (WP-158)
    shared_vpn.reconcile(ctx, "a")
    assert health.on_shared(srt, "a") and not health.pending_join(srt, "a")
    member(srt, "b")
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")
    assert not health.on_shared(srt, "b") and health.pending_join(srt, "b")  # a rolled-back joiner too


# --- WP-81: Docker pins container:cs-vpn-gluetun by id; a joiner's main publishes its own ports ---------------


def on_tunnel(rt, app_id, status="running"):
    """Create the member's main container as its render does: ``network_mode: container:cs-vpn-gluetun``."""
    stack = rt.paths.stacks / app_id
    stack.mkdir(parents=True, exist_ok=True)
    (stack / "compose.yml").write_text(yaml.safe_dump({"services": {app_id: {
        "container_name": f"cs-{app_id}", "image": "example.com/app:1", "labels": MANAGED,
        "network_mode": f"container:{vpn.SHARED_CONTAINER}"}}}))  # fmt: skip
    assert rt.docker.compose_up(ProjectName.for_app(app_id), stack).ok
    rt.docker.containers[f"cs-{app_id}"].status = status


def joined(rt, app_id):
    return rt.docker.inspect_container(f"cs-{app_id}")["HostConfig"]["NetworkMode"]


def tunnel_id(rt):
    return rt.docker.inspect_container(vpn.SHARED_CONTAINER)["Id"]


def recreate_then_fail(rt, monkeypatch):
    """The VM failure: the next cs-vpn up recreates cs-vpn-gluetun, then cannot bind a port."""
    up, box = rt.docker.compose_up, {"armed": True}

    def compose_up(project, stack_dir, **kw):
        res = up(project, stack_dir, **kw)
        if str(project) == "cs-vpn" and box.pop("armed", False):
            return rt.docker._result(False, ["Bind for 0.0.0.0:42069 failed: port is already allocated"], None)
        return res

    monkeypatch.setattr(rt.docker, "compose_up", compose_up)


def test_a_joiner_with_direct_ports_stops_its_main_before_up_and_is_left_stopped_on_rollback(srt, monkeypatch):
    ctx = StubCtx(srt)
    member(srt, "a")
    srt.docker.add_container("cs-a", project="cs-a", service="a", labels=MANAGED,
                               inspect_extra={"HostConfig": {"NetworkMode": "container:cs-a-gluetun"}})  # an old own one
    seen = []
    monkeypatch.setattr(shared_vpn, "require_app_mounts", lambda c, a, **kw: seen.append(("mounts", a)))
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["port is already allocated"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "a")
    calls = [(c.method, c.args.get("name") or c.args.get("project")) for c in srt.docker.calls]
    assert calls.index(("stop_container", "cs-a")) < calls.index(("compose_up", "cs-vpn"))
    assert ("start_container", "cs-a") not in calls  # its own gluetun is gone: no live tunnel (fail closed)
    assert not srt.docker.inspect_container("cs-a")["State"]["Running"]
    assert any("stopping cs-a to free its ports" in line for line in ctx.lines)
    assert any("left stopped" in line for line in ctx.lines)
    srt.docker.calls.clear()
    srt.docker.containers["cs-a"].status = "running"  # the operator started it again
    assert shared_vpn.reconcile(ctx, "a").stopped == ["cs-a"]  # the join that works stops it too


def test_the_cascade_recreates_a_member_onto_the_recreated_tunnel(srt, monkeypatch):
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    on_tunnel(srt, "a")
    member(srt, "b")
    change = shared_vpn.reconcile(ctx, "b")
    assert joined(srt, "a") != f"container:{tunnel_id(srt)}" and health.namespace_gone(srt, "a")
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    srt.docker.calls.clear()
    shared_vpn.cascade(ctx, change)
    calls = [(c.method, c.args.get("project"), c.args.get("services")) for c in srt.docker.calls]
    assert ("compose_recreate", "cs-a", ["a"]) in calls and "compose_restart" not in {c[0] for c in calls}
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}" and not health.namespace_gone(srt, "a")


def test_a_rollback_recreates_every_member_onto_the_restored_tunnel(srt, monkeypatch):
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    on_tunnel(srt, "a")
    member(srt, "b")
    srt.docker.add_container("cs-b", project="cs-b", service="b", labels=MANAGED,
                             inspect_extra={"HostConfig": {"NetworkMode": "container:cs-b-gluetun"}})  # an old own one
    recreate_then_fail(srt, monkeypatch)
    srt.docker.calls.clear()
    with pytest.raises(LifecycleError, match="compose up failed for cs-vpn"):
        shared_vpn.reconcile(ctx, "b")
    methods = [c.method for c in srt.docker.calls]
    assert "compose_recreate" in methods and "compose_restart" not in methods
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}"
    assert srt.docker.inspect_container("cs-a")["State"]["Running"]
    assert not srt.docker.inspect_container("cs-b")["State"]["Running"]  # fail closed: its old tunnel is gone
    assert shared_vpn.deployed(srt) == ["a"] and not any("warning" in line for line in ctx.lines)


def test_fix_namespace_recreates_a_shared_member_on_a_dead_namespace(srt):
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    on_tunnel(srt, "a", status="exited")  # the VM's prowlarr: Exited (128) on a deleted gluetun's id
    srt.docker.containers["cs-a"].joins = "0" * 64
    assert health.namespace_gone(srt, "a") and not health.namespace_stale(srt, "a")  # stale misses it
    redeploy.fix_namespace(ctx, "a")
    assert "compose_restart" not in [c.method for c in srt.docker.calls]
    assert ("compose_recreate", ["a"]) in [(c.method, c.args.get("services")) for c in srt.docker.calls]
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}"
    assert any("replaced gluetun; recreating it" in line for line in ctx.lines)


def test_doctor_flags_an_exited_member_stranded_on_a_replaced_tunnel_and_says_redeploy(srt):  # WP-82 C
    ctx = SimpleNamespace(db=srt.db, docker=srt.docker)
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    on_tunnel(srt, "a")
    assert preflight.check_vpn_namespace(ctx).status == "ok"  # on the current tunnel
    srt.docker.containers["cs-a"].status, srt.docker.containers["cs-a"].joins = "exited", "0" * 64
    got = preflight.check_vpn_namespace(ctx)
    assert (got.status, got.data) == ("warn", {"apps": ["a"]}), got
    assert got.hint == "Redeploy a (cs redeploy a)"


def test_a_member_on_a_dead_namespace_is_healed_by_its_own_redeploy(life, monkeypatch, port):
    rt = life.build(a={"port": port})
    install_app(StubCtx(rt), "a")
    rt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE)
    shared_vpn._record(rt, ["a"])
    rt.docker.containers["cs-a"].joins, rt.docker.containers["cs-a"].status = "0" * 64, "exited"
    monkeypatch.setattr(shared_vpn, "reconcile", lambda c, app_id, **kw: None)  # the tunnel itself is current
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    ctx = StubCtx(rt)
    rt.docker.calls.clear()
    redeploy_app(ctx, "a")
    methods = [c.method for c in rt.docker.calls]
    assert methods.index("compose_recreate") < methods.index("compose_up")  # up alone cannot start it there
    assert rt.docker.inspect_container("cs-a")["State"]["Running"] and not health.namespace_gone(rt, "a")


def test_vpn_redeploy_heals_stuck_members_and_skips_stopped_and_held_ones(srt, monkeypatch):
    ctx = StubCtx(srt)
    for a in ("a", "b", "c"):
        member(srt, a)
    shared_vpn.reconcile(ctx, "a")
    for a in ("a", "b", "c"):
        on_tunnel(srt, a, status="exited")
        srt.docker.containers[f"cs-{a}"].joins = "0" * 64
    shared_vpn._record(srt, ["a", "b", "c"])
    records.set_desired_state(srt.db, "c", "stopped")
    monkeypatch.setattr(shared_vpn, "reconcile", lambda c, app_id, **kw: None)
    seen = []

    def mounts(c, app_id, **kw):
        if app_id == "b":
            raise LifecycleError("b is held")

    monkeypatch.setattr(shared_vpn, "require_app_mounts", mounts)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: seen.append(("recreate", a)))
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: seen.append(("gate", m.id)))
    shared_vpn._redeploy_job(ctx, {})
    assert seen == [("recreate", "a"), ("gate", "a")]  # c stays stopped (ADR-072), b is held (R59)
    assert any("still on a replaced cs-vpn-gluetun: a, b, c" in line for line in ctx.lines)


# --- WP-101: a rolled-back reconcile keeps the stored settings pending ------------------------------------


def changed_settings(rt):
    """One member on the tunnel, then a ``PUT /api/vpn`` save that the running tunnel does not have yet."""
    member(rt, "a")
    shared_vpn.reconcile(StubCtx(rt), "a")
    assert shared_vpn.store(rt, {"server_countries": ["Norway"]})["pending_redeploy"] is True


def test_a_vpn_redeploy_that_fails_the_health_gate_keeps_the_settings_pending(srt):
    changed_settings(srt)
    before = (srt.paths.stacks / "vpn" / "compose.yml").read_bytes()
    srt.docker.tunnel_health = "unhealthy"
    with pytest.raises(HealthGateFailed, match="unhealthy"):
        shared_vpn._redeploy(StubCtx(srt))
    assert shared_vpn.pending(srt) is True and shared_vpn.view(srt)["pending_redeploy"] is True
    assert shared_vpn.deployed(srt) == ["a"] and (srt.paths.stacks / "vpn" / "compose.yml").read_bytes() == before
    assert shared_vpn.group(srt)["server_countries"] == ["Norway"]  # the stored settings stay as saved


def test_a_vpn_redeploy_whose_pull_fails_keeps_the_settings_pending(srt):
    changed_settings(srt)
    srt.docker.fail_next("compose_pull", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn._redeploy(StubCtx(srt))
    assert shared_vpn.pending(srt) is True and shared_vpn.deployed(srt) == ["a"]


def test_a_failed_join_on_a_clean_tunnel_leaves_nothing_pending(srt):
    ctx = StubCtx(srt)
    member(srt, "a")
    shared_vpn.reconcile(ctx, "a")
    member(srt, "b")
    srt.docker.fail_next("compose_up", srt.docker._result(False, ["synthetic failure"], None))
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")
    assert shared_vpn.pending(srt) is False and shared_vpn.deployed(srt) == ["a"]


def test_a_good_vpn_redeploy_clears_the_pending_settings(srt, monkeypatch):
    changed_settings(srt)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: None)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    shared_vpn._redeploy(StubCtx(srt))
    assert shared_vpn.pending(srt) is False and shared_vpn.deployed(srt) == ["a"]
    assert "Norway" in json.dumps(gluetun(srt)["environment"])


def test_a_member_job_that_rolls_back_a_recreated_tunnel_puts_the_pending_flag_back(srt, monkeypatch):
    changed_settings(srt)  # redeploy_app rolls a reconcile back after it returned (its own step failed)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: None)
    ctx = StubCtx(srt)
    member(srt, "b")
    change = shared_vpn.reconcile(ctx, "b")
    assert change.dirty is True and shared_vpn.pending(srt) is False
    shared_vpn.rollback(ctx, change)
    assert shared_vpn.pending(srt) is True and shared_vpn.deployed(srt) == ["a"]


def test_a_shared_tunnel_credential_or_endpoint_change_needs_a_recent_reauth(vapi, monkeypatch):
    """AUD-2 on ``PUT /api/vpn``: a kept key must not follow a new endpoint without the password."""
    from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

    assert vapi.client().put("/api/vpn", json={**TUNNEL, "wireguard_private_key": "synthetic-wg-key"}).status_code == 200
    setup_admin(vapi)
    clock = freeze(monkeypatch)
    b = Browser(vapi)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    for change in ({"server_countries": ["Norway"]}, {"provider": "other-example"},
                   {"wireguard_private_key": "synthetic-wg-key-2"}):  # fmt: skip
        r = b.request("PUT", "/api/vpn", json={**TUNNEL, **change})
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), change
    assert shared_vpn.group(vapi.rt)["server_countries"] == TUNNEL["server_countries"]
    assert b.request("PUT", "/api/vpn", json={**TUNNEL, "lan_subnets": ["192.168.2.0/24"]}).status_code == 200
    assert b.request("PUT", "/api/vpn", json=b.get("/api/vpn").json()["options"]).status_code == 200  # a round trip
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", "/api/vpn", json={**TUNNEL, "server_countries": ["Norway"]}).status_code == 200


def test_the_endpoint_comparison_normalises_and_ignores_set_flags():
    stored = {"provider": "custom", "endpoint_host": "vpn.example.com", "endpoint_port": 51820}
    assert not vpn.needs_reauth(stored, {"endpoint_host": "VPN.example.com.", "endpoint_family": None,
                                         "wireguard_private_key": {"set": True}})  # fmt: skip
    assert vpn.needs_reauth(stored, {"endpoint_host": "vpn.example.net"})
    assert vpn.needs_reauth(stored, {"endpoint_port": 51821})
    assert vpn.needs_reauth(stored, {"endpoint_ip": "192.0.2.7"})
    assert not vpn.needs_reauth(stored, {"enabled": True, "mode": "shared"}) and not vpn.needs_reauth(stored, None)


# --- WP-150: cs-vpn joins a member's internal sidecar network (ADR-079) ---------------------------------------


def test_the_sidecar_network_is_created_before_cs_vpn_joins_it_and_dropped_on_remove():
    from stackhull.docker.fake import FakeDocker

    class _Reg:
        def get(self, app_id):
            return SimpleNamespace(vpn_sidecars={"redis": 1} if app_id == "paperless" else {})

    class _Db:
        def connection(self):
            return self

        def execute(self, *a):
            return [{"address": "10.98.7.0/24"}]

    docker, logs = FakeDocker(), []
    rt = SimpleNamespace(docker=docker, registry=_Reg(), db=_Db(),
                         settings=Settings.model_validate(SETTINGS))  # fmt: skip
    ctx = SimpleNamespace(runtime=rt, log=logs.append)
    shared_vpn.ensure_sidecar_networks(ctx, ["paperless", "qbittorrent"])
    net = docker.network_inspect("cs-paperless-vpn")
    assert net["Internal"] is True and net["IPAM"]["Config"][0]["Subnet"] == "10.98.7.0/24"
    assert net["Labels"]["com.docker.compose.project"] == "cs-paperless"
    assert docker.network_inspect("cs-qbittorrent-vpn") is None  # no sidecars: no network
    shared_vpn.ensure_sidecar_networks(ctx, ["paperless"])  # idempotent
    assert len(logs) == 1
    shared_vpn.drop_sidecar_network(ctx, "paperless")
    assert docker.network_inspect("cs-paperless-vpn") is None
    shared_vpn.drop_sidecar_network(ctx, "qbittorrent")  # nothing to do, nothing asked of Docker


# --- WP-180: the vpn.pending doctor check, the rollback's log line and a stored IPv6-only tunnel ----------------


def pending_check(rt):
    return preflight.check_vpn_pending(SimpleNamespace(db=rt.db, secrets=rt.secrets, docker=rt.docker))


def test_vpn_pending_is_silent_without_a_deployed_tunnel_ok_when_clean_and_warns_when_pending(srt):
    assert pending_check(srt) is None  # a stored tunnel nobody joined yet: nothing runs
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    got = pending_check(srt)
    assert (got.id, got.status) == ("vpn.pending", "ok")
    assert shared_vpn.store(srt, {"server_countries": ["Norway"]})["pending_redeploy"] is True
    got = pending_check(srt)
    assert (got.id, got.status) == ("vpn.pending", "warn")
    assert "the saved VPN settings are not running" in got.summary and "previous settings still run" in got.summary
    assert "POST /api/vpn/redeploy" in got.hint and got.data == {"problems": []}
    assert "Norway" not in got.summary + got.hint  # names paths only, never a value


def test_vpn_pending_is_registered_for_the_doctor():
    from stackhull.core import checks

    reg = checks._REGISTRY["vpn.pending"]
    assert "doctor" in reg.phases and 35 <= reg.order <= 39


def healthy_restore(rt, monkeypatch):
    """The new tunnel comes up unhealthy; the restored one (the next cs-vpn up) is healthy again."""
    up = rt.docker.compose_up

    def flip(project, stack_dir, **kw):
        res = up(project, stack_dir, **kw)
        rt.docker.tunnel_health = "healthy"
        return res

    monkeypatch.setattr(rt.docker, "compose_up", flip)
    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", lambda c, a: None)
    rt.docker.tunnel_health = "unhealthy"


def test_a_vpn_redeploy_that_fails_the_gate_logs_that_the_old_settings_run_and_the_new_stay_pending(srt, monkeypatch):
    changed_settings(srt)
    healthy_restore(srt, monkeypatch)
    ctx = StubCtx(srt)
    with pytest.raises(HealthGateFailed, match="unhealthy"):
        shared_vpn._redeploy(ctx)
    assert ctx.lines.count(shared_vpn.PENDING_LOG) == 1
    assert "did not become healthy with the new settings" in shared_vpn.PENDING_LOG
    assert "stay saved (pending)" in shared_vpn.PENDING_LOG
    assert shared_vpn.pending(srt) is True and pending_check(srt).status == "warn"


def test_no_pending_line_when_the_restored_tunnel_is_unhealthy_or_nothing_was_pending(srt, monkeypatch):
    changed_settings(srt)
    srt.docker.tunnel_health = "unhealthy"  # the restored one stays unhealthy too
    ctx = StubCtx(srt)
    with pytest.raises(HealthGateFailed):
        shared_vpn._redeploy(ctx)
    assert shared_vpn.PENDING_LOG not in ctx.lines
    srt.docker.fail_next("compose_pull", srt.docker._result(False, ["synthetic failure"], None))
    ctx = StubCtx(srt)
    with pytest.raises(LifecycleError):
        shared_vpn._redeploy(ctx)  # not a health gate: the line is the gate's only
    assert shared_vpn.PENDING_LOG not in ctx.lines


def test_a_stored_ipv6_only_tunnel_is_reported_not_crashed_on(srt):
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    before = (srt.paths.stacks / "vpn" / "compose.yml").read_bytes()
    row = records.get_app(srt.db, vpn.SHARED_ID).options  # a pre-WP-180 save: stored, never validated again
    group = {**row["vpn"], "wireguard_addresses": ["2001:db8:64::2/128"]}
    records.upsert_app(srt.db, vpn.SHARED_ID, options={**row, "vpn": group, "dirty": True}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    assert {"path": "vpn.wireguard_addresses", "message": vpn.IPV6_ONLY} in shared_vpn.view(srt)["problems"]
    got = pending_check(srt)
    assert got.status == "warn" and got.data == {"problems": ["vpn.wireguard_addresses"]}
    assert "vpn.wireguard_addresses" in got.hint and "2001:db8" not in got.summary + got.hint
    with pytest.raises(LifecycleError, match="IPv6-only"):
        shared_vpn._redeploy(StubCtx(srt))  # refused at render, before anything is pulled or recreated
    assert (srt.paths.stacks / "vpn" / "compose.yml").read_bytes() == before
    assert shared_vpn.deployed(srt) == ["a"] and shared_vpn.pending(srt) is True


def _spy_render(srt, monkeypatch):
    seen = {}
    monkeypatch.setattr(shared_vpn, "_member", lambda rt, a: a)
    monkeypatch.setattr(shared_vpn, "_connected", lambda rt, members: ())
    monkeypatch.setattr(shared_vpn, "port_filter", lambda rt, members: ())
    monkeypatch.setattr(shared_vpn, "render_shared_vpn", lambda *a, **kw: seen.update(kw) or "rendered")
    return seen


def test_the_tunnel_render_passes_the_daemons_gw_priority_support(srt, monkeypatch):
    seen = _spy_render(srt, monkeypatch)
    calls = []
    monkeypatch.setattr(shared_vpn, "supports_gw_priority", lambda docker: calls.append(docker) or True)
    assert shared_vpn._render(srt, ["a"]) == "rendered"
    assert seen["supports_gw_priority"] is True and calls == [srt.docker]


def test_an_unreachable_daemon_reads_as_no_gw_priority_support(srt, monkeypatch):
    from stackhull.docker.controller import DockerUnavailable

    seen = _spy_render(srt, monkeypatch)

    def down(docker):
        raise DockerUnavailable("no daemon")

    monkeypatch.setattr(shared_vpn, "supports_gw_priority", down)
    shared_vpn._render(srt, ["a"])
    assert seen["supports_gw_priority"] is False


def test_the_real_tunnel_render_has_the_pids_limit(srt):
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")
    assert gluetun(srt)["pids_limit"] == 512


def test_a_new_broad_lan_subnet_on_the_tunnel_needs_acknowledgement(vapi):
    """WP-345a: ``PUT /api/vpn`` refuses a newly added broad lan_subnets entry until it is acknowledged."""
    c = vapi.client()
    body = {**TUNNEL, "wireguard_private_key": "synthetic-wg-key", "lan_subnets": ["172.30.0.0/16"]}
    r = c.put("/api/vpn", json=body)
    assert (r.status_code, r.json()["code"]) == (409, "guardrail_confirmation_required")
    assert r.json()["detail"] == {"lan_subnets": ["vpn.lan_subnets[0]"]}
    assert "lan_subnets" not in shared_vpn.group(vapi.rt)
    assert not vapi.rt.secrets.exists("vpn.wireguard_private_key")  # nothing stored, not even the credential
    ok = c.put("/api/vpn", json={**body, "acknowledge": ["vpn.lan_subnets"]})
    assert ok.status_code == 200, ok.text
    assert shared_vpn.group(vapi.rt)["lan_subnets"] == ["172.30.0.0/16"]
