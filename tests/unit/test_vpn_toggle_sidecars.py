"""Turning a sidecar app's VPN on and off, or mixing VPN and non-VPN apps, never strands a network."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, write_app

from stackhull.apps import vpn
from stackhull.docker.controller import DockerError
from stackhull.lifecycle import alloc, health, records, redeploy, shared_vpn, sidecar_net
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app
from stackhull.net import preflight
from test_shared_vpn import TUNNEL

SHARED = {"enabled": True, "mode": "shared"}
OFF = {"enabled": False}
INNER = vpn.sidecar_network("p")

APP = """
id: p
name: P
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/p
    tag: "1"
    runs_as: image
    web_port: 28000
sidecars:
  redis:
    image: example.com/redis
    tag: "7"
    runs_as: image
capabilities: [vpn]
exposure: { default: lan, allowed: [lan] }
health: { http: { container: main, port: 1, path: / }, timeout: 3 }
"""


@pytest.fixture
def prt(life, tmp_path, monkeypatch):
    """A runtime with ``p`` (one sidecar, can use the VPN), ``q`` (no sidecars) and the shared tunnel set up."""
    (tmp_path / "apps" / "p").mkdir(parents=True)
    (tmp_path / "apps" / "p" / "app.yml").write_text(APP, encoding="utf-8")
    write_app(tmp_path / "apps", "q", port=2)
    rt = life.build()
    records.upsert_app(rt.db, "vpn", options={"vpn": TUNNEL}, exposure="internal", auth_mode="none")
    rt.secrets.set("vpn.wireguard_private_key", "synthetic-wg-key", kind="password", owner_app="vpn")
    monkeypatch.setattr(shared_vpn, "_held", lambda: (shared_vpn.LOCK,))
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    up, recreate = rt.docker.compose_up, rt.docker.compose_recreate

    def healthy(project, res):  # gluetun's HEALTHCHECK, as the test sets it
        if str(project) == "cs-vpn" and res.ok and rt.docker.inspect_container(vpn.SHARED_CONTAINER):
            rt.docker.set_health(vpn.SHARED_CONTAINER, "healthy")
        return res

    monkeypatch.setattr(rt.docker, "compose_up", lambda p, s, **kw: healthy(p, up(p, s, **kw)))
    monkeypatch.setattr(rt.docker, "compose_recreate", lambda p, s, svcs, **kw: healthy(p, recreate(p, s, svcs, **kw)))
    return rt


def put(rt, app_id, group):
    records.upsert_app(rt.db, app_id, options={"vpn": dict(group)}, exposure="lan", auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)
    records.set_desired_state(rt.db, app_id, "running")


def nets(rt, name):
    return set(rt.docker.inspect_container(name)["NetworkSettings"]["Networks"])


def doctor(rt):
    return preflight.check_vpn_sidecars(SimpleNamespace(db=rt.db, docker=rt.docker, registry=rt.registry,
                                                        settings=rt.settings))  # fmt: skip


def net_calls(rt):
    return [(c.method, c.args.get("name")) for c in rt.docker.calls if c.method in ("network_create", "network_remove")]


def test_join_leave_join_moves_the_sidecar_and_removes_its_network_by_name_on_leave(prt):
    default = prt.settings.network.name
    put(prt, "p", OFF)
    redeploy_app(StubCtx(prt), "p")
    assert nets(prt, "cs-p-redis") == {default} and prt.docker.network_inspect(INNER) is None
    assert doctor(prt).status == "ok"

    put(prt, "p", SHARED)  # on
    prt.docker.calls.clear()
    redeploy_app(StubCtx(prt), "p")
    assert ("network_create", INNER) in net_calls(prt)
    assert nets(prt, "cs-p-redis") == {INNER} and INNER in nets(prt, vpn.SHARED_CONTAINER)
    assert health.on_shared(prt, "p") and doctor(prt).status == "ok"

    put(prt, "p", OFF)  # off
    prt.docker.calls.clear()
    ctx = StubCtx(prt)
    redeploy_app(ctx, "p")
    assert ("network_remove", INNER) in net_calls(prt)  # by its exact name; never a prune
    assert not any(c.method.startswith("prune") or "remove_orphans" in c.args for c in prt.docker.calls)
    assert prt.docker.network_inspect(INNER) is None and nets(prt, "cs-p-redis") == {default}
    assert any(f"removed {INNER}" in line for line in ctx.lines)
    assert doctor(prt).status == "ok"

    put(prt, "p", SHARED)  # on again: a fresh network, the sidecar on it
    prt.docker.calls.clear()
    redeploy_app(StubCtx(prt), "p")
    assert net_calls(prt) == [("network_create", INNER)]
    net = prt.docker.network_inspect(INNER)
    assert net["Internal"] is True and sidecar_net.drift(prt, "p", net) == []
    assert nets(prt, "cs-p-redis") == {INNER} and doctor(prt).status == "ok"


def test_a_sidecar_compose_left_on_the_old_network_is_recreated_by_the_redeploy(prt):
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    c = prt.docker.containers["cs-p-redis"]
    c.networks = {prt.settings.network.name: c.networks.pop(INNER)}  # as Compose kept an unchanged container
    got = doctor(prt)
    assert (got.status, got.hint, got.data) == ("fail", "Redeploy p (cs redeploy p)", {"apps": ["p"]})
    assert "cs-p-redis is not on cs-p-vpn" in got.summary
    prt.docker.calls.clear()
    ctx = StubCtx(prt)
    redeploy_app(ctx, "p")  # an unchanged render: the wrong network alone makes it act
    assert ("compose_recreate", ["p-redis"]) in [(c.method, c.args.get("services")) for c in prt.docker.calls]
    assert nets(prt, "cs-p-redis") == {INNER} and doctor(prt).status == "ok"
    assert "no changes" not in ctx.lines


def test_doctor_fails_a_non_member_sidecar_left_on_the_vpn_network(prt):
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    shared_vpn._record(prt, [])  # the member list says p is off the tunnel, its sidecar is still on cs-p-vpn
    got = doctor(prt)
    assert got.status == "fail" and got.data == {"apps": ["p"]}
    assert "cs-p-redis is still on cs-p-vpn (its app is off the shared VPN)" in got.summary
    assert got.hint == "Redeploy p (cs redeploy p)"


def test_doctor_warns_for_an_orphan_vpn_network_and_names_no_address(prt):
    put(prt, "p", OFF)
    redeploy_app(StubCtx(prt), "p")
    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=True,
                              ipam=[{"subnet": "10.98.7.0/24"}], labels={"io.stackhull.managed": "true"})
    got = doctor(prt)
    assert (got.status, got.data) == ("warn", {"apps": ["p"]})
    assert f"{INNER} is left over: p is not on the shared VPN" in got.summary
    assert "10.98" not in got.summary + got.hint
    ctx = StubCtx(prt)
    redeploy_app(ctx, "p")  # the hint's redeploy drops it, even with nothing else to do
    assert prt.docker.network_inspect(INNER) is None and doctor(prt).status == "ok"


def test_doctor_is_ok_without_sidecars_and_silent_without_installed_apps(prt):
    assert doctor(prt) is None
    put(prt, "q", OFF)
    got = doctor(prt)
    assert (got.status, got.summary) == ("ok", "no installed app has sidecars")
    assert preflight.check_vpn_sidecars(SimpleNamespace(db=None, docker=prt.docker, registry=prt.registry)) is None


def test_the_check_is_registered_for_the_doctor():
    from stackhull.core import checks

    reg = checks._REGISTRY["vpn.sidecars"]
    assert reg.fn is preflight.check_vpn_sidecars and reg.phases == frozenset({"doctor"})


def test_an_unchanged_reconcile_still_ensures_the_sidecar_networks(prt):
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    first = prt.docker.inspect_container(vpn.SHARED_CONTAINER)["Id"]
    assert shared_vpn.reconcile(StubCtx(prt), "p") is None  # nothing moved: the early return
    assert prt.docker.inspect_container(vpn.SHARED_CONTAINER)["Id"] == first
    prt.docker.containers[vpn.SHARED_CONTAINER].networks.pop(INNER)
    prt.docker.containers["cs-p-redis"].networks.pop(INNER)
    del prt.docker.networks[INNER]  # gone behind StackHull's back
    ctx = StubCtx(prt)
    change = shared_vpn.reconcile(ctx, "p")
    assert prt.docker.network_inspect(INNER) is not None  # ensured on the unchanged path too
    assert change is not None and INNER in nets(prt, vpn.SHARED_CONTAINER)  # gluetun was moved onto it
    assert ("compose_recreate", [vpn.SHARED_SERVICE]) in [(c.method, c.args.get("services")) for c in prt.docker.calls]
    assert any(f"is not on {INNER}" in line for line in ctx.lines)


def test_a_stale_network_is_recreated_when_unused_and_reported_when_in_use(prt):
    put(prt, "p", SHARED)
    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=False, ipam=[],
                              labels={"io.stackhull.managed": "true"})  # an old one: not internal
    ctx = StubCtx(prt)
    redeploy_app(ctx, "p")  # the join recreates it: nothing is attached yet
    net = prt.docker.network_inspect(INNER)
    assert net["Internal"] is True and sidecar_net.drift(prt, "p", net) == []
    assert any(f"recreating {INNER}: it differs from what p needs (not internal" in line for line in ctx.lines)

    prt.docker.networks[INNER]["Internal"] = False  # drifted while gluetun and the sidecar use it
    ctx = StubCtx(prt)
    assert shared_vpn.ensure_sidecar_networks(ctx, ["p"]) == []
    assert prt.docker.networks[INNER]["Internal"] is False  # never pulled from under a running container
    assert any("in use by" in line and "turn p's VPN off and on again" in line for line in ctx.lines)
    got = doctor(prt)
    assert got.status == "warn" and f"{INNER} differs from what p needs (not internal)" in got.summary


def test_a_drop_keeps_a_network_still_in_use_and_never_raises(prt):
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    ctx = StubCtx(prt)
    assert shared_vpn.drop_sidecar_network(ctx, "p") is False
    assert prt.docker.network_inspect(INNER) is not None
    assert any(f"{INNER} is kept: still attached to" in line for line in ctx.lines)


def test_a_links_sync_scoped_to_a_moved_app_covers_it_as_consumer_and_as_provider(prt, monkeypatch):  # item 4
    from stackhull.links import reconcile as links

    with prt.db.transaction() as conn:
        conn.executemany("INSERT INTO links(consumer, capability, provider) VALUES (?,?,?)",
                         [("p", "cap.one", "x"), ("y", "cap.two", "p"), ("z", "cap.three", "w")])  # fmt: skip
    got = [(r["consumer"], r["provider"]) for r in links._scope_rows(prt, {"app": "p"})]
    assert got == [("p", "x"), ("y", "p")]  # the flipped app as consumer and as provider; nothing else
    queued = []
    monkeypatch.setattr(links, "request_sync", lambda rt, scope, **kw: queued.append(scope))
    monkeypatch.setattr("stackhull.lifecycle.edge.trigger_apply", lambda rt: None)
    prt.runner = SimpleNamespace(accepting=True)
    monkeypatch.setattr(shared_vpn, "_seen", lambda rt, a: ("now",))
    assert shared_vpn.follow_moves(StubCtx(prt), {"p": ("before",)}) == ["p"]
    assert queued == [{"app": "p"}]


def running_only(rt, monkeypatch):
    """Make a network inspect list running endpoints only, as the real daemon does (the fake lists every state)."""
    inspect = rt.docker.network_inspect

    def view(name):
        net = inspect(name)
        if net is not None:
            net["Containers"] = {k: v for k, v in net["Containers"].items()
                                 if rt.docker.containers[v["Name"]].status == "running"}  # fmt: skip
        return net

    monkeypatch.setattr(rt.docker, "network_inspect", view)


def test_a_stopped_sidecar_keeps_its_network(prt, monkeypatch):  # review fix 1
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    prt.docker.containers[vpn.SHARED_CONTAINER].networks.pop(INNER)  # gluetun is off it already
    prt.docker.stop_container("cs-p-redis")  # still configured on it, not running
    running_only(prt, monkeypatch)
    net = prt.docker.network_inspect(INNER)
    assert sidecar_net.attached(net) == [] and sidecar_net.users(prt, "p", net) == ["cs-p-redis"]
    prt.docker.calls.clear()
    ctx = StubCtx(prt)
    assert shared_vpn.drop_sidecar_network(ctx, "p") is False
    assert any(f"{INNER} is kept: still attached to cs-p-redis" in line for line in ctx.lines)
    prt.docker.networks[INNER]["Internal"] = False  # drifted: still never recreated under the stopped sidecar
    ctx = StubCtx(prt)
    assert shared_vpn.ensure_sidecar_networks(ctx, ["p"]) == []
    assert ("network_remove", INNER) not in net_calls(prt) and prt.docker.network_inspect(INNER) is not None
    assert any("in use by cs-p-redis" in line for line in ctx.lines)


def test_a_failing_network_remove_is_never_fatal(prt):  # review fix 1
    put(prt, "p", OFF)
    redeploy_app(StubCtx(prt), "p")
    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=True, ipam=[],
                              labels={"io.stackhull.managed": "true"})  # fmt: skip
    prt.docker.fail_next("network_remove", DockerError(500, "synthetic daemon error"))
    ctx = StubCtx(prt)
    assert shared_vpn.drop_sidecar_network(ctx, "p") is False
    assert any(f"{INNER} could not be removed: " in line for line in ctx.lines)
    prt.docker.networks[INNER]["Internal"] = False
    prt.docker.fail_next("network_remove", DockerError(500, "synthetic daemon error"))
    ctx = StubCtx(prt)
    assert shared_vpn.ensure_sidecar_networks(ctx, ["p"]) == []
    assert any(f"{INNER} could not be recreated: DockerError" in line for line in ctx.lines)


def test_a_failed_recreate_puts_the_old_network_back(prt):  # review fix 2
    put(prt, "p", SHARED)
    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=False,
                              ipam=[{"subnet": "10.98.7.0/24"}],
                              labels={"io.stackhull.managed": "true", "x.keep": "1"})  # fmt: skip
    prt.docker.fail_next("network_create", DockerError(400, "Pool overlaps with other one on this address space"))
    ctx = StubCtx(prt)
    assert shared_vpn.ensure_sidecar_networks(ctx, ["p"]) == []
    net = prt.docker.network_inspect(INNER)
    assert net is not None and net["Internal"] is False and net["Labels"]["x.keep"] == "1"
    assert [c["Subnet"] for c in net["IPAM"]["Config"]] == ["10.98.7.0/24"]
    assert any("restoring its previous settings" in line for line in ctx.lines)
    for _ in range(2):  # the new one and the old one both fail: the job says so, never silently
        prt.docker.fail_next("network_create", DockerError(400, "Pool overlaps"))
    with pytest.raises(LifecycleError, match=f"{INNER} was removed and could not be created again"):
        shared_vpn.ensure_sidecar_networks(StubCtx(prt), ["p"])


def test_doctor_says_a_join_did_not_complete_and_its_rollback_drops_the_network(prt, monkeypatch):  # fix 3
    put(prt, "p", OFF)
    redeploy_app(StubCtx(prt), "p")
    put(prt, "p", SHARED)
    calls = []

    def mounts(ctx, app_id, **kw):  # the second check is right before the pull: after cs-vpn was reconciled
        calls.append(app_id)
        if len(calls) == 2:
            raise LifecycleError("synthetic mount loss")

    monkeypatch.setattr(redeploy, "require_app_mounts", mounts)
    ctx = StubCtx(prt)
    with pytest.raises(LifecycleError, match="synthetic mount loss"):
        redeploy_app(ctx, "p")
    assert any(f"creating {INNER}" in line for line in ctx.lines)  # the join made it
    assert not health.on_shared(prt, "p") and prt.docker.network_inspect(INNER) is None  # the rollback dropped it
    assert any(f"removed {INNER}" in line for line in ctx.lines)

    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=True, ipam=[],
                              labels={"io.stackhull.managed": "true"})  # as a rollback that kept it
    got = doctor(prt)
    assert got.status == "warn" and "its join did not complete" in got.summary
    assert got.hint.startswith("The VPN join of p did not complete: retry it (cs redeploy p)")
    assert "drops its unused network" not in got.hint


def test_the_sidecar_network_takes_only_the_wanted_families(prt):  # review fix 4
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    stored = sidecar_net._norm(alloc.vpn_subnets(prt.db, "p"))
    v4 = {s for s in stored if ":" not in s}
    assert v4 and stored - v4  # the default v6 mode stored both families
    off = SimpleNamespace(db=prt.db, docker=prt.docker, settings=SimpleNamespace(
        network=SimpleNamespace(v6_mode="off", name=prt.settings.network.name)))  # fmt: skip
    assert set(sidecar_net.wanted_subnets(off, "p")) == v4
    both = prt.docker.network_inspect(INNER)  # created with IPv6 and both subnets
    assert sidecar_net.drift(off, "p", both) == []  # a v6 pool StackHull does not want is no drift, never a recreate
    del prt.docker.networks[INNER]
    for c in (vpn.SHARED_CONTAINER, "cs-p-redis"):
        prt.docker.containers[c].networks.pop(INNER)
    prt.docker.calls.clear()
    shared_vpn._create_sidecar_network(off, "p", INNER)
    made = [c.args for c in prt.docker.calls if c.method == "network_create"][-1]
    assert made["enable_ipv6"] is False and {i["subnet"] for i in made["ipam"]} == v4
    assert sidecar_net.drift(off, "p", prt.docker.network_inspect(INNER)) == []
    assert "IPv6 off" in sidecar_net.drift(prt, "p", prt.docker.network_inspect(INNER))  # v6 wanted again


def test_a_surviving_network_is_adopted_not_re_picked(prt):  # the 1.1.6rc2 drift on a live host
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    alloc.release_app(prt.db, "p")  # an off/on cycle that dropped the rows while the network stayed in use
    assert alloc.vpn_subnets(prt.db, "p") == ()
    old = sidecar_net._norm(c["Subnet"] for c in prt.docker.network_inspect(INNER)["IPAM"]["Config"])
    assert doctor(prt).status == "ok"  # no stored rows: nothing to differ from
    prt.docker.calls.clear()
    redeploy_app(StubCtx(prt), "p")
    assert sidecar_net._norm(alloc.vpn_subnets(prt.db, "p")) == old  # taken over, never a fresh pick
    assert ("network_remove", INNER) not in net_calls(prt) and ("network_create", INNER) not in net_calls(prt)
    assert sidecar_net.drift(prt, "p", prt.docker.network_inspect(INNER)) == [] and doctor(prt).status == "ok"


def test_rows_that_differ_from_a_network_in_use_heal_on_a_redeploy(prt):
    put(prt, "p", SHARED)
    redeploy_app(StubCtx(prt), "p")
    with prt.db.transaction() as conn:  # rows picked while the old network survived (the older path)
        conn.execute("UPDATE addresses SET address = CASE family WHEN 'v4' THEN '10.250.9.0/24' "
                     "ELSE 'fd00:dead:beef::/80' END WHERE app_id = 'p' AND container = ?", (vpn.SIDECAR_NET_CONTAINER,))
    ctx = StubCtx(prt)
    assert shared_vpn.ensure_sidecar_networks(ctx, ["p"]) == []
    assert any("in use by" in line and "redeploy p (cs redeploy p) to take over its subnets" in line
               for line in ctx.lines)
    got = doctor(prt)
    assert got.status == "warn" and got.hint.startswith("Redeploy p (cs redeploy p): it takes over the subnets")
    redeploy_app(StubCtx(prt), "p")
    assert sidecar_net.drift(prt, "p", prt.docker.network_inspect(INNER)) == [] and doctor(prt).status == "ok"


def test_a_network_cs_did_not_make_is_never_adopted(prt):
    prt.docker.network_create(INNER, driver="bridge", enable_ipv6=False, internal=True,
                              ipam=[{"subnet": "10.250.8.0/24"}], labels={})
    m = prt.registry.get("p")
    assert alloc._existing_sidecar_subnets(prt, "p") == {}
    assert "10.250.8.0/24" not in alloc._pick_vpn_subnets(prt, m, {"vpn": SHARED}).values()
