"""The legacy ``cs-observe`` link network is ensured before a deploy and kept by a remove."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx

from stackhull.apps import linknet
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle import link_net, records, redeploy, remove, stack_net
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app

OBS = linknet.docker_name("observe")

LINKED = """
id: {id}
name: {id}
group: observe
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: image
    web_port: {port}
    link_networks: [observe]
    on_default_network: {on_cs}
exposure: {{ default: internal, allowed: [internal, domain] }}
health: {{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}
"""


@pytest.fixture
def lrt(life, tmp_path, monkeypatch):
    """A runtime with ``loki`` (observe only) and ``grafana`` (both networks), neither installed yet."""
    for app_id, port, on_cs in (("loki", 3100, "false"), ("grafana", 3000, "true")):
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True)
        (d / "app.yml").write_text(LINKED.format(id=app_id, port=port, on_cs=on_cs), encoding="utf-8")
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))  # the job holds it (redeploy/remove locks)
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    # the real ids carry the bundled observe links (grafana's link_metrics_store); no hook runs here
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True, status="ok", message=""))
    return life.build()


def put(rt, app_id, exposure="internal"):
    records.upsert_app(rt.db, app_id, options={}, exposure=exposure, auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)
    records.set_desired_state(rt.db, app_id, "running")


def calls(rt, method):
    return [c for c in rt.docker.calls if c.method == method]


def test_ensure_creates_the_network_once_and_is_idempotent(lrt):
    ctx = StubCtx(lrt)
    m = lrt.registry.get("loki")
    assert stack_net.ensure_app(ctx, m) == [OBS]
    assert stack_net.ensure_app(ctx, m) == []
    made = calls(lrt, "network_create")
    made = [c for c in made if c.args["name"] == OBS]
    assert len(made) == 1
    assert made[0].args["labels"] == linknet.labels("observe") and made[0].args["enable_ipv6"] is False
    net = lrt.docker.network_inspect(OBS)
    assert net["Internal"] is False and linknet.is_ours(net, "observe")
    assert net["IPAM"]["Config"][0]["Subnet"].endswith("/24")


def test_ensure_takes_the_network_lock_when_the_caller_holds_none(lrt, monkeypatch):
    taken = []
    monkeypatch.setattr(link_net, "_held", lambda: ())
    real = link_net.locks.acquire

    def spy(*names, **kw):
        taken.append(names)
        return real(*names, **kw)

    monkeypatch.setattr(link_net.locks, "acquire", spy)
    stack_net.ensure_app(StubCtx(lrt), lrt.registry.get("loki"))
    assert taken == [("network",)]


def test_an_app_without_link_networks_ensures_nothing(life):
    rt = life.build(web={"port": 1})
    assert stack_net.ensure_app(StubCtx(rt), rt.registry.get("web")) == []
    assert not [c for c in calls(rt, "network_create") if c.args["name"] == OBS]


def test_an_unmanaged_same_name_network_is_a_conflict(lrt):
    lrt.docker.network_create(OBS, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    with pytest.raises(link_net.LinkNetworkConflict, match=f"a network named {OBS} exists and is not managed"):
        stack_net.ensure_app(StubCtx(lrt), lrt.registry.get("loki"))


def test_a_drifted_managed_network_is_kept_and_warned(lrt):
    lrt.docker.network_create(OBS, driver="bridge", enable_ipv6=True, ipam=[], labels=linknet.labels("observe"))
    ctx = StubCtx(lrt)
    assert stack_net.ensure_app(ctx, lrt.registry.get("loki")) == []
    assert "IPv6 on" in ctx.text and not calls(lrt, "network_remove")


def test_redeploy_refuses_on_the_conflict_before_allocating(lrt):
    put(lrt, "loki")
    lrt.docker.network_create(OBS, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    with pytest.raises(LifecycleError, match="exists and is not managed"):
        redeploy_app(StubCtx(lrt), "loki")
    assert not calls(lrt, "compose_up")


def test_redeploy_puts_loki_on_observe_only(lrt):
    put(lrt, "loki")
    redeploy_app(StubCtx(lrt), "loki")
    nets = set(lrt.docker.inspect_container("cs-loki")["NetworkSettings"]["Networks"])
    assert nets == {OBS}


def test_remove_keeps_the_network_it_is_a_stacks_not_an_apps(lrt):
    put(lrt, "loki")
    redeploy_app(StubCtx(lrt), "loki")
    remove.remove_app(StubCtx(lrt), "loki")
    assert lrt.docker.network_inspect(OBS) is not None and not calls(lrt, "network_remove")


def test_removing_one_member_keeps_the_network_for_another(lrt):
    put(lrt, "loki")
    put(lrt, "grafana")
    redeploy_app(StubCtx(lrt), "loki")
    redeploy_app(StubCtx(lrt), "grafana")
    remove.remove_app(StubCtx(lrt), "loki")
    net = lrt.docker.network_inspect(OBS)
    assert net is not None and [c["Name"] for c in net["Containers"].values()] == ["cs-grafana"]


def test_a_network_that_vanished_at_up_is_ensured_again_once(lrt, monkeypatch):
    put(lrt, "loki")
    up, seen = lrt.docker.compose_up, []

    def racing(project, stack, **kw):
        seen.append(str(project))
        if len(seen) == 1:  # the last other member's remove dropped it between the ensure and the up
            lrt.docker.network_remove(OBS)
        return up(project, stack, **kw)

    monkeypatch.setattr(lrt.docker, "compose_up", racing)
    ctx = StubCtx(lrt)
    redeploy_app(ctx, "loki")
    assert seen == ["cs-loki", "cs-loki"] and "retrying once" in ctx.text
    assert len([c for c in calls(lrt, "network_create") if c.args["name"] == OBS]) == 2


def test_another_up_failure_is_not_retried(lrt, monkeypatch):
    put(lrt, "loki")
    seen = []
    monkeypatch.setattr(lrt.docker, "compose_up", lambda p, s, **kw: seen.append(p) or ComposeResult(
        False, 1, ("Error response from daemon: something else",), 0.0))  # fmt: skip
    with pytest.raises(LifecycleError, match="compose up failed"):
        redeploy_app(StubCtx(lrt), "loki")
    assert len(seen) == 1


def test_vanished_matches_only_the_apps_link_networks(lrt):
    m = lrt.registry.get("loki")
    assert link_net.vanished(f"network {OBS} declared as external, but could not be found", m)
    assert link_net.vanished(f"Error response from daemon: network {OBS} not found", m)
    assert not link_net.vanished("network stackhull declared as external, but could not be found", m)
    assert not link_net.vanished(f"network {OBS}x not found", m)


def test_a_fresh_network_forces_an_up_on_an_unchanged_render(lrt):
    put(lrt, "loki")
    redeploy_app(StubCtx(lrt), "loki")
    lrt.docker.compose_down(redeploy.ProjectName.for_app("loki"), lrt.paths.stacks / "loki")
    lrt.docker.network_remove(OBS)
    before = len(calls(lrt, "compose_up"))
    redeploy_app(StubCtx(lrt), "loki")
    assert len(calls(lrt, "compose_up")) == before + 1 and lrt.docker.network_inspect(OBS) is not None


@pytest.mark.parametrize("exposure", ["internal", "domain"])
def test_the_dry_render_hash_equals_the_deployed_hash(lrt, exposure):
    """An observe-only app (Prometheus's shape) at ``domain`` is on both networks: the options dry render agrees."""
    from stackhull.lifecycle import options

    put(lrt, "loki", exposure)
    redeploy_app(StubCtx(lrt), "loki")
    app, m = records.get_app(lrt.db, "loki"), lrt.registry.get("loki")
    deployed = records.active_deployment(lrt.db, "loki").render_hash
    assert options._hash(lrt, m, app.options, exposure) == deployed
    other = "internal" if exposure == "domain" else "domain"
    assert options._hash(lrt, m, app.options, other) != deployed


def test_no_address_row_is_ever_written_for_a_link_attachment(lrt):
    put(lrt, "grafana")
    redeploy_app(StubCtx(lrt), "grafana")
    nets = {r["network"] for r in lrt.db.connection().execute("SELECT network FROM addresses WHERE app_id = 'grafana'")}
    assert OBS not in nets
