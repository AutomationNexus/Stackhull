"""An ``extra_hosts`` app target is a static network membership, joined in compose and never by link."""

from __future__ import annotations

from types import SimpleNamespace

from pathlib import Path, PurePosixPath

import pytest
import yaml
from _lifecycle_helpers import StubCtx, hold
from test_stack_net_lifecycle import CORE, link, nets_of, put, segment

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle import options, records, redeploy, stack_net
from stackhull.lifecycle.alloc import desired_binds
from stackhull.net import preflight
from stackhull.render.compose import RenderContext, RenderError, render_app

APP = """
id: {id}
name: {id}
group: {group}
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: image
    web_port: {port}
{extra}exposure: {{ default: internal, allowed: [internal, domain] }}
health: {{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}
"""
HOSTS = "    extra_hosts: [{ name: db, target: pg }]\n"
APPS = {"pg": ("arr", 5432, ""), "web": ("media", 8080, HOSTS), "mate": ("arr", 8081, HOSTS),
        "old": ("downloads", 8082, ""), "other": ("downloads", 8083, HOSTS.replace("pg", "old"))}  # fmt: skip
PG = "10.2.0.20"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
SETTINGS = Settings.model_validate({
    "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
    "edge": {"domain": "example.com"},
})  # fmt: skip


@pytest.fixture
def srt(life, tmp_path):
    for app_id, (group, port, extra) in APPS.items():
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True)
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=extra), encoding="utf-8")
    return life.build()


def _static(rt, app_id, net, addr):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO addresses(app_id, container, network, family, address, created_at)"
                     " VALUES (?,?,?,?,?,'2026-01-01')", (app_id, "main", net, "v4", addr))  # fmt: skip


def _setup(rt, apps=("pg", "web", "mate")):
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt)
    for a in apps:
        segment(rt, a, rt.registry.get(a).group)
    _static(rt, "pg", "cs-arr", PG)


def _ctx(rt, m, **over):
    base = {"options": {}, "stack_net": stack_net.app_network(rt.db, m),
            "extra_nets": stack_net.extra_nets_by_container(rt, m),
            "app_addresses": stack_net.peer_addresses(rt, m, ["pg", "old"])}  # fmt: skip
    return RenderContext(
        settings=rt.settings, state=rt.paths, digests=dict.fromkeys(m.all_containers, "sha256:" + "a" * 64), rev=1,
        exposure="internal", binds=desired_binds(m, base["options"], "internal", rt.settings), **{**base, **over})


def reapply(rt, app_id):
    """``stack_net.reapply`` under the app lock a job would hold (the lock-order tests assert it)."""
    with hold(rt, f"app:{app_id}"):
        return stack_net.reapply(rt, rt.registry.get(app_id))


def _render(rt, app_id, **over):
    m = rt.registry.get(app_id)
    return render_app(m, _ctx(rt, m, **over), {})


def test_the_target_stack_net_is_joined_in_compose_with_the_alias_and_the_entry_resolves(srt):
    _setup(srt)
    doc = yaml.safe_load(_render(srt, "web").compose_yaml)
    nets = doc["services"]["web"]["networks"]
    # the target's home net is below the app's own net, so it can never take the default route
    assert set(nets) == {"cs-media", "cs-arr"} and nets["cs-arr"] == {"aliases": ["web"], "gw_priority": -1}
    assert "gw_priority" not in nets["cs-media"]
    assert doc["networks"]["cs-arr"] == {"external": True, "name": "cs-arr"}
    assert doc["services"]["web"]["extra_hosts"] == [f"db={PG}"]
    assert stack_net.extra_host_nets(srt, srt.registry.get("web")) == ("cs-arr",)


def test_the_hash_is_the_same_with_and_without_a_link_and_no_live_join_happens(srt):
    _setup(srt)
    before = _render(srt, "web").render_hash
    link(srt, "web", "pg")
    assert _render(srt, "web").render_hash == before
    assert reapply(srt, "web") == []  # nothing to connect live: compose owns it
    with srt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    assert _render(srt, "web").render_hash == before
    assert not [c for c in srt.docker.calls if c.method == "network_connect"]


def test_the_hash_follows_the_target_home_only(srt):
    _setup(srt)
    before = _render(srt, "web").render_hash
    with srt.db.transaction() as conn:  # the target's migration moves its home (and its stored static)
        conn.execute("DELETE FROM addresses")
    segment(srt, "pg", "arr")
    stack_net.set_app_state(srt.db, "pg", "arr", "cs-arr", "rolled_back")
    with pytest.raises(RenderError, match="needs a static address"):
        _render(srt, "web")
    _static(srt, "pg", CORE, "172.30.0.20")
    assert _render(srt, "web").render_hash != before


def test_no_join_when_both_are_in_one_stack(srt):
    _setup(srt)
    assert stack_net.extra_host_nets(srt, srt.registry.get("mate")) == ()
    doc = yaml.safe_load(_render(srt, "mate").compose_yaml)
    assert set(doc["services"]["mate"]["networks"]) == {"cs-arr"} and doc["services"]["mate"]["extra_hosts"] == [f"db={PG}"]


def test_a_legacy_target_on_core_is_joined_by_a_segmented_renderer_and_not_by_a_legacy_one(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    segment(srt, "other", "downloads")  # segmented; ``old`` is still legacy (core)
    _static(srt, "old", CORE, "172.30.0.30")
    m = srt.registry.get("other")
    assert stack_net.extra_host_nets(srt, m) == (CORE,)
    doc = yaml.safe_load(_render(srt, "other").compose_yaml)
    assert set(doc["services"]["other"]["networks"]) == {"cs-downloads", CORE}
    assert doc["networks"][CORE] == {"external": True, "name": CORE}
    assert doc["services"]["other"]["extra_hosts"] == ["db=172.30.0.30"]
    assert stack_net.extra_host_nets(srt, srt.registry.get("old")) == ()  # no extra_hosts of its own


def test_a_legacy_renderer_needs_no_join_for_a_target_on_core(srt):
    _static(srt, "pg", CORE, "172.30.0.40")
    m = srt.registry.get("web")
    assert stack_net.extra_host_nets(srt, m) == ()
    doc = yaml.safe_load(_render(srt, "web").compose_yaml)
    assert set(doc["services"]["web"]["networks"]) == {CORE} and doc["services"]["web"]["extra_hosts"] == ["db=172.30.0.40"]


def test_an_unknown_target_is_skipped_and_the_render_raises_its_usual_error(srt):
    _setup(srt)
    m = srt.registry.get("web")
    ghost = SimpleNamespace(id="web", group="media", all_containers={"main": SimpleNamespace(
        extra_hosts=[SimpleNamespace(target="ghost")])})  # fmt: skip
    assert stack_net.extra_nets_by_container(srt, ghost) == {}
    assert stack_net.extra_host_nets(srt, ghost) == ()
    with srt.db.transaction() as conn:
        conn.execute("DELETE FROM addresses")
    with pytest.raises(RenderError, match="needs a static address"):
        render_app(m, _ctx(srt, m), {})


def _qb(**over):
    m = load_manifest(BUNDLED / "qbittorrent" / "app.yml")
    opts = over.pop("options", {})
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, "sha256:" + "a" * 64),
                        rev=1, options=opts, exposure="lan", binds=desired_binds(m, opts, "lan", SETTINGS),
                        vpn_secrets=frozenset({"wireguard_private_key", "wireguard_preshared_key"}), **over)  # fmt: skip
    return m, ctx


def test_a_vpn_member_main_and_a_vpn_isolated_sidecar_raise():
    m, ctx = _qb(options={"vpn": {"enabled": True}}, extra_nets={"main": ("cs-arr",)})
    with pytest.raises(RenderError, match="shared VPN cannot join the network of its extra_hosts target"):
        render_app(m, ctx, {})
    m = load_manifest(BUNDLED / "paperless" / "app.yml")
    opts = {"vpn": {"enabled": True}}
    side = next(iter(m.vpn_sidecars))
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, "sha256:" + "a" * 64),
                        rev=1, options=opts, exposure="internal", binds=desired_binds(m, opts, "internal", SETTINGS),
                        vpn_secrets=frozenset({"wireguard_private_key", "wireguard_preshared_key"}),
                        extra_nets={side: ("cs-arr",)})  # fmt: skip
    with pytest.raises(RenderError, match=f"sidecar {side} cannot be isolated on the VPN"):
        render_app(m, ctx, {})


def test_a_network_mode_container_raises():
    m, ctx = _qb()
    spec = m.all_containers["main"]
    m2 = m.model_copy(update={"containers": m.containers.model_copy(
        update={"main": spec.model_copy(update={"network_mode": "host"})})})  # fmt: skip
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests=ctx.digests, rev=1, options={}, exposure="lan",
                        extra_nets={"main": ("cs-arr",)})  # fmt: skip
    with pytest.raises(RenderError, match="cannot join the network of its extra_hosts target"):
        render_app(m2, ctx, {})


def test_reapply_leaves_the_compose_joined_net_connected(srt):
    _setup(srt)
    put(srt, "web", ["cs-media", "cs-arr"])
    assert reapply(srt, "web") == []
    assert nets_of(srt, "cs-web") == {"cs-media", "cs-arr"}
    put(srt, "mate", ["cs-arr"])
    srt.docker.network_connect("cs-media", "cs-mate", aliases=["mate"])  # a stray join, with no link or target
    assert reapply(srt, "mate") == ["cs-media"]


def test_the_doctor_counts_the_compose_join_as_expected(srt):
    _setup(srt)
    stack_net.set_phase(srt.db, "done")
    for a in ("pg", "web"):
        records.upsert_app(srt.db, a, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(srt.db, a, 1)
    srt.docker.add_container("cs-pg", project="cs-pg", service="main", networks=["cs-arr"])
    srt.docker.add_container("cs-web", project="cs-web", service="main", networks=["cs-media", "cs-arr"])
    got = preflight.check_stack_networks(srt)
    assert got is not None and got.status != "fail", got.summary
    srt.docker.network_disconnect("cs-arr", "cs-web")  # now it is missing from the net it must be on
    gone = preflight.check_stack_networks(srt)
    assert gone is not None and "cs-web is not on cs-arr" in gone.summary


def test_the_dry_render_hash_equals_the_deployed_one(srt, monkeypatch):
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True, status="ok", message=""))
    _setup(srt, ("pg", "web"))
    for a in ("pg", "web"):
        records.upsert_app(srt.db, a, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(srt.db, a, 1)
        records.set_desired_state(srt.db, a, "running")
    with hold(srt, "network", "app:web"):  # what ``_alloc_lock`` declares for a redeploy
        redeploy.redeploy_app(StubCtx(srt), "web")
    rec = records.get_app(srt.db, "web")
    deployed = records.active_deployment(srt.db, "web").render_hash
    assert options._hash(srt, srt.registry.get("web"), rec.options, rec.exposure) == deployed
    link(srt, "web", "pg")
    assert options._hash(srt, srt.registry.get("web"), rec.options, rec.exposure) == deployed


def test_ensure_app_creates_a_declared_target_net_before_the_up(srt):
    stack_net.allocate_all(srt)  # rows only: the target's net does not exist yet
    segment(srt, "pg", "arr")  # the target lives on its stack net; ``web`` declares it in ``extra_hosts``
    assert srt.docker.network_inspect("cs-arr") is None
    made = stack_net.ensure_app(StubCtx(srt), srt.registry.get("web"))
    assert "cs-arr" in made and srt.docker.network_inspect("cs-arr") is not None
    assert stack_net.ensure_app(StubCtx(srt), srt.registry.get("web")) == []
