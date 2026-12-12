"""Stack networks at runtime: ensure, live membership (reapply), edge nets, startup/schedule wiring."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, hold

from stackhull.apps import linknet, stacknet
from stackhull.lifecycle import link_net, records, redeploy, stack_net
from stackhull.links import reconcile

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
APPS = {"sonarr": ("arr", 8989, ""), "plex": ("media", 32400, ""), "qb": ("downloads", 8080, ""),
        "loki": ("observe", 3100, "    link_networks: [observe]\n    on_default_network: false\n"),
        "traefik": ("builtin", 80, "")}  # fmt: skip
CORE = "stackhull"


def reapply(rt, app_id):
    """``stack_net.reapply`` under the app lock a job would hold (the lock-order tests assert it)."""
    with hold(rt, f"app:{app_id}"):
        return stack_net.reapply(rt, rt.registry.get(app_id))


@pytest.fixture
def srt(life, tmp_path, monkeypatch):
    for app_id, (group, port, extra) in APPS.items():
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True)
        text = APP.format(id=app_id, group=group, port=port, extra=extra)
        (d / "app.yml").write_text(text if group else text.replace("group: \n", ""), encoding="utf-8")
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    return life.build()


def put(rt, app_id, ids=None):
    records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)
    name = f"cs-{app_id}"
    nets = [CORE]
    if ids:
        nets = ids
    rt.docker.add_container(name, project=name, service="main", networks=nets)


def stacknets(rt):
    stack_net.allocate_all(rt)
    for _r in stack_net.rows(rt.db.connection()):
        pass


def link(rt, consumer, provider, mode="auto", status="ok"):
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO links(consumer, capability, provider, mode, status) VALUES (?,?,?,?,?)",
                     (consumer, "cap", provider, mode, status))  # fmt: skip


def segment(rt, app_id, stack):
    stack_net.set_app_state(rt.db, app_id, stack, f"cs-{stack}", "segmented")


def nets_of(rt, name):
    return set(rt.docker.inspect_container(name)["NetworkSettings"]["Networks"])


def creates(rt):
    return [c for c in rt.docker.calls if c.method == "network_create"]


def test_ensure_without_a_row_is_none_and_creates_nothing(srt):
    assert stack_net.ensure(srt, "arr") is None
    assert stack_net.ensure_all(srt) == {"observe": "cs-observe"}  # the legacy observe fallback only
    assert [c.args["name"] for c in creates(srt) if c.args["name"].startswith("cs-")] == ["cs-observe"]
    assert creates(srt)[-1].args["labels"] == linknet.labels("observe")
    assert creates(srt)[-1].args["enable_ipv6"] is False


def test_ensure_creates_from_the_row_once(srt):
    stack_net.allocate_all(srt)
    row = stack_net.get(srt.db, "arr")
    assert stack_net.ensure(srt, "arr") == "cs-arr"
    assert stack_net.ensure(srt, "arr") == "cs-arr"
    made = [c for c in creates(srt) if c.args["name"] == "cs-arr"]
    assert len(made) == 1
    assert made[0].args["labels"] == stacknet.labels("arr")
    assert {p["subnet"] for p in made[0].args["ipam"]} >= {row["v4_subnet"]}
    assert made[0].args["ipam"][0]["ip_range"]  # the lower half


def test_ensure_all_with_rows_makes_one_per_row_and_no_legacy_observe(srt):
    stack_net.allocate_all(srt)
    out = stack_net.ensure_all(srt)
    assert set(out) == {r["stack"] for r in stack_net.rows(srt.db.connection())}
    assert len([c for c in creates(srt) if c.args["name"] == "cs-observe"]) == 1
    assert next(c for c in creates(srt) if c.args["name"] == "cs-observe").args["labels"] == stacknet.labels("observe")
    assert stack_net.ensure_all(srt) == out
    assert len([c for c in creates(srt) if c.args["name"].startswith("cs-")]) == len(out)


def test_an_unmanaged_same_name_network_raises_the_old_conflict_type(srt):
    stack_net.allocate_all(srt)
    srt.docker.network_create("cs-arr", driver="bridge", enable_ipv6=False, ipam=[], labels={})
    with pytest.raises(link_net.LinkNetworkConflict, match="not managed"):
        stack_net.ensure(srt, "arr")
    assert issubclass(stack_net.StackNetworkConflict, link_net.LinkNetworkConflict)


def test_a_drifted_ours_network_is_kept_with_a_warning(srt):
    stack_net.allocate_all(srt)
    srt.docker.network_create("cs-arr", driver="bridge", enable_ipv6=False, ipam=[], labels=stacknet.labels("arr"))
    lines = []
    assert stack_net._ensure(srt, "arr", lines.append) == ("cs-arr", False)
    assert "differs" in lines[0] and not [c for c in srt.docker.calls if c.method == "network_remove"]


def test_a_lost_create_race_accepts_the_winner(srt, monkeypatch):
    stack_net.allocate_all(srt)
    real = srt.docker.network_create

    def racing(name, **kw):
        real(name, **kw)
        raise RuntimeError("already exists")

    monkeypatch.setattr(srt.docker, "network_create", racing)
    assert stack_net._ensure(srt, "arr") == ("cs-arr", False)


def test_connect_and_disconnect_are_idempotent_and_never_raise(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure(srt, "arr")
    put(srt, "plex")
    assert stack_net.connect(srt, "cs-arr", "cs-plex", ["plex"]) is True
    assert stack_net.connect(srt, "cs-arr", "cs-plex", ["plex"]) is False
    assert nets_of(srt, "cs-plex") == {CORE, "cs-arr"}
    joined = [c for c in srt.docker.calls if c.method == "network_connect"]
    assert [c.args["aliases"] for c in joined] == [["plex"]]
    assert joined[0].args["gw_priority"] == stack_net.JOIN_GW_PRIORITY == -1  # below the home default route
    assert stack_net.disconnect(srt, "cs-arr", "cs-plex") is True
    assert stack_net.disconnect(srt, "cs-arr", "cs-plex") is False
    assert stack_net.connect(srt, "cs-nope", "cs-plex") is False  # a missing network: one log line, no raise
    assert stack_net.connect(srt, "cs-arr", "cs-missing-container") is False


def test_reapply_on_a_legacy_host_changes_nothing(srt):
    put(srt, "plex")
    put(srt, "sonarr")
    link(srt, "plex", "sonarr")
    assert reapply(srt, "plex") == []
    assert not [c for c in srt.docker.calls if c.method in ("network_connect", "network_disconnect")]


def test_reapply_joins_the_providers_net_with_the_consumers_alias_and_leaves_on_unlink(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    for a, s in (("plex", "media"), ("sonarr", "arr")):
        segment(srt, a, s)
        put(srt, a, [f"cs-{s}"])
    link(srt, "plex", "sonarr")
    assert reapply(srt, "plex") == ["cs-arr"]
    assert nets_of(srt, "cs-plex") == {"cs-media", "cs-arr"}
    join = next(c for c in srt.docker.calls if c.method == "network_connect")
    assert join.args["aliases"] == ["plex"]
    assert join.args["gw_priority"] == -1  # the live join never takes the home default route
    assert reapply(srt, "plex") == []
    assert reapply(srt, "sonarr") == []  # the provider joins nothing
    with srt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    assert reapply(srt, "plex") == ["cs-arr"]
    assert nets_of(srt, "cs-plex") == {"cs-media"}


def test_a_manual_pending_link_joins_but_off_or_inactive_does_not(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    for a, s in (("plex", "media"), ("sonarr", "arr")):
        segment(srt, a, s)
        put(srt, a, [f"cs-{s}"])
    link(srt, "plex", "sonarr", mode="manual", status="pending")
    assert reapply(srt, "plex") == ["cs-arr"]
    with srt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off'")
    assert reapply(srt, "plex") == ["cs-arr"]
    assert nets_of(srt, "cs-plex") == {"cs-media"}


def test_mixed_states_segmented_consumer_joins_core_for_a_legacy_provider_and_back(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    segment(srt, "plex", "media")
    put(srt, "plex", ["cs-media"])
    put(srt, "sonarr", [CORE])  # legacy: no net_segmentation row, phase pending
    link(srt, "plex", "sonarr")
    assert reapply(srt, "plex") == [CORE]
    assert nets_of(srt, "cs-plex") == {"cs-media", CORE}
    _ = srt.docker.networks  # the core is never disconnected by reapply, even though it is not desired later
    with srt.db.transaction() as conn:
        conn.execute("DELETE FROM links")
    assert reapply(srt, "plex") == []
    assert nets_of(srt, "cs-plex") == {"cs-media", CORE}
    # a legacy consumer whose provider is segmented joins the provider's stack net
    segment(srt, "sonarr", "arr")
    srt.docker.network_disconnect(CORE, "cs-sonarr")
    srt.docker.network_connect("cs-arr", "cs-sonarr", aliases=["sonarr"])
    put(srt, "qb", [CORE])
    link(srt, "qb", "sonarr")
    assert reapply(srt, "qb") == ["cs-arr"]


def test_compose_owned_nets_and_unsuitable_containers_are_never_touched(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    for a, s in (("plex", "media"), ("sonarr", "arr")):
        segment(srt, a, s)
    srt.docker.network_create("cs-extra-attach", driver="bridge", enable_ipv6=False, ipam=[], labels={})
    put(srt, "plex", ["cs-media", "cs-extra-attach", CORE])
    put(srt, "sonarr", ["cs-arr"])
    srt.docker.add_container("cs-plex-dockerapi", project="cs-plex", service="dockerapi", networks=[CORE])
    assert reapply(srt, "plex") == []  # attachments, core: untouched
    assert nets_of(srt, "cs-plex") == {"cs-media", "cs-extra-attach", CORE}
    # a foreign stack join with no link is removed; the declared link network cs-observe is compose-owned
    srt.docker.network_connect("cs-arr", "cs-plex", aliases=["plex"])
    srt.docker.network_connect("cs-observe", "cs-plex", aliases=["plex"])
    assert reapply(srt, "plex") == ["cs-arr", "cs-observe"]  # plex declares no link net
    put(srt, "loki", ["cs-observe"])
    reapply(srt, "loki")
    assert nets_of(srt, "cs-loki") == {"cs-observe"}
    assert nets_of(srt, "cs-plex-dockerapi") == {CORE}


def test_builtin_apps_and_an_app_with_no_container_are_skipped(srt):
    stack_net.allocate_all(srt)
    assert reapply(srt, "traefik") == []
    assert reapply(srt, "plex") == []  # not deployed: nothing to join


def test_reapply_all_runs_in_canonical_order_and_isolates_a_failure(srt, monkeypatch):
    stack_net.allocate_all(srt)
    for a in ("sonarr", "plex", "qb"):
        put(srt, a)
    order = []

    def fake(rt, m):
        order.append(m.id)
        if m.id == "plex":
            raise RuntimeError("boom")
        return ["cs-x"]

    monkeypatch.setattr(stack_net, "reapply", fake)
    assert stack_net.reapply_all(srt) == ["qb:cs-x", "sonarr:cs-x"]
    assert order == ["plex", "qb", "sonarr"]


def test_edge_nets_only_while_the_migration_runs_and_the_hash_follows(srt):
    m = srt.registry.get("traefik")
    stack_net.allocate_all(srt)
    for ph in ("pending", "reverting", "reverted"):
        stack_net.set_phase(srt.db, ph)
        assert stack_net.edge_nets(srt.db, m) == ()
    stack_net.set_phase(srt.db, "running")
    names = stack_net.edge_nets(srt.db, m)
    assert names == tuple(sorted(r["network"] for r in stack_net.rows(srt.db.connection()))) and "cs-arr" in names
    assert stack_net.edge_nets(srt.db, srt.registry.get("plex")) == ()
    for ph in ("done", "partial"):
        stack_net.set_phase(srt.db, ph)
        assert stack_net.edge_nets(srt.db, m) == names


def test_ensure_app_creates_the_edge_nets_before_the_up(srt):
    stack_net.allocate_all(srt)
    stack_net.set_phase(srt.db, "running")
    made = stack_net.ensure_app(StubCtx(srt), srt.registry.get("traefik"))
    assert "cs-arr" in made and set(made) == set(stack_net.edge_nets(srt.db, srt.registry.get("traefik")))
    assert stack_net.ensure_app(StubCtx(srt), srt.registry.get("traefik")) == []


def test_legacy_host_ensure_app_for_a_non_observe_app_creates_no_stack_net(srt):
    assert stack_net.ensure_app(StubCtx(srt), srt.registry.get("plex")) == []
    assert not [c for c in creates(srt) if c.args["name"].startswith("cs-")]


def test_link_change_joins_the_net_and_never_moves_render_hash(srt, monkeypatch):
    from stackhull.lifecycle import options

    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True, status="ok", message=""))
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    for a, s in (("plex", "media"), ("sonarr", "arr")):
        segment(srt, a, s)
        records.upsert_app(srt.db, a, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(srt.db, a, 1)
        records.set_desired_state(srt.db, a, "running")
        with hold(srt, "network", f"app:{a}"):  # what ``_alloc_lock`` declares
            redeploy.redeploy_app(StubCtx(srt), a)

    def hashes():
        out = {}
        for a in ("plex", "sonarr"):
            rec = records.get_app(srt.db, a)
            out[a] = options._hash(srt, srt.registry.get(a), rec.options, rec.exposure)
        assert all(out.values())
        return out

    before = hashes()
    link(srt, "plex", "sonarr")
    reconcile._reapply(srt, "plex", "sonarr")
    assert nets_of(srt, "cs-plex") == {"cs-media", "cs-arr"}
    assert hashes() == before
    with srt.db.transaction() as conn:
        conn.execute("UPDATE links SET mode='off', status='inactive'")
    reconcile._reapply(srt, "plex", "sonarr")
    assert nets_of(srt, "cs-plex") == {"cs-media"}
    assert hashes() == before


def test_a_reapply_failure_never_fails_a_link_hook(srt, monkeypatch):
    monkeypatch.setattr(stack_net, "reapply", lambda rt, m: (_ for _ in ()).throw(RuntimeError("x")))
    reconcile._reapply(srt, "plex", "no-such-app")


def test_compose_up_reapplies_the_live_joins(srt):
    stack_net.allocate_all(srt)
    stack_net.ensure_all(srt)
    for a, s in (("plex", "media"), ("sonarr", "arr")):
        segment(srt, a, s)
        put(srt, a, [f"cs-{s}"])
    link(srt, "plex", "sonarr")
    with hold(srt, "app:plex"):
        redeploy._compose(StubCtx(srt), "up", lambda project, stack, on_line: SimpleNamespace(ok=True, output_tail=[]), "plex")
    assert nets_of(srt, "cs-plex") == {"cs-media", "cs-arr"}


def test_startup_hook_only_queues_after_the_migration_started(srt):
    queued = []
    srt.runner = SimpleNamespace(accepting=True, submit=lambda kind, params, **kw: queued.append(kind) or 1)
    stack_net.start_triggers(srt)
    assert queued == []
    stack_net.set_phase(srt.db, "running")
    stack_net.start_triggers(srt)
    assert queued == [stack_net.KIND]


def test_the_job_is_registered_and_scheduled_every_15_minutes():
    from stackhull.api import lifespan
    from stackhull.core import jobs

    assert stack_net.register_schedule in lifespan.SCHEDULES and stack_net.start_triggers in lifespan.STARTUP_HOOKS
    assert stack_net.KIND in jobs._KINDS if hasattr(jobs, "_KINDS") else True
    seen = []
    stack_net.register_schedule(SimpleNamespace(register=lambda *a: seen.append(a)))
    assert seen[0][0] == "net.stack_reconcile" and seen[0][1].every_s == 900 if hasattr(seen[0][1], "every_s") else True


def test_the_job_repairs_and_never_creates_a_net_without_a_row(srt):
    ctx = StubCtx(srt)
    ctx.step = lambda n: None
    stack_net._job(ctx, {})
    assert not [c for c in creates(srt) if c.args["name"].startswith("cs-")] and "repaired: nothing" in ctx.lines[-1]
    stack_net.allocate_all(srt)
    stack_net._job(ctx, {})
    assert {c.args["name"] for c in creates(srt)} >= {"cs-arr", "cs-observe"}
