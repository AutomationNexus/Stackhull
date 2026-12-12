"""WP-290: the ``net.stack_networks`` and ``net.segmentation`` doctor checks, and v6 masquerade per stack net (D50)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_net_preflight import FakeHost, _state, make  # noqa: F401 - _state is an autouse fixture
from test_stack_net_lifecycle import APP, CORE, link, put, segment, srt  # noqa: F401 - the fixture is used by name

from stackhull.apps import vpn
from stackhull.core import checks
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import options, records, stack_net
from stackhull.net import preflight


def ctx_of(rt, **over):
    ctx = SimpleNamespace(db=rt.db, docker=rt.docker, registry=rt.registry, settings=rt.settings, paths=rt.paths,
                          secrets=rt.secrets, host=rt.host)  # fmt: skip
    for k, v in over.items():
        setattr(ctx, k, v)
    return ctx


def stack_doctor(rt, **over):
    return preflight.check_stack_networks(ctx_of(rt, **over))


def seg_doctor(rt, **over):
    return preflight.check_segmentation(ctx_of(rt, **over))


def migrated(rt, phase="done"):
    """Rows and networks exist, as after the migration."""
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt, None)
    stack_net.set_phase(rt.db, phase)


def deployed(rt, app_id, stack, extra=()):
    """Install ``app_id`` on ``cs-<stack>`` as a finished move leaves it."""
    put(rt, app_id, [f"cs-{stack}", *extra])
    segment(rt, app_id, stack)


def test_both_checks_are_registered_for_the_doctor_only_and_the_old_id_is_gone():
    for cid in ("net.stack_networks", "net.segmentation"):
        assert checks._REGISTRY[cid].phases == {"doctor"}
    assert checks._REGISTRY["net.stack_networks"].fn is preflight.check_stack_networks
    assert "net.link_networks" not in checks._REGISTRY


# ---- net.stack_networks: the legacy branch


def test_without_rows_it_is_the_legacy_link_network_check_under_the_new_id(srt):  # noqa: F811
    put(srt, "loki")
    res = stack_doctor(srt)
    assert res.id == "net.stack_networks" and res.status == "fail"
    assert res.summary == "cs-observe is missing (loki need it)" and res.hint == "Redeploy loki (cs redeploy loki)"


@pytest.mark.parametrize("missing", ["db", "registry", "docker"])
def test_none_without_its_inputs(srt, missing):  # noqa: F811
    assert stack_doctor(srt, **{missing: None}) is None


def test_a_never_migrated_host_with_rows_has_no_fail(srt):  # noqa: F811
    stack_net.allocate_all(srt)
    put(srt, "sonarr", [CORE])
    put(srt, "plex", [CORE])
    assert stack_doctor(srt) is None


# ---- net.stack_networks: with rows


def test_a_clean_host_is_ok_and_names_what_each_network_carries(srt):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    res = stack_doctor(srt)
    assert (res.status, res.summary) == ("ok", "cs-arr carries only cs-sonarr")
    assert res.data["phase"] == "done"


def test_a_missing_network_fails_naming_the_stack_apps(srt):  # noqa: F811
    stack_net.allocate_all(srt)
    stack_net.set_phase(srt.db, "done")
    put(srt, "sonarr", [CORE])
    segment(srt, "sonarr", "arr")
    res = stack_doctor(srt)
    assert res.status == "fail" and "cs-arr is missing (sonarr need it)" in res.summary
    assert "cs redeploy sonarr" in res.hint


def test_a_missing_network_of_a_pending_app_is_a_warn_before_the_migration_is_done(srt, monkeypatch):  # noqa: F811
    stack_net.allocate_all(srt)
    stack_net.set_phase(srt.db, "partial")
    put(srt, "sonarr", [CORE])
    segment(srt, "sonarr", "arr")
    monkeypatch.setattr(options, "has_pending", lambda rt, m: True)
    res = stack_doctor(srt)
    assert res.status == "warn" and "not redeployed since the update" in res.summary


def test_an_unmanaged_same_name_network_fails(srt):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    srt.docker.networks.pop("cs-arr")
    srt.docker.network_create("cs-arr", driver="bridge", enable_ipv6=False, ipam=[], labels={})
    res = stack_doctor(srt)
    assert res.status == "fail" and "a network named cs-arr exists and is not managed" in res.summary


@pytest.mark.parametrize("field", ["subnets", "IPv6", "internal"])
def test_drift_from_the_stored_row_fails_naming_the_field_and_never_recreates(srt, field):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    net = srt.docker.networks["cs-arr"]
    if field == "subnets":
        net["IPAM"]["Config"][0]["Subnet"] = "10.99.0.0/24"
    elif field == "IPv6":
        net["EnableIPv6"] = not net["EnableIPv6"]
    else:
        net["Internal"] = True
    before = len(srt.docker.calls)
    res = stack_doctor(srt)
    assert res.status == "fail" and f"cs-arr differs from its stored settings ({field})" in res.summary
    assert "never recreates" in res.hint
    assert not [c for c in srt.docker.calls[before:] if c.method in ("network_create", "network_remove")]


def test_a_member_that_is_not_on_its_network_fails(srt):  # noqa: F811
    migrated(srt)
    put(srt, "sonarr", [CORE])
    segment(srt, "sonarr", "arr")
    res = stack_doctor(srt)
    assert res.status == "fail" and "cs-sonarr is not on cs-arr" in res.summary and "cs redeploy sonarr" in res.hint


def test_a_container_that_does_not_exist_is_skipped(srt):  # noqa: F811
    migrated(srt)
    records.upsert_app(srt.db, "sonarr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(srt.db, "sonarr", 1)
    segment(srt, "sonarr", "arr")
    assert stack_doctor(srt).status == "ok"  # nothing to inspect, nothing to report


def vpn_member(rt):
    migrated(rt)
    records.upsert_app(rt.db, "sonarr", options={"vpn": {"enabled": True}}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, "sonarr", 1)
    segment(rt, "sonarr", "arr")
    rt.docker.add_container(vpn.SHARED_CONTAINER, networks=[CORE])
    rt.docker.add_container("cs-sonarr", networks=[])  # main runs in gluetun's namespace: no network of its own


def test_a_vpn_member_is_accounted_for_by_its_alias_on_gluetun(srt):  # noqa: F811
    vpn_member(srt)
    srt.docker.network_connect("cs-arr", vpn.SHARED_CONTAINER, aliases=["sonarr"])
    res = stack_doctor(srt)
    assert (res.status, res.summary) == ("ok", f"cs-arr carries only {vpn.SHARED_CONTAINER}")


def test_a_vpn_member_without_the_alias_fails(srt):  # noqa: F811
    vpn_member(srt)
    srt.docker.network_connect("cs-arr", vpn.SHARED_CONTAINER, aliases=["other"])
    res = stack_doctor(srt)
    assert res.status == "fail" and f"sonarr is not on cs-arr: {vpn.SHARED_CONTAINER} has no sonarr alias" in res.summary


QBX = """
id: qbx
name: qbx
group: downloads
manifest_version: 1
containers:
  main:
    image: example.com/qbx
    tag: "1"
    runs_as: image
    web_port: 8080
sidecars:
  exporter:
    image: example.com/qbx-exporter
    tag: "1"
    runs_as: image
    link_networks: [observe]
exposure: { default: internal, allowed: [internal, domain] }
health: { http: { container: main, port: 8080, path: / }, timeout: 3 }
"""


@pytest.fixture
def vrt(tmp_path, request, monkeypatch):
    """``srt`` plus ``qbx``: a downloads app whose exporter sidecar is on cs-observe (as qBittorrent's, WP-267)."""
    from stackhull.apps import registry

    monkeypatch.setattr(registry, "SIDECAR_LINK_NETWORK_ALLOWED",
                        frozenset(registry.SIDECAR_LINK_NETWORK_ALLOWED) | {("qbx", "exporter")})  # fmt: skip
    d = tmp_path / "apps" / "qbx"
    d.mkdir(parents=True)
    (d / "app.yml").write_text(QBX, encoding="utf-8")
    return request.getfixturevalue("srt")  # built after qbx exists, so its registry has it


def qbit_vpn(rt):
    """A VPN-routed qbx: main in gluetun's namespace, its exporter on cs-downloads and cs-observe (WP-267)."""
    migrated(rt)
    records.upsert_app(rt.db, "qbx", options={"vpn": {"enabled": True}}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, "qbx", 1)
    segment(rt, "qbx", "downloads")
    rt.docker.add_container(vpn.SHARED_CONTAINER, networks=[CORE])
    rt.docker.network_connect("cs-downloads", vpn.SHARED_CONTAINER, aliases=["qbx"])
    rt.docker.add_container("cs-qbx", networks=[])


def test_a_vpn_members_exporter_on_observe_is_a_member_not_an_intruder(vrt):
    qbit_vpn(vrt)
    vrt.docker.add_container("cs-qbx-exporter", networks=["cs-downloads", "cs-observe"])
    res = stack_doctor(vrt)
    assert res.status == "ok", res.summary
    assert "cs-observe carries only cs-qbx-exporter" in res.summary


def test_a_vpn_members_exporter_missing_from_observe_fails(vrt):
    qbit_vpn(vrt)
    vrt.docker.add_container("cs-qbx-exporter", networks=["cs-downloads"])
    res = stack_doctor(vrt)
    assert res.status == "fail" and "cs-qbx-exporter is not on cs-observe" in res.summary
    assert "alias" not in res.summary  # gluetun never needs to be on cs-observe for it


def test_an_extra_container_is_isolation_drift_and_a_fail(srt):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    srt.docker.add_container("intruder", networks=["cs-arr"])
    res = stack_doctor(srt)
    assert res.status == "fail"
    assert "cs-arr carries intruder, which is neither a member" in res.summary
    assert res.hint == "docker network disconnect cs-arr intruder"


def test_an_extra_app_container_is_named_with_its_app(srt):  # noqa: F811
    migrated(srt, "partial")
    deployed(srt, "sonarr", "arr")
    put(srt, "plex", [CORE, "cs-arr"])
    res = stack_doctor(srt)
    assert res.status == "fail" and "cs-arr carries cs-plex (plex)" in res.summary


def test_the_fix_names_disconnect_and_redeploy(srt):  # noqa: F811
    migrated(srt)
    put(srt, "plex", [CORE, "cs-arr"])
    srt.docker.network_disconnect("cs-arr", "cs-plex")
    srt.docker.network_connect("cs-arr", "cs-plex", aliases=["plex"])
    res = stack_doctor(srt)
    assert res.hint == "docker network disconnect cs-arr cs-plex, or cs redeploy plex"


def test_a_linked_consumer_may_be_on_the_providers_network(srt):  # noqa: F811
    migrated(srt, "partial")
    deployed(srt, "sonarr", "arr")
    put(srt, "plex", [CORE, "cs-arr"])
    link(srt, "plex", "sonarr")
    res = stack_doctor(srt)
    assert res.status == "ok" and "cs-arr carries only cs-plex, cs-sonarr" == res.summary


def test_traefik_is_allowed_on_every_net_once_the_edge_joins(srt):  # noqa: F811
    migrated(srt, "running")
    deployed(srt, "sonarr", "arr")
    srt.docker.add_container("cs-traefik", networks=[CORE, "cs-arr"])
    assert stack_doctor(srt).status == "ok"
    stack_net.set_phase(srt.db, "pending")
    assert stack_doctor(srt).status == "fail"


def test_phase_done_with_an_app_still_on_core_fails_naming_it(srt):  # noqa: F811
    migrated(srt)
    put(srt, "plex", [CORE, "cs-media"])  # no net_segmentation row: on its stack network once the phase is done
    srt.docker.network_disconnect("cs-media", "cs-plex")
    res = stack_doctor(srt)
    assert res.status == "fail" and f"plex still on {CORE} although the stack-network migration is done" in res.summary


@pytest.fixture
def edge_rt(life, tmp_path, monkeypatch):
    """A host whose ``web`` declares the built-in edge (on core) in its ``extra_hosts`` (WP-295)."""
    from stackhull.lifecycle import link_net

    for app_id, (group, port, extra) in {
        "web": ("media", 8080, "    extra_hosts: [{ name: edge, target: traefik }]\n"),
        "traefik": ("builtin", 80, ""),
    }.items():
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True)
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=extra), encoding="utf-8")
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    return life.build()


def test_a_declared_core_target_join_is_not_a_migration_leftover(edge_rt):
    migrated(edge_rt)
    segment(edge_rt, "web", "media")  # the app itself is segmented
    put(edge_rt, "web", ["cs-media", CORE])  # compose still joins it to core for its built-in target
    res = stack_doctor(edge_rt)
    assert res is None or (res.status != "fail" and "still on" not in res.summary)


def test_a_rolled_back_app_on_core_is_the_segmentations_to_report(srt):  # noqa: F811
    migrated(srt)
    put(srt, "plex", [CORE])
    stack_net.set_app_state(srt.db, "plex", "media", "cs-media", "rolled_back")
    assert stack_doctor(srt) is None
    assert seg_doctor(srt) is None or seg_doctor(srt).status != "fail"


def test_a_stored_static_address_that_is_not_the_live_one_is_a_warn(srt):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    live = srt.docker.inspect_container("cs-sonarr")["NetworkSettings"]["Networks"]["cs-arr"]["IPAddress"]
    row = "INSERT INTO addresses(app_id, container, network, family, address, created_at) VALUES (?,?,?,?,?,'x')"
    with srt.db.transaction() as conn:
        conn.execute(row, ("sonarr", "main", "cs-arr", "v4", live))
    assert stack_doctor(srt).status == "ok"
    with srt.db.transaction() as conn:
        conn.execute("UPDATE addresses SET address = '10.89.250.250'")
    res = stack_doctor(srt)
    assert res.status == "warn"
    assert res.summary == "sonarr: the stored static v4 address is not the live one on cs-arr"
    assert live not in res.summary and "10.89.250.250" not in res.summary


def test_it_never_writes_or_changes_a_network(srt):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")
    srt.docker.add_container("intruder", networks=["cs-arr"])
    before = len(srt.docker.calls)
    stack_doctor(srt)
    seg_doctor(srt)
    writes = ("network_create", "network_remove", "network_connect", "network_disconnect")
    assert not [c for c in srt.docker.calls[before:] if c.method in writes]


def test_a_daemon_that_is_down_is_no_result(srt, monkeypatch):  # noqa: F811
    migrated(srt)
    deployed(srt, "sonarr", "arr")

    def down(name):
        raise DockerUnavailable("down")

    monkeypatch.setattr(srt.docker, "network_inspect", down)
    assert stack_doctor(srt) is None


# ---- net.segmentation


def test_segmentation_is_silent_when_done_and_clean(srt):  # noqa: F811
    stack_net.set_phase(srt.db, "done")
    put(srt, "sonarr", [CORE])
    assert seg_doctor(srt) is None


def test_segmentation_pending_warns_only_with_apps_installed(srt):  # noqa: F811
    assert seg_doctor(srt) is None
    put(srt, "sonarr", [CORE])
    put(srt, "traefik", [CORE])  # the built-in app is on core by design: not counted
    res = seg_doctor(srt)
    assert res.status == "warn" and res.summary.startswith("the stack-network migration has not run: 1 installed apps")


def test_segmentation_running_counts_segmented_apps(srt):  # noqa: F811
    stack_net.set_phase(srt.db, "running")
    put(srt, "sonarr", [CORE])
    put(srt, "plex", [CORE])
    segment(srt, "sonarr", "arr")
    res = seg_doctor(srt)
    assert res.status == "warn" and "running: 1/2 apps segmented" in res.summary


def test_segmentation_partial_names_pending_and_rolled_back_apps(srt):  # noqa: F811
    stack_net.set_phase(srt.db, "partial")
    for a in ("sonarr", "plex", "qb"):
        put(srt, a, [CORE])
    stack_net.set_app_state(srt.db, "plex", "media", "cs-media", "rolled_back")
    stack_net.set_app_state(srt.db, "qb", "downloads", "cs-downloads", "pending")
    segment(srt, "sonarr", "arr")
    res = seg_doctor(srt)
    assert res.status == "warn" and res.summary == "the stack-network migration is partial: plex, qb not moved"


def test_segmentation_names_a_phase_it_does_not_know(srt):  # noqa: F811
    stack_net.set_phase(srt.db, "weird")
    res = seg_doctor(srt)
    assert res.status == "warn" and repr("weird") in res.summary


def test_segmentation_reverting_is_a_fail_the_rollback_resumes(srt):  # noqa: F811, WP-292
    stack_net.set_phase(srt.db, "reverting")
    res = seg_doctor(srt)
    assert res.status == "fail" and res.summary.startswith("a rollback started reverting the stack networks")
    assert "cs self-update --rollback" in res.hint


def test_segmentation_reverted_warns_until_the_rollback_finishes(srt):  # noqa: F811, WP-292
    stack_net.set_phase(srt.db, "reverted")
    res = seg_doctor(srt)
    assert res.status == "warn" and res.summary.startswith("the stack networks were reverted for a rollback")
    assert "cs net segment" in res.hint


def test_a_failed_app_is_a_fail_with_its_stored_text_only(srt):  # noqa: F811
    stack_net.set_phase(srt.db, "done")
    put(srt, "sonarr", [CORE])
    text = "connect failed: token=abc123 refused"  # the stored text is shown, never a value looked up elsewhere
    stack_net.set_app_state(srt.db, "sonarr", "arr", "cs-arr", "failed", error=text)
    res = seg_doctor(srt)
    # the check prints what is stored; CheckResult itself masks a credential-looking value on top of that
    assert res.status == "fail" and res.summary == "the move to its stack network failed for sonarr (connect failed: token=**** refused)"
    assert "abc123" not in res.summary
    assert "cs net segment" in res.hint


def test_a_failed_app_that_is_not_installed_is_not_reported(srt):  # noqa: F811
    stack_net.set_app_state(srt.db, "ghost", "arr", "cs-arr", "failed", error="x")
    assert seg_doctor(srt) is None


# ---- ipv6.nat_available covers every stack network


V6_A, V6_B = "2001:db8:2:2:1::/80", "2001:db8:2:2:2::/80"
IPT = ("ip6tables", "-t", "nat", "-S")
POST = (*IPT, "POSTROUTING")


def nat_ctx(mode, masqueraded):
    rules = "\n".join(f"-A POSTROUTING -s {s} ! -o br-x -j MASQUERADE" for s in masqueraded)
    return make(mode, host=FakeHost(runs={IPT: (0, ""), POST: (0, rules)}))


def with_rows(ctx, state_dir, *rows):
    from stackhull.core.db import Database

    ctx.db = Database(state_dir.db)
    ctx.db.migrate()
    with ctx.db.transaction() as conn:
        for stack, v6 in rows:
            conn.execute("INSERT INTO stack_networks VALUES (?,?,?,?,?,?,'x')",
                         (stack, f"cs-{stack}", f"10.89.{len(stack)}.0/24", f"10.89.{len(stack)}.1", v6, None))  # fmt: skip
            ctx.docker.add_network(f"cs-{stack}")
    return ctx


def test_nat_warns_for_a_stack_v6_subnet_with_no_masquerade_rule(state_dir):
    ctx = with_rows(nat_ctx("nat66", [V6_A]), state_dir, ("arr", V6_A), ("media", V6_B))
    res = preflight.check_nat_available(ctx)
    assert res.status == "warn" and res.data["networks"] == ["cs-media"]
    assert "no v6 masquerade rule for cs-media" in res.summary
    ctx.db.close()


def test_nat_is_ok_when_every_stack_subnet_is_masqueraded(state_dir):
    ctx = with_rows(nat_ctx("nat66", [V6_A, V6_B]), state_dir, ("arr", V6_A), ("media", V6_B))
    assert preflight.check_nat_available(ctx).status == "ok"
    ctx.db.close()


def test_nat_skips_rows_without_a_v6_subnet_and_routed_or_off_hosts(state_dir):
    ctx = with_rows(nat_ctx("nat66", []), state_dir, ("arr", None))
    assert preflight.check_nat_available(ctx).status == "ok"
    ctx.db.close()
    routed = with_rows(nat_ctx("routed", []), state_dir, ("custom", V6_A))
    assert preflight.check_nat_available(routed).status == "ok"
    routed.db.close()
    off = preflight.check_nat_available(make("off"))
    assert off.status == "ok" and off.data["skipped"]


def test_nat_with_no_database_is_the_old_check():
    assert preflight.check_nat_available(nat_ctx("nat66", [])).status == "ok"
