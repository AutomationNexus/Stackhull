"""WP-292: the rollback to 1.6.1 reverts the stack networks before the finisher swaps the venv."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, hold

from stackhull.core.db import Database
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle import (
    health, link_net, records, redeploy, segment, shared_vpn, stack_net,
)  # fmt: skip
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.updates import selfrollback
from stackhull.updates import selfupdate as su

TS = "20261122T100000Z"
RTS = "20261122T110000Z"
CORE = "stackhull"
OK = SimpleNamespace(ok=True, status="ok", message="")

APP = """
id: {id}
name: {id}
group: {group}
manifest_version: 1
containers:
  main:
    image: {image}
    tag: "{tag}"
    runs_as: image
    web_port: {port}
{extra}exposure: {{ default: internal, allowed: [internal, domain] }}
health: {{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}
"""
APPS = {
    "sonarr": ("arr", 8989, ""), "plex": ("media", 32400, ""),
    "loki": ("observe", 3100, "    link_networks: [observe]\n    on_default_network: false\n"),
    "traefik": ("builtin", 80, ""),
}  # fmt: skip


class Ctx(StubCtx):
    """A job context with a job id and the step/log the revert writes."""

    job_id = 0


def write_apps(tmp_path, only: tuple[str, ...]) -> None:
    (tmp_path / "apps").mkdir(exist_ok=True)
    for app_id, (group, port, net_extra) in APPS.items():
        if app_id not in set(only):
            continue
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True, exist_ok=True)
        image, tag = (("docker.io/library/traefik", "v3.7.19") if app_id == "traefik"
                      else (f"example.com/{app_id}", "1"))  # fmt: skip
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=net_extra,
                                              image=image, tag=tag), encoding="utf-8")  # fmt: skip


def build(life, tmp_path, monkeypatch, *, only: tuple[str, ...]):
    write_apps(tmp_path, only)
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    monkeypatch.setattr(shared_vpn, "_held", lambda: ("network", shared_vpn.LOCK))
    monkeypatch.setattr(su, "migration_running", lambda root=None: False)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: OK)
    monkeypatch.setattr(health, "health_gate", lambda *a, **kw: None)
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **kw: None)
    return life.build()


def install(rt, *ids: str) -> None:
    for app_id in ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)
        records.set_desired_state(rt.db, app_id, "running")
        with hold(rt, f"app:{app_id}"):
            redeploy_app(StubCtx(rt), app_id)


def nets(rt, app_id: str) -> set[str]:
    return set(rt.docker.inspect_container(f"cs-{app_id}")["NetworkSettings"]["Networks"])


def recreated(rt) -> list[str]:
    return [c.args["project"] for c in rt.docker.calls if c.method == "compose_recreate"]


def revert(rt, ctx=None):
    """``segment.revert`` under the locks the rollback job holds (``selfupdate._locks``, WP-321)."""
    ctx = ctx or Ctx(rt)
    with ctx.locked(*segment._locks({}, rt)):
        segment.revert(rt, ctx)


def run_job(ctx, params=None):
    """Run ``segment._job`` the way ``JobRunner`` does: it registers no locks and takes its own (WP-321c)."""
    params = {} if params is None else params
    segment._job(ctx, params)


@pytest.fixture
def migrated(life, tmp_path, monkeypatch):
    """A host that ran the migration: every app segmented, cs-observe rebuilt, snapshots written."""
    rt = build(life, tmp_path, monkeypatch, only=("sonarr", "plex", "loki", "traefik"))
    install(rt, "sonarr", "plex", "loki", "traefik")
    run_job(Ctx(rt))
    assert stack_net.phase(rt.db) == "done"
    rt.docker.calls.clear()
    return rt


# -- revert (fake docker) -----------------------------------------------------------------------------------------


def test_revert_puts_every_app_back_on_core_with_the_edge_last(migrated):
    rt = migrated
    snaps = segment.snapshots(rt.db)
    revert(rt)
    assert stack_net.phase(rt.db) == "reverted"
    assert nets(rt, "sonarr") == {CORE} and nets(rt, "plex") == {CORE} and nets(rt, "traefik") == {CORE}
    assert nets(rt, "loki") == {"cs-observe"}  # its 1.6.1 layout: the link network, never core
    assert sorted(recreated(rt)) == ["cs-loki", "cs-plex", "cs-sonarr", "cs-traefik"]
    assert recreated(rt)[-1] == "cs-traefik"  # it stays on every net until every app is back on core
    # S5: verified, so the copies go with the ledger key; a later migration takes fresh ones
    assert snaps and segment.snapshots(rt.db) == {}
    assert not (rt.paths.root / segment.SNAP_ROOT).exists()


def test_revert_recreates_cs_observe_from_the_stored_1_6_1_spec(migrated):
    rt = migrated
    legacy = segment._state(rt.db.connection(), segment.OBSERVE_LEGACY)
    assert legacy and legacy["EnableIPv6"] is False  # the stored spec is the IPv4-only 1.6.1 one
    revert(rt)
    net = rt.docker.network_inspect("cs-observe")
    assert net is not None and not segment._legacy_differs(net, legacy)
    assert net["EnableIPv6"] is False and net["Labels"]["io.stackhull.network"] == "link:observe"
    assert rt.docker.inspect_container("cs-loki")["State"]["Running"] is True


def test_revert_removes_every_stack_network_and_its_row_but_the_observe_one(migrated):
    rt = migrated
    rows = stack_net.rows(rt.db.connection())
    expected = len([r for r in rows if r["stack"] != "observe"])  # the observe row's name is the link net again
    revert(rt)
    assert rt.docker.network_inspect("cs-arr") is None and rt.docker.network_inspect("cs-media") is None
    assert rt.docker.network_inspect("cs-observe") is not None
    # B3: the removed networks' rows go; the observe row stays so a later migration rebuilds cs-observe from it
    assert stack_net.rows(rt.db.connection()) == [r for r in rows if r["stack"] == "observe"]
    counts = segment._state(rt.db.connection(), segment.REVERTED_COUNTS)
    assert counts["networks_removed"] == expected and counts["apps"] == 4


def test_revert_resets_every_app_row_and_the_observe_member_list(migrated, monkeypatch):
    rt = migrated
    assert {s["status"] for s in stack_net.app_states(rt.db)} == {"segmented"}
    seen: list = []
    real = segment._observe_back

    def observe_back(ctx):
        out = real(ctx)
        seen.append(segment._state(rt.db.connection(), segment.OBSERVE_REVERTED))
        return out

    monkeypatch.setattr(segment, "_observe_back", observe_back)
    revert(rt)
    assert seen and seen[0]  # the revert recorded cs-observe's members while it rebuilt it
    assert stack_net.app_states(rt.db) == []  # B3: nothing says segmented while every app is on core
    assert segment._state(rt.db.connection(), segment.OBSERVE_REVERTED) is None  # S3
    for app_id in ("sonarr", "plex"):
        assert stack_net.app_network(rt.db, rt.registry.get(app_id)) is None


def test_a_migration_after_a_completed_revert_moves_every_app_again(migrated):
    """B3: `cs net segment` after a revert re-walks every app; core is dropped only after it joined its stack net."""
    rt = migrated
    revert(rt)
    stack_net.set_phase(rt.db, "pending")  # what `cs net segment` (POST /network/segment) does on a reverted host
    run_job(Ctx(rt))
    assert stack_net.phase(rt.db) == "done"
    assert nets(rt, "sonarr") == {"cs-arr"} and nets(rt, "plex") == {"cs-media"}  # never an empty network set
    assert {s["status"] for s in stack_net.app_states(rt.db)} == {"segmented"}
    assert set(segment.snapshots(rt.db)) >= {"sonarr", "plex", "loki", "traefik"}  # fresh copies were taken


def test_a_vpn_member_in_container_mode_verifies_against_its_tunnel(migrated):
    """B1: a shared member has no network of its own; it is checked against the tunnel it joins."""
    rt = migrated
    revert(rt)
    rt.docker.add_container("cs-vpn-gluetun", networks=[CORE])
    sonarr = rt.docker.containers["cs-sonarr"]
    sonarr.networks.clear()
    sonarr.joins = rt.docker.containers["cs-vpn-gluetun"].id
    assert rt.docker.inspect_container("cs-sonarr")["HostConfig"]["NetworkMode"].startswith("container:")
    segment._verify_reverted(Ctx(rt))  # passes: on the tunnel's namespace, not "off core"
    sonarr.joins = "0" * 64  # a tunnel that is gone: a dead namespace is not reverted
    with pytest.raises(segment.SegmentRevertError, match="cs-sonarr joins the namespace of a container"):
        segment._verify_reverted(Ctx(rt))



def test_a_vpn_apps_isolated_sidecar_on_its_vpn_net_verifies(migrated, monkeypatch):
    """Re-review should-fix 1: a VPN app's ``vpn_sidecars`` live only on ``cs-<app>-vpn`` (ADR-079), in 1.6.1 too.

    They are not "off core": without the skip a revert on a host with such a sidecar stayed ``reverting`` forever.
    A sidecar on neither its VPN net nor core still fails.
    """
    rt = migrated
    revert(rt)
    real = rt.registry.get("sonarr")
    side = real.containers.main  # any ContainerSpec: only its network_mode is read

    class WithSidecar:  # the real manifest plus one isolated sidecar
        def __getattr__(self, name):
            return getattr(real, name)

        all_containers = {"main": real.containers.main, "helper": side}
        vpn_sidecars = {"helper": side}

    orig_get = rt.registry.get
    monkeypatch.setattr(rt.registry, "get", lambda app_id: WithSidecar() if app_id == "sonarr" else orig_get(app_id))
    rt.docker.add_network("cs-sonarr-vpn", subnets=["10.98.0.0/24"])
    rt.docker.add_network("cs-other", subnets=["10.97.0.0/24"])
    rt.docker.add_container("cs-sonarr-helper", networks=["cs-sonarr-vpn"])
    segment._verify_reverted(Ctx(rt))  # passes: an isolated sidecar is not expected on core
    helper = rt.docker.containers["cs-sonarr-helper"]
    helper.networks = {"cs-other": helper.networks.pop("cs-sonarr-vpn")}  # off its VPN net, and not on core
    with pytest.raises(segment.SegmentRevertError, match="cs-sonarr-helper is not back on the core network"):
        segment._verify_reverted(Ctx(rt))


VPN_COMPOSE = """services:
  gluetun:
    container_name: cs-vpn-gluetun
    image: example.com/gluetun:1
    networks: [{nets}]
networks:
{defs}"""


def vpn_stack(nets: tuple[str, ...]) -> str:
    defs = "".join(f"  {n}: {{external: true, name: {n}}}\n" for n in nets)
    return VPN_COMPOSE.format(nets=", ".join(nets), defs=defs)


def test_the_tunnel_copy_is_taken_before_the_walk_re_renders_it(life, tmp_path, monkeypatch):
    """B2: the walk re-renders cs-vpn onto the stack nets; the copy the revert restores must predate that."""
    rt = build(life, tmp_path, monkeypatch, only=("sonarr",))
    install(rt, "sonarr")
    (rt.paths.stacks / shared_vpn.ID).mkdir(parents=True)
    (rt.paths.stacks / shared_vpn.ID / "compose.yml").write_text(vpn_stack((CORE,)), encoding="utf-8")
    real_walk = segment._walk

    def walk(ctx):  # what a member's move does: shared_vpn.reconcile re-renders the tunnel onto its stack net
        (rt.paths.stacks / shared_vpn.ID / "compose.yml").write_text(vpn_stack((CORE, "cs-arr")), encoding="utf-8")
        return real_walk(ctx)

    monkeypatch.setattr(segment, "_walk", walk)
    monkeypatch.setattr(shared_vpn, "reconcile", lambda ctx, app_id: None)
    run_job(Ctx(rt))
    text = (Path(segment.snapshots(rt.db)[shared_vpn.ID]) / "compose.yml").read_text(encoding="utf-8")
    assert "cs-arr" not in text and CORE in text


def test_the_revert_recreates_the_tunnel_before_its_members(migrated):
    """B2: members recreated after the tunnel join its new namespace; the edge still goes last."""
    rt = migrated
    snap = rt.paths.root / segment.SNAP_ROOT / shared_vpn.ID
    snap.mkdir(parents=True)
    (snap / "compose.yml").write_text(vpn_stack((CORE,)), encoding="utf-8")
    segment._record_snapshot(rt.db, shared_vpn.ID, snap)
    revert(rt)
    order = recreated(rt)
    assert order[0] == "cs-vpn" and order[-1] == "cs-traefik"
    assert sorted(order[1:-1]) == ["cs-loki", "cs-plex", "cs-sonarr"]
    assert set(rt.docker.inspect_container("cs-vpn-gluetun")["NetworkSettings"]["Networks"]) == {CORE}


def test_revert_names_an_unknown_container_still_attached_and_leaves_the_networks(migrated):
    rt = migrated
    rt.docker.add_container("rogue", networks=["cs-arr"])
    with pytest.raises(segment.SegmentRevertError, match="cs-arr still has rogue"):
        revert(rt)
    assert rt.docker.network_inspect("cs-arr") is not None and stack_net.phase(rt.db) == "reverting"


def test_a_failure_mid_restore_leaves_reverting_and_a_second_attempt_finishes(migrated, monkeypatch):
    rt = migrated
    real = rt.docker.compose_recreate
    state = {"fail": True}

    def flaky(project, stack_dir, services, **kw):
        if str(project) == "cs-plex" and state["fail"]:
            state["fail"] = False
            return ComposeResult(False, 1, ("boom",), 0.0)
        return real(project, stack_dir, services, **kw)

    monkeypatch.setattr(rt.docker, "compose_recreate", flaky)
    with pytest.raises(segment.SegmentRevertError, match="plex"):
        revert(rt)
    assert stack_net.phase(rt.db) == "reverting" and segment.reverted_at(rt.db) is None
    revert(rt)  # a second rollback attempt resumes
    assert stack_net.phase(rt.db) == "reverted" and segment.reverted_at(rt.db) is not None
    assert nets(rt, "sonarr") == {CORE} and nets(rt, "plex") == {CORE}


def test_revert_moves_the_phase_from_reverting_to_reverted(migrated, monkeypatch):
    seen: list[str] = []
    real = stack_net.set_phase
    monkeypatch.setattr(stack_net, "set_phase", lambda db, value: (seen.append(value), real(db, value))[1])
    revert(migrated)
    # ``reverted`` is written inside _reset_ledger's transaction with the marker, never in a second one after it
    # (re-review nit 3: a crash between the two left ``reverting`` + the marker, and a resume zeroed the counts)
    assert seen == ["reverting"] and stack_net.phase(migrated.db) == "reverted"


def test_a_member_that_never_moved_without_a_snapshot_is_recreated_from_its_current_stack(life, tmp_path, monkeypatch):
    """A rolled_back/pending app detached from the rebuilt cs-observe must reference the new network's id."""
    rt = build(life, tmp_path, monkeypatch, only=("loki",))
    install(rt, "loki")
    run_job(Ctx(rt))
    stack_net.set_app_state(rt.db, "loki", "observe", "cs-observe", "rolled_back")
    with rt.db.transaction() as conn:  # pretend its move never took a copy
        conn.execute("DELETE FROM net_segment_state WHERE key = ?", (segment.SNAPSHOTS,))
    rt.docker.calls.clear()
    revert(rt)
    assert recreated(rt) == ["cs-loki"]
    assert nets(rt, "loki") == {"cs-observe"} and stack_net.phase(rt.db) == "reverted"


def test_nothing_runs_while_the_phase_is_reverting_or_reverted(migrated):
    rt = migrated
    submitted: list[tuple[str, dict]] = []

    class Runner:
        accepting = True

        def submit(self, kind, params, *, app_id=None, actor=None):
            submitted.append((kind, params))

    rt.runner = Runner()
    for value in ("reverting", "reverted"):
        stack_net.set_phase(rt.db, value)
        segment.start_triggers(rt)
        segment.retry_tick(rt)
        stack_net.start_triggers(rt)
        stack_net._tick(rt)
    assert submitted == []
    rt.docker.calls.clear()
    ctx = Ctx(rt)
    stack_net._job(ctx, {})
    assert rt.docker.calls == [] and "not reconciled" in ctx.text


# -- the refusal layers -------------------------------------------------------------------------------------------


@pytest.fixture
def host(tmp_path, state_dir, monkeypatch):
    """1.0.0 -> 1.1.0 finished ok, its pre-update database copy kept; 1.1.0 runs."""
    opt = tmp_path / "opt"
    for v in ("1.0.0", "1.1.0"):
        (opt / f"venv-{v}" / "bin").mkdir(parents=True)
    db = Database(state_dir.db)
    db.migrate()
    rt = SimpleNamespace(db=db, paths=state_dir, settings=SimpleNamespace(updates=None), runner=None)
    assert state_dir.db.is_file()
    (state_dir.selfupdate / TS).mkdir(parents=True)
    dst = sqlite3.connect(state_dir.selfupdate / TS / "cs.db")
    db.connection().backup(dst)
    dst.execute("DELETE FROM schema_version WHERE version = ?", (selfrollback.SEGMENT_MIGRATION,))  # a 1.6.1 copy
    dst.commit()
    dst.close()
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "ok", "collected": True, "finished": 1.0})
    current = {"venv": "venv-1.1.0"}
    monkeypatch.setattr(selfrollback, "__version__", "1.1.0")
    monkeypatch.setattr(su, "installed_version", lambda o: current["venv"].removeprefix("venv-"))
    monkeypatch.setattr(su, "_swap", lambda o, name: current.update(venv=name))
    yield SimpleNamespace(rt=rt, opt=opt, paths=state_dir, db=db)
    db.close()


def migrate_live(host) -> None:
    """Make the live database the target's migrated one (the backup does not list its newest id)."""
    host.db.connection().execute("INSERT INTO schema_version VALUES (9990, '2026-01-01T00:00:00Z')")
    host.db.connection().commit()


def ran(host, action: str = "job.net.segment.start", ts: str | None = None) -> str:
    """Record a job-start activity row (the job runner records one per job); return its timestamp."""
    ts = ts or selfrollback.now_iso()
    with host.db.transaction() as conn:
        conn.execute("INSERT INTO activity(ts, actor, action, target, detail_json) VALUES (?,?,?,?, '{}')",
                     (ts, "scheduler", action, None))  # fmt: skip
    return ts


def marked(host, ts: str) -> None:
    segment._state_set(host.db, segment.REVERTED, ts)


def preview(host):
    return selfrollback.preview(host.rt, host.opt, running="1.1.0")


def ctx_for(host) -> SimpleNamespace:
    ctx = SimpleNamespace(runtime=host.rt, job_id=None, log=lambda m: None, steps=[],
                          step=lambda n: ctx.steps.append(n))
    return ctx


def test_segment_safe_needs_the_table_the_marker_and_no_later_run(host):
    conn = sqlite3.connect(":memory:")
    try:
        assert selfrollback._segment_safe(conn, TS) is None  # no table: the migration never ran (noqa: SLF001)
    finally:
        conn.close()
    ran(host, ts="2026-11-22T10:01:00Z")
    assert selfrollback._segment_safe(host.db.connection(), TS) == selfrollback.SEGMENT_NOT_REVERTED
    marked(host, "2026-11-22T10:02:00Z")
    assert selfrollback._segment_safe(host.db.connection(), TS) is None
    ran(host, "job.net.stack_reconcile.start", ts="2026-11-22T10:03:00Z")
    assert selfrollback._segment_safe(host.db.connection(), TS) == selfrollback.SEGMENT_NOT_REVERTED
    marked(host, "2026-11-22T10:04:00Z")
    assert selfrollback._segment_safe(host.db.connection(), TS) is None


def test_a_segmented_host_previews_available_and_names_the_revert(host):
    migrate_live(host)
    ran(host)
    p = preview(host)
    assert p.available and p.segment_revert is True
    assert "reverted first" in p.warning and "short downtime" in p.warning


def test_a_reverted_host_previews_without_the_revert(host):
    migrate_live(host)
    marked(host, ran(host))
    p = preview(host)
    assert p.available and p.segment_revert is False and "reverted first" not in p.warning


def test_another_unsafe_kind_still_refuses_and_does_not_list_the_revertible_ones(host):
    migrate_live(host)
    ran(host)
    ran(host, "job.backup.run.start")
    p = preview(host)
    assert not p.available
    assert p.refused_reason.startswith("risky_jobs: backup.run ran since the update")
    assert "net.segment" not in p.refused_reason


def test_the_finisher_still_refuses_an_unreverted_host_and_passes_a_reverted_one(host):
    migrate_live(host)
    ran(host)
    doc = {"from": "1.1.0", "to": "1.0.0", "update_ts": TS, "db_restore": True, "job_id": None}
    code, reason = selfrollback.finisher_refusal(host.paths, host.opt, doc)
    assert code == "risky_jobs" and "net.segment" in reason
    marked(host, selfrollback.now_iso())  # the revert finished after the run
    assert selfrollback.finisher_refusal(host.paths, host.opt, doc) is None


def test_the_job_reverts_before_it_starts_the_finisher(host, monkeypatch):
    migrate_live(host)
    ran(host)
    events: list[str] = []

    def fake_revert(rt, ctx):
        events.append("revert")
        segment._state_set(rt.db, segment.REVERTED, selfrollback.now_iso())

    def fake_transient(self, unit, argv):
        events.append("finisher")

    monkeypatch.setattr(segment, "revert", fake_revert)
    monkeypatch.setattr(selfrollback.Systemd, "run_transient", fake_transient)
    ctx = ctx_for(host)
    selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    assert events == ["revert", "finisher"] and ctx.steps == ["segment_revert"]
    plan = su.results(host.paths, rollback=True)[0]
    assert plan["state"] == "pending" and plan["db_restore"] is True


def test_a_failed_revert_refuses_and_never_starts_the_finisher(host, monkeypatch):
    migrate_live(host)
    ran(host)
    started: list[str] = []

    def boom(rt, ctx):
        raise segment.SegmentRevertError("cs-arr still has cs-sonarr attached")

    monkeypatch.setattr(segment, "revert", boom)
    monkeypatch.setattr(selfrollback.Systemd, "run_transient", lambda *a: started.append("finisher"))
    ctx = ctx_for(host)
    with pytest.raises(selfrollback.RollbackRefused, match="did not complete: cs-arr still has cs-sonarr"):
        selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    assert started == [] and ctx.steps == ["segment_revert"]
    assert not su.result_file(host.paths, RTS, rollback=True).exists()


def test_the_job_reverts_only_when_the_preview_says_so(host, monkeypatch):
    migrate_live(host)
    marked(host, ran(host))  # already reverted: available, no revert
    called: list[int] = []
    monkeypatch.setattr(segment, "revert", lambda rt, ctx: called.append(1))
    monkeypatch.setattr(selfrollback.Systemd, "run_transient", lambda *a: None)
    ctx = ctx_for(host)
    selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    assert called == [] and ctx.steps == []


def segment_aware_backup(host) -> None:
    """Make the pre-update copy a segment-aware (1.7.x) database: it records migration 2110."""
    dst = sqlite3.connect(host.paths.selfupdate / TS / "cs.db")
    dst.execute("INSERT INTO schema_version VALUES (?, '2026-01-01T00:00:00Z')", (selfrollback.SEGMENT_MIGRATION,))
    dst.commit()
    dst.close()


def test_a_rollback_between_two_segment_aware_versions_never_reverts(host, monkeypatch):
    """S1: the target knows the stack networks; nothing is reverted, and a restore after a run refuses strictly."""
    segment_aware_backup(host)
    migrate_live(host)
    ran(host)
    p = preview(host)
    assert p.db_restore and p.segment_revert is False
    assert not p.available and p.refused_reason.startswith("risky_jobs: net.segment")
    called: list[int] = []
    monkeypatch.setattr(segment, "revert", lambda rt, ctx: called.append(1))
    with pytest.raises(selfrollback.RollbackRefused, match="risky_jobs"):
        selfrollback.run_job(ctx_for(host), {"ts": RTS, "confirm": True}, host.opt)
    assert called == []


def test_a_rollback_without_a_database_restore_never_reverts(host):
    """S1: no restore (the update did not migrate): the target is the same schema, nothing is reverted."""
    segment_aware_backup(host)
    ran(host)
    p = preview(host)
    assert not p.db_restore and p.available and p.segment_revert is False


def test_a_rollback_to_a_pre_segmentation_version_still_reverts(host):
    """S1, the other direction: the copy has no 2110, so the revert is planned."""
    migrate_live(host)
    ran(host)
    assert selfrollback.SEGMENT_MIGRATION not in selfrollback.backup_ids(host.paths.selfupdate / TS / "cs.db")
    assert preview(host).segment_revert is True


def test_the_rollback_locks_include_the_shared_tunnel_and_fail_closed(host, monkeypatch):
    """S2: the same list as net.segment (app:vpn in canonical order); an unreadable ledger raises, never [LOCK]."""
    with host.db.transaction() as conn:
        conn.execute("INSERT INTO stack_networks(stack, network, v4_subnet, v4_gateway, created_at)"
                     " VALUES ('arr','cs-arr','172.30.0.0/24','172.30.0.1','2026-11-22T10:00:00Z')")  # fmt: skip
    records.upsert_app(host.db, "sonarr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(host.db, "sonarr", 1)
    records.upsert_app(host.db, "zulu", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(host.db, "zulu", 1)
    locks = su._locks({"action": "rollback"}, host.rt)
    assert locks == ["self_update", "network", "app:sonarr", "app:traefik", f"app:{shared_vpn.ID}", "app:zulu"]
    assert locks[1:] == segment._lock_names(host.rt)  # the one source, app:traefik included

    def boom(db):
        raise RuntimeError("ledger unreadable")

    monkeypatch.setattr(records, "installed_apps", boom)
    with pytest.raises(su.SelfUpdateError, match="could not take the network and app locks"):
        su._locks({"action": "rollback"}, host.rt)
    assert su._locks({}, host.rt) == ["self_update"]  # the update path never reads the ledger


def test_a_rollback_on_a_segmented_host_takes_the_network_and_app_locks(host):
    with host.db.transaction() as conn:
        conn.execute("INSERT INTO stack_networks(stack, network, v4_subnet, v4_gateway, created_at)"
                     " VALUES ('arr','cs-arr','172.30.0.0/24','172.30.0.1','2026-11-22T10:00:00Z')")  # fmt: skip
    records.upsert_app(host.db, "sonarr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(host.db, "sonarr", 1)
    want = ["self_update", "network", "app:sonarr", "app:traefik", f"app:{shared_vpn.ID}"]  # S2: the tunnel's lock too
    assert su._locks({"action": "rollback"}, host.rt) == want
    assert su._locks({"action": "rollback"}, SimpleNamespace(db=host.db)) == want
    assert su._locks({}, host.rt) == ["self_update"]  # the update path is unchanged


def test_a_stale_copy_left_by_a_crashed_revert_is_never_reused(migrated):
    # a revert that reset the ledger and crashed before deleting snapshots/_netseg leaves a copy no row names
    rt = migrated
    stale = rt.paths.root / segment.SNAP_ROOT / "sonarr"
    assert stale.is_dir()
    (stale / "stale-marker").write_text("pre-rollback copy", encoding="utf-8")
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM net_segment_state WHERE key = ?", (segment.SNAPSHOTS,))
    fresh = segment.snapshot(rt, "sonarr")
    assert fresh == stale and not (fresh / "stale-marker").exists()  # re-copied from the current stack
    assert segment.snapshots(rt.db)["sonarr"] == str(fresh)
    (fresh / "kept").write_text("x", encoding="utf-8")
    assert segment.snapshot(rt, "sonarr") == fresh and (fresh / "kept").exists()  # a recorded copy stays write-once


# -- WP-304: the NETSEG jobs a 1.6.x restore may forget -----------------------------------------------------------


def test_an_armed_grant_expiry_does_not_block_a_restoring_rollback(host):
    """WP-297's minute-by-minute ``net.grant_expire`` runs on every host; before WP-304 it refused every rollback."""
    migrate_live(host)
    ran(host, "job.net.grant_expire.start")
    assert selfrollback.unsafe_kinds(host.db.connection(), selfrollback.iso(TS)) == []
    p = preview(host)
    assert p.available and p.db_restore is True
    doc = {"from": "1.1.0", "to": "1.0.0", "update_ts": TS, "db_restore": True, "job_id": None}
    assert selfrollback.finisher_refusal(host.paths, host.opt, doc) is None


def test_a_grant_expiry_and_a_reverted_reconcile_leave_no_unsafe_kind(host):
    """The two integration kinds together, after ``segment.revert`` ran: nothing is left to refuse (WP-304 + 292)."""
    migrate_live(host)
    ran(host, "job.net.grant_expire.start", ts="2026-11-22T10:01:00Z")
    ran(host, "job.net.stack_reconcile.start", ts="2026-11-22T10:02:00Z")
    marked(host, "2026-11-22T10:03:00Z")  # the revert finished after the last reconcile run
    assert selfrollback.unsafe_kinds(host.db.connection(), selfrollback.iso(TS)) == []
    doc = {"from": "1.1.0", "to": "1.0.0", "update_ts": TS, "db_restore": True, "job_id": None}
    assert selfrollback.finisher_refusal(host.paths, host.opt, doc) is None


def test_a_reconcile_without_its_revert_still_refuses(host):
    """WP-292 is not weakened: an armed ``net.stack_reconcile`` with no revert marker still names itself."""
    migrate_live(host)
    ran(host, "job.net.stack_reconcile.start", ts="2026-11-22T10:02:00Z")
    kinds = selfrollback.unsafe_kinds(host.db.connection(), selfrollback.iso(TS))
    assert kinds == [f"net.stack_reconcile ({selfrollback.SEGMENT_NOT_REVERTED})"]


def test_the_grant_expiry_does_not_whitelist_an_unknown_kind(host):
    """The allowlist gains exactly ``net.grant_expire``: a foreign kind alongside it still refuses."""
    migrate_live(host)
    ran(host, "job.net.grant_expire.start")
    ran(host, "job.backup.run.start")
    p = preview(host)
    assert not p.available and p.refused_reason.startswith("risky_jobs: backup.run ran since the update")
    assert "net.grant_expire" not in p.refused_reason


def test_preview_and_finisher_share_the_window_for_a_run_between_the_plan_ts_and_the_backup_copy(host):
    migrate_live(host)
    backup = host.paths.selfupdate / TS / "cs.db"
    t = datetime(2026, 11, 22, 10, 0, 30, tzinfo=UTC).timestamp()
    os.utime(backup, (t, t))  # the copy is taken after the plan ts (10:00:00)
    ran(host, ts="2026-11-22T10:00:10Z")  # a reconcile that started in between
    p = preview(host)
    assert p.available and p.segment_revert is True  # not forgotten because it predates the backup's mtime
    doc = {"from": "1.1.0", "to": "1.0.0", "update_ts": TS, "db_restore": True, "job_id": None}
    code, reason = selfrollback.finisher_refusal(host.paths, host.opt, doc)
    assert code == "risky_jobs" and "net.segment" in reason  # the finisher sees the same run until it is reverted
    marked(host, "2026-11-22T10:01:00Z")
    assert preview(host).segment_revert is False
    assert selfrollback.finisher_refusal(host.paths, host.opt, doc) is None


def test_a_segment_run_before_the_plan_ts_is_not_reverted_and_the_preview_is_available(host):
    migrate_live(host)
    ran(host, ts="2026-11-22T09:59:59Z")  # before the update (plan ts 10:00:00)
    p = preview(host)
    assert p.available and p.segment_revert is False


def test_a_segment_run_in_the_plan_second_is_inside_the_window_for_preview_and_finisher(host):
    migrate_live(host)
    ran(host, ts="2026-11-22T10:00:00Z")  # the boundary: ts >= plan ts counts, as in refusal()
    p = preview(host)
    assert p.available and p.segment_revert is True
    doc = {"from": "1.1.0", "to": "1.0.0", "update_ts": TS, "db_restore": True, "job_id": None}
    code, _reason = selfrollback.finisher_refusal(host.paths, host.opt, doc)
    assert code == "risky_jobs"


# -- WP-350: the rollback's lock set is verified under the locks -------------------------------------------------


class RacingJobCtx(Ctx):
    """An app installs while the job waits: the first ``races`` lock waits see it land before the locks are taken."""

    def __init__(self, rt, races):
        super().__init__(rt)
        self.races, self.waits = races, 0

    def locked(self, *names):
        self.waits += 1
        if self.races > 0:
            self.races -= 1
            n = f"late{self.waits}"
            records.upsert_app(self.runtime.db, n, options={}, exposure="internal", auth_mode="none")
            records.mark_installed(self.runtime.db, n, 1)
        return super().locked(*names)


def _segmented(host):
    with host.db.transaction() as conn:
        conn.execute("INSERT INTO stack_networks(stack, network, v4_subnet, v4_gateway, created_at)"
                     " VALUES ('arr','cs-arr','172.30.0.0/24','172.30.0.1','2026-11-22T10:00:00Z')")  # fmt: skip
    records.upsert_app(host.db, "sonarr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(host.db, "sonarr", 1)


def test_a_rollback_retakes_its_locks_when_an_app_installs_during_the_wait(host, monkeypatch):
    from stackhull.core import locks

    _segmented(host)
    seen = []
    monkeypatch.setattr(su, "_job_locked", lambda ctx, p: seen.append(locks.held()))
    ctx = RacingJobCtx(host.rt, races=1)
    su._job(ctx, {"action": "rollback", "ts": TS})
    assert ctx.waits == 2 and len(seen) == 1
    assert {"self_update", "app:sonarr", "app:late1"} <= set(seen[0])  # never reverts a set it does not hold


def test_a_rollback_that_cannot_settle_fails_closed_and_changes_nothing(host, monkeypatch):
    _segmented(host)
    ran = []
    monkeypatch.setattr(su, "_job_locked", lambda ctx, p: ran.append(1))
    ctx = RacingJobCtx(host.rt, races=9)
    with pytest.raises(su.SelfUpdateError, match="kept changing"):
        su._job(ctx, {"action": "rollback", "ts": TS})
    assert ctx.waits == 3 and not ran
