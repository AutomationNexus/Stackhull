"""WP-291: the net.segment migration job (fake docker, fake health): gated, resumable, per-app rollback."""

from __future__ import annotations

import ipaddress
import re
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, hold

from stackhull.core import activity
from stackhull.core.jobs import JobCancelled, JobConflict
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle import health, hookctx, link_net, records, redeploy, segment, shared_vpn, stack_net
from stackhull.lifecycle import drift
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app
from stackhull.updates import selfupdate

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
health: {health}
"""
APPS = {"sonarr": ("arr", 8989, ""), "radarr": ("arr", 7878, ""), "plex": ("media", 32400, ""), "demo": ("arr", 9001, ""),
        "loki": ("observe", 3100, "    link_networks: [observe]\n    on_default_network: false\n"),
        "traefik": ("builtin", 80, "")}  # fmt: skip
HOOK = '''
def configure(ctx):
    ctx.log("subnets=" + ",".join(ctx.settings.subnets))
'''
OK = SimpleNamespace(ok=True, status="ok", message="")
CORE = "stackhull"


class Ctx(StubCtx):
    """A job context with a job id; ``stop_when`` (a callable) makes ``check_cancel`` raise once true."""

    job_id = 0

    def __init__(self, runtime, stop_when=None):
        super().__init__(runtime)
        self.stop_when = stop_when

    def check_cancel(self):
        if self.stop_when is not None and self.stop_when():
            raise JobCancelled()


def run_job(ctx, params=None):
    """Run ``segment._job`` the way ``JobRunner`` does: it registers no locks and takes its own (WP-321c)."""
    params = {} if params is None else params
    segment._job(ctx, params)


def write_apps(tmp_path, only=None, hooks=(), *, extra=False, docker_probe=False):
    (tmp_path / "apps").mkdir(exist_ok=True)
    wanted = set(APPS) - {"demo", "traefik"} if only is None else set(only)
    for app_id, (group, port, net_extra) in APPS.items():
        if app_id not in wanted:
            continue
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True, exist_ok=True)
        probe = "docker: { container: main }" if docker_probe else f"http: {{ container: main, port: {port}, path: / }}"
        check = ", extra: [{ check: proxy_roundtrip, entrypoint: imaps }]" if extra else ""
        health = "{" + probe + ", timeout: 3" + check + "}"
        image, tag = (("docker.io/library/traefik", "v3.7.19") if app_id == "traefik"
                      else (f"example.com/{app_id}", "1"))  # fmt: skip
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=net_extra, health=health,
                                              image=image, tag=tag), encoding="utf-8")  # fmt: skip
        if app_id in hooks:
            (d / "hooks.py").write_text(HOOK, encoding="utf-8")


def install(rt, *ids):
    for app_id in ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)
        records.set_desired_state(rt.db, app_id, "running")
        with hold(rt, f"app:{app_id}"):  # what the job that installs holds (WP-321)
            redeploy_app(StubCtx(rt), app_id)


def nets(rt, app_id):
    return set(rt.docker.inspect_container(f"cs-{app_id}")["NetworkSettings"]["Networks"])


def status(rt, app_id):
    row = stack_net.app_state(rt.db, app_id)
    return row["status"] if row else None


@pytest.fixture
def bad(monkeypatch):
    """The set of app ids whose health gate fails (the redeploy's and the job's)."""
    failing: set[str] = set()

    def gate(ctx, m, **kw):
        if m.id in failing:
            raise LifecycleError(f"{m.id} is unhealthy")

    monkeypatch.setattr(redeploy, "health_gate", gate)
    monkeypatch.setattr(health, "health_gate", gate)
    return failing


def build(life, tmp_path, monkeypatch, *, only=None, hooks=(), real_hooks=False, extra=False, docker_probe=False):
    write_apps(tmp_path, only, hooks, extra=extra, docker_probe=docker_probe)
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    monkeypatch.setattr(shared_vpn, "_held", lambda: ("network", shared_vpn.LOCK))
    monkeypatch.setattr(selfupdate, "migration_running", lambda root=None: False)
    if not real_hooks:
        monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: OK)
    return life.build()


@pytest.fixture
def srt(life, tmp_path, monkeypatch, bad):
    rt = build(life, tmp_path, monkeypatch)
    install(rt, "sonarr", "radarr", "plex", "loki")
    return rt


def test_happy_path_moves_every_app_and_finishes_done(srt):
    ctx = Ctx(srt)
    run_job(ctx, {})
    assert stack_net.phase(srt.db) == "done"
    assert {a: status(srt, a) for a in ("sonarr", "radarr", "plex", "loki")} == dict.fromkeys(
        ("sonarr", "radarr", "plex", "loki"), "segmented")
    assert nets(srt, "sonarr") == {"cs-arr"} and nets(srt, "radarr") == {"cs-arr"}
    assert nets(srt, "plex") == {"cs-media"} and nets(srt, "loki") == {"cs-observe"}  # no temporary core bridge left
    row = stack_net.get(srt.db, "observe")
    assert not stack_net.differs(srt.docker.network_inspect("cs-observe"), row)  # recreated from its row
    assert srt.docker.inspect_container("cs-loki")["State"]["Running"] is True
    assert segment.snapshots(srt.db).keys() >= {"sonarr", "radarr", "plex", "loki"}
    rows = activity.list_recent(srt.db, action=segment.DONE_ACTION)
    assert len(rows) == 1 and rows[0].detail["segmented"] == 4


def test_a_second_run_on_a_done_host_does_nothing(srt):
    run_job(Ctx(srt), {})
    before = len(srt.docker.calls)
    ctx = Ctx(srt)
    run_job(ctx, {})
    assert len(srt.docker.calls) == before and "nothing to do" in ctx.text


def test_a_failing_health_gate_rolls_that_app_back_and_leaves_the_phase_partial(srt, bad):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    assert status(srt, "radarr") == "rolled_back" and status(srt, "sonarr") == "segmented"
    assert status(srt, "plex") == "segmented"
    assert nets(srt, "radarr") == {CORE}  # put back from its snapshot, still on core
    assert nets(srt, "sonarr") == {"cs-arr", CORE}  # S1: a partial run keeps the temporary core bridge
    assert srt.docker.inspect_container("cs-radarr")["State"]["Running"] is True
    assert stack_net.phase(srt.db) == "partial"
    rows = activity.list_recent(srt.db, action=segment.PARTIAL_ACTION)
    assert len(rows) == 1 and rows[0].detail["rolled_back"] == ["radarr"]
    assert stack_net.app_network(srt.db, srt.registry.get("radarr")) is None


def test_a_stopped_observe_member_is_force_recreated_onto_the_new_network(life, tmp_path, monkeypatch, bad):
    """S2: a stopped member's create must replace the container that still references the rebuilt network."""
    rt = build(life, tmp_path, monkeypatch, only=("loki",))
    install(rt, "loki")
    records.set_desired_state(rt.db, "loki", "stopped")
    run_job(Ctx(rt), {})
    creates = [c for c in rt.docker.calls if c.method == "compose_create" and c.args["project"] == "cs-loki"]
    assert creates and creates[-1].args["force_recreate"] is True
    assert nets(rt, "loki") == {"cs-observe"} and status(rt, "loki") == "segmented"


def test_a_segmented_observe_member_is_moved_again_when_force_recreating(life, tmp_path, monkeypatch, bad):
    """S2: a retry after a crash can find a member recorded ``segmented`` but still on the old network."""
    rt = build(life, tmp_path, monkeypatch, only=("loki",))
    install(rt, "loki")
    stack_net.set_app_state(rt.db, "loki", "observe", "cs-observe", "segmented", attempt=True)
    ctx = Ctx(rt)
    run_job(ctx, {"retry": True})
    assert "loki is already on" not in ctx.text  # the early return was skipped for the observe member
    assert status(rt, "loki") == "segmented" and stack_net.app_state(rt.db, "loki")["attempts"] == 2
    assert nets(rt, "loki") == {"cs-observe"}


def test_a_retry_moves_the_app_that_rolled_back(srt, bad):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    bad.clear()
    run_job(Ctx(srt), {"retry": True})
    assert status(srt, "radarr") == "segmented" and stack_net.phase(srt.db) == "done"
    assert stack_net.app_state(srt.db, "radarr")["attempts"] == 2


def test_a_failed_restore_is_failed_and_the_job_still_finishes_the_rest(life, tmp_path, monkeypatch, bad):
    rt = build(life, tmp_path, monkeypatch, only=("sonarr", "plex"))
    install(rt, "sonarr", "plex")
    real = rt.docker.compose_up

    def up(project, stack_dir, **kw):  # sonarr's move fails and so does its restore from the snapshot
        if str(project) == "cs-sonarr":
            return ComposeResult(False, 1, ("boom",), 0.0)
        return real(project, stack_dir, **kw)

    monkeypatch.setattr(rt.docker, "compose_up", up)
    run_job(Ctx(rt), {})
    assert status(rt, "sonarr") == "failed" and status(rt, "plex") == "segmented"
    assert stack_net.phase(rt.db) == "partial"
    assert "restore failed" in stack_net.app_state(rt.db, "sonarr")["last_error"]


def test_the_job_resumes_where_an_interrupted_run_stopped(srt):
    def after_first():
        return "segmented" in (status(srt, "sonarr"), status(srt, "radarr")) and None in (
            status(srt, "sonarr"), status(srt, "radarr"))

    with pytest.raises(JobCancelled):
        run_job(Ctx(srt, after_first), {})
    rows = activity.list_recent(srt.db, action=segment.PARTIAL_ACTION)
    assert len(rows) == 1 and "JobCancelled" in rows[0].detail["reason"]  # NIT: the aborted run is on record
    first, second = ("sonarr", "radarr") if status(srt, "sonarr") == "segmented" else ("radarr", "sonarr")
    assert status(srt, first) == "segmented" and status(srt, second) is None
    assert stack_net.phase(srt.db) == "partial"
    ups = [c for c in srt.docker.calls if c.method == "compose_up" and c.args["project"] == f"cs-{first}"]
    ctx = Ctx(srt)
    run_job(ctx, {})
    assert status(srt, second) == "segmented" and stack_net.phase(srt.db) == "done"
    assert f"move {first}" not in ctx.steps and f"move {second}" in ctx.steps
    assert [c for c in srt.docker.calls if c.method == "compose_up" and c.args["project"] == f"cs-{first}"] == ups


def test_refusal_engine_older_than_28_touches_nothing(srt):
    srt.docker.set_versions(engine="27.3.1")
    created = len([c for c in srt.docker.calls if c.method == "network_create"])
    with pytest.raises(segment.SegmentRefused, match="older than 28"):
        run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "pending" and stack_net.rows(srt.db.connection()) == []
    assert len([c for c in srt.docker.calls if c.method == "network_create"]) == created


def test_refusal_routed_without_a_prefix(srt):
    srt.settings = SimpleNamespace(network=SimpleNamespace(v6_mode="routed", name=CORE))
    with pytest.raises(segment.SegmentRefused, match="routed"):
        run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "pending" and stack_net.app_states(srt.db) == []


def test_refusal_while_a_job_is_busy_for_an_installed_app(srt):
    conn = srt.db.connection()
    conn.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, log_path)"
                 " VALUES ('app.update','plex','running','2026-12-01T03:00:00Z','operator','x.log')")  # fmt: skip
    conn.commit()
    with pytest.raises(segment.SegmentRefused, match="plex"):
        run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "pending" and stack_net.rows(conn) == []
    assert nets(srt, "plex") == {CORE}


def test_an_observe_create_failure_restores_it_and_aborts_before_any_app_moves(srt, monkeypatch):
    real = srt.docker.network_create
    state = {"failed": False}

    def create(name, **kw):
        if name == "cs-observe" and not state["failed"] and not srt.docker.network_inspect(name):
            state["failed"] = True
            raise RuntimeError("no address space")
        return real(name, **kw)

    monkeypatch.setattr(srt.docker, "network_create", create)
    with pytest.raises(LifecycleError, match="restored as it was"):
        run_job(Ctx(srt), {})
    assert state["failed"] and srt.docker.network_inspect("cs-observe") is not None
    assert stack_net.app_states(srt.db) == []  # no app moved
    assert srt.docker.inspect_container("cs-loki")["State"]["Running"] is True
    assert nets(srt, "sonarr") == {CORE}


def test_an_observe_remove_failure_brings_the_stopped_members_back(srt, monkeypatch):
    """BLOCKER: a remove failure used to leave every stopped member (Traefik included) detached and down."""
    real = srt.docker.network_remove

    def remove(name):
        if name == "cs-observe":
            raise RuntimeError("network has active endpoints")
        return real(name)

    monkeypatch.setattr(srt.docker, "network_remove", remove)
    with pytest.raises(LifecycleError, match="could not be removed"):
        run_job(Ctx(srt), {})
    assert srt.docker.network_inspect("cs-observe") is not None  # nothing was created
    assert stack_net.app_states(srt.db) == []  # no app moved
    assert srt.docker.inspect_container("cs-loki")["State"]["Running"] is True
    assert nets(srt, "loki") == {"cs-observe"}  # brought back onto the network that still exists


def test_stopped_apps_are_recorded_segmented_without_a_redeploy(life, tmp_path, monkeypatch, bad):
    rt = build(life, tmp_path, monkeypatch, only=("sonarr", "plex"))
    install(rt, "sonarr", "plex")
    records.set_desired_state(rt.db, "plex", "stopped")
    run_job(Ctx(rt), {})
    assert status(rt, "plex") == "segmented" and nets(rt, "sonarr") == {"cs-arr"}
    assert nets(rt, "plex") == {"cs-media"}  # S3: created on its stack net now, not left on core for its next start
    assert [c for c in rt.docker.calls if c.method == "compose_create" and c.args["project"] == "cs-plex"]
    assert stack_net.phase(rt.db) == "done"


def test_a_host_whose_only_app_is_the_builtin_edge_reaches_done(life, tmp_path, monkeypatch, bad):
    """S5: nothing to move is ``done``; it must not sit ``partial`` and warn forever."""
    rt = build(life, tmp_path, monkeypatch, only=("traefik",))
    install(rt, "traefik")
    run_job(Ctx(rt), {})
    assert stack_net.phase(rt.db) == "done"
    rows = activity.list_recent(rt.db, action=segment.DONE_ACTION)
    assert len(rows) == 1 and rows[0].detail["installed"] == 0


def test_an_app_without_a_stack_row_is_recorded_failed(life, tmp_path, monkeypatch, bad):
    """NIT: the app used to vanish from the list and the doctor; it must show as failed with a reason."""
    rt = build(life, tmp_path, monkeypatch, only=("sonarr",))
    install(rt, "sonarr")
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM stack_networks WHERE stack = 'arr'")
    with hold(rt, "network", "app:sonarr"):
        assert segment._move(Ctx(rt), "sonarr") == "failed"
    row = stack_net.app_state(rt.db, "sonarr")
    assert row["status"] == "failed" and "stack network row" in row["last_error"]


def test_an_unknown_extra_check_fails_the_gate(life, tmp_path, monkeypatch, bad):
    """NIT: a typo in ``health.extra`` must fail the move, not be skipped and pass."""
    rt = build(life, tmp_path, monkeypatch, only=("demo",), extra=True)
    monkeypatch.setattr(health, "EXTRA_CHECKS", {})
    result = health.run_extra(rt.registry.get("demo"), rt)
    assert result.ok is False and "unknown health check" in result.detail


# -- triggers --------------------------------------------------------------------------------------------------


@pytest.fixture
def runner_rt(srt, monkeypatch):
    srt.submitted = []

    def submit(kind, params, *, app_id=None, actor):
        srt.submitted.append((kind, params, actor))

    srt.runner = SimpleNamespace(submit=submit, accepting=True)
    monkeypatch.setattr(segment, "pre_swap_venv", lambda: False)
    return srt


def test_startup_trigger_matrix(runner_rt):
    rt = runner_rt
    segment.start_triggers(rt)  # pending + apps -> a job
    assert [k for k, *_ in rt.submitted] == [segment.KIND]
    rt.submitted.clear()
    for phase in ("done", "reverting", "reverted"):
        stack_net.set_phase(rt.db, phase)
        segment.start_triggers(rt)
    assert rt.submitted == []
    for phase in ("running", "partial"):
        stack_net.set_phase(rt.db, phase)
        segment.start_triggers(rt)
    assert len(rt.submitted) == 2


def test_startup_does_nothing_without_apps_or_from_the_pre_swap_venv(runner_rt, monkeypatch):
    segment.start_triggers(runner_rt)
    assert [k for k, *_ in runner_rt.submitted] == [segment.KIND]
    runner_rt.submitted.clear()
    monkeypatch.setattr(segment, "pre_swap_venv", lambda: True)
    segment.start_triggers(runner_rt)
    assert runner_rt.submitted == []
    with runner_rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0")
    monkeypatch.setattr(segment, "pre_swap_venv", lambda: False)
    segment.start_triggers(runner_rt)
    assert runner_rt.submitted == []


def test_the_schedule_retries_pending_running_and_partial_but_not_done(runner_rt):
    segment.retry_tick(runner_rt)  # pending + apps: the first boot after the update retries
    assert [k for k, *_ in runner_rt.submitted] == [segment.KIND]
    runner_rt.submitted.clear()
    stack_net.set_phase(runner_rt.db, "done")
    segment.retry_tick(runner_rt)
    assert runner_rt.submitted == []
    for phase in ("running", "partial"):
        stack_net.set_phase(runner_rt.db, phase)
        segment.retry_tick(runner_rt)
    assert len(runner_rt.submitted) == 2


def test_the_schedule_waits_for_a_self_update_in_progress_to_become_terminal(runner_rt, monkeypatch):
    """B2: the first boot after an update refuses while the plan is not terminal; the next tick retries it."""
    monkeypatch.setattr(segment.selfupdate, "in_progress", lambda paths: True)
    segment.retry_tick(runner_rt)
    assert runner_rt.submitted == []
    monkeypatch.setattr(segment.selfupdate, "in_progress", lambda paths: False)
    segment.retry_tick(runner_rt)
    assert [k for k, *_ in runner_rt.submitted] == [segment.KIND]


def test_no_resubmit_while_a_segment_job_is_queued_or_running(runner_rt):
    conn = runner_rt.db.connection()
    conn.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, log_path)"
                 " VALUES ('net.segment',NULL,'queued','2026-12-01T03:00:00Z','system','x.log')")  # fmt: skip
    conn.commit()
    segment.retry_tick(runner_rt)
    assert runner_rt.submitted == []


def test_no_resubmit_when_the_refusal_is_permanent(runner_rt):
    runner_rt.settings = SimpleNamespace(network=SimpleNamespace(v6_mode="routed", name=CORE))
    segment.retry_tick(runner_rt)  # doctor reports it; the schedule does not spin
    assert runner_rt.submitted == []


def test_a_job_conflict_on_submit_is_swallowed(runner_rt):
    def conflict(*a, **kw):
        raise JobConflict("busy")

    runner_rt.runner.submit = conflict
    segment.start_triggers(runner_rt)


def test_a_fresh_host_gets_its_networks_and_is_done(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch, only=())
    segment.fresh_install(rt)
    assert stack_net.phase(rt.db) == "done" and stack_net.rows(rt.db.connection())
    assert rt.docker.network_inspect("cs-arr") is not None


def test_fresh_install_leaves_a_host_with_apps_alone(srt):
    segment.fresh_install(srt)
    assert stack_net.phase(srt.db) == "pending" and stack_net.rows(srt.db.connection()) == []


def test_the_pre_swap_check_reads_the_current_link(tmp_path, monkeypatch):
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path))
    assert segment.pre_swap_venv() is False  # no install: nothing to compare


def test_the_lock_list_is_network_then_every_installed_app(srt):
    assert segment._locks({}, srt) == ["network", "app:loki", "app:plex", "app:radarr", "app:sonarr", "app:vpn"]


# -- the section 5 addendum: the moving override reaches the hook context -----------------------------------------


@pytest.fixture
def hrt(life, tmp_path, monkeypatch, bad):
    """One app whose ``configure`` stage is observed through the real hook context (``hookctx.build_context``)."""
    rt = build(life, tmp_path, monkeypatch, only=("demo",))
    install(rt, "demo")
    built: list[dict] = []  # the template context ``build_context`` hands the hook's file templates
    real = hookctx.template_context
    monkeypatch.setattr(hookctx, "template_context", lambda *a, **kw: built.append(c := real(*a, **kw)) or c)

    def spy(jctx, app_id, phase, *a, mode="install", **kw):
        if phase == "configure":
            built.clear()
            ctx = hookctx.build_context(jctx, app_id, mode=mode)
            files = built[-1]["network"]["trusted_subnets"]
            jctx.log("subnets=" + ",".join(ctx.settings.subnets))
            jctx.log("files=" + ",".join(files))
            RAW[:] = [tuple(ctx.settings.subnets), tuple(files)]
        return OK

    monkeypatch.setattr(redeploy, "run_phase", spy)
    return rt


RAW: list = []  # the unmasked (hook subnets, file-template subnets) of the last configure run


def hook_subnets(ctx):
    return [line for line in ctx.lines if "subnets=" in line]


def test_override_is_visible_to_app_network_and_cleared_after(srt):
    m = srt.registry.get("sonarr")
    assert stack_net.app_network(srt.db, m) is None
    with stack_net.moving("sonarr", "cs-arr"):
        assert stack_net.app_network(srt.db, m) is None  # no stack row yet: core, never invented
        stack_net.allocate_all(srt)
        assert stack_net.app_network(srt.db, m) == "cs-arr"
        assert stack_net.app_network(srt.db, srt.registry.get("plex")) is None  # only the moving app
    assert stack_net.app_network(srt.db, m) is None
    assert stack_net.app_state(srt.db, "sonarr") is None  # the override never wrote the ledger


def test_a_moving_app_configure_hook_sees_stack_then_core_subnets(hrt):
    ctx = Ctx(hrt)
    run_job(ctx, {})
    # the job masks addresses in its log, so the count is what proves the hook saw both layouts: stack v4+v6 then core
    # v4+v6, each network split around its gateway
    assert sum(line.startswith("subnets=") and line.count("<addr>") > 4 for line in hook_subnets(ctx)) == 1
    assert status(hrt, "demo") == "segmented"


def test_a_moving_app_file_templates_trust_the_same_subnets_as_its_hooks(hrt):
    ctx = Ctx(hrt)
    run_job(ctx, {})
    lines = [line for line in ctx.lines if "files=" in line]
    assert any(line.startswith("files=") and line.count("<addr>") > 4 for line in lines)
    row = stack_net.get(hrt.db, "arr")  # demo is an arr app: its own stack subnets come first, then core's
    core = hrt.settings.network
    hook, files = RAW
    assert hook == files  # the hook's settings and the file templates agree, in order, with no duplicates
    nets = [ipaddress.ip_network(c) for c in hook]  # every address of the own stack net, then of core, minus gateways
    own = ipaddress.ip_network(row["v4_subnet"])
    own_last = max(i for i, n in enumerate(nets) if n.version == 4 and n.subnet_of(own))
    assert own_last < min(i for i, n in enumerate(nets) if n.version == 4 and not n.subnet_of(own))
    for gateway in (row["v4_gateway"], row["v6_gateway"], core.v4_gateway, core.v6_gateway):
        assert not any(ipaddress.ip_address(str(gateway)) in n for n in nets)
    for subnet in (row["v4_subnet"], row["v6_subnet"], str(core.v4_subnet), str(core.v6_subnet)):
        net = ipaddress.ip_network(subnet)
        covered = net.address_exclude(ipaddress.ip_network(f"{net[1]}/{net.max_prefixlen}"))
        same = [n for n in nets if n.version == net.version]
        assert all(any(piece.subnet_of(n) for n in same) for piece in covered), subnet


def test_after_a_rollback_the_hook_sees_core_only_and_the_ledger_never_said_segmented(hrt, bad, monkeypatch):
    seen = []
    real = segment._set

    def spy(db, app_id, stack, network, st, **kw):
        seen.append(st)
        return real(db, app_id, stack, network, st, **kw)

    monkeypatch.setattr(segment, "_set", spy)
    bad.add("demo")
    ctx = Ctx(hrt)
    run_job(ctx, {})
    lines = hook_subnets(ctx)
    core_only = lines[-1].count("<addr>")
    assert re.fullmatch("subnets=" + ",".join(["<addr>"] * core_only), lines[-1])
    # a core /24 (8) and /64 (64), split around their gateways; a core net without v6 keeps 8
    assert core_only in (8, 72), core_only  # the rollback's re-run is core only
    assert "segmented" not in seen and seen[-1] == "rolled_back"
    assert status(hrt, "demo") == "rolled_back"


# -- the manifest-declared extra health check ---------------------------------------------------------------------


def test_stalwart_declares_the_proxy_roundtrip_check_in_its_manifest():
    from stackhull.apps.registry import Registry
    from pathlib import Path

    m = Registry.load(Path(segment.__file__).parents[1] / "apps").get("stalwart")
    assert [(e.check, e.entrypoint) for e in m.health.extra] == [("proxy_roundtrip", "imaps")]
    assert "proxy_roundtrip" in health.EXTRA_CHECKS


def test_probe_once_never_runs_the_manifest_extra_check(life, tmp_path, monkeypatch, bad):
    """B1: the shared gate (install/update/restart/notify/links) must never run ``health.extra``; only run_extra does."""
    rt = build(life, tmp_path, monkeypatch, only=("demo",), extra=True, docker_probe=True)
    install(rt, "demo")
    rt.docker.set_health("cs-demo", "healthy")
    seen: list[str] = []

    def check(rt_, app, spec):
        seen.append(app.id)
        return health.ProbeResult(True, "ok", "cs-demo")

    monkeypatch.setattr(health, "EXTRA_CHECKS", {"proxy_roundtrip": check})
    m = rt.registry.get("demo")
    assert health.probe_once(m, rt).ok and seen == []  # the real probe passed and never touched the extra
    assert health.run_extra(m, rt).ok and seen == ["demo"]  # the segment gate's own entry point runs it


def test_the_extra_check_runs_after_the_configure_hook_during_the_move(life, tmp_path, monkeypatch, bad):
    """B1: Stalwart's proxy.trusted-networks is written by configure; the round trip is only valid after it."""
    rt = build(life, tmp_path, monkeypatch, only=("demo",), extra=True)
    install(rt, "demo")
    events: list[str] = []

    def phase(jctx, app_id, name, *a, mode="install", **kw):
        if name == "configure":
            events.append("configure")
        return OK

    def check(rt_, app, spec):
        events.append("extra")
        return health.ProbeResult(True, "ok", "cs-demo")

    monkeypatch.setattr(redeploy, "run_phase", phase)
    monkeypatch.setattr(health, "EXTRA_CHECKS", {"proxy_roundtrip": check})
    run_job(Ctx(rt), {})
    assert events == ["configure", "extra"] and status(rt, "demo") == "segmented"


def test_a_stopped_app_is_created_before_its_row_says_segmented(life, tmp_path, monkeypatch, bad):
    """S3: ``start_app`` only runs ``compose start``, so the create must land on the stack net before the row flips."""
    rt = build(life, tmp_path, monkeypatch, only=("plex",))
    install(rt, "plex")
    records.set_desired_state(rt.db, "plex", "stopped")
    events: list[str] = []
    real_set, real_create = segment._set, rt.docker.compose_create

    def spy_set(db, app_id, stack, network, st, **kw):
        events.append(f"set:{st}")
        return real_set(db, app_id, stack, network, st, **kw)

    def spy_create(project, stack_dir, **kw):
        events.append(f"create:{project}")
        return real_create(project, stack_dir, **kw)

    monkeypatch.setattr(segment, "_set", spy_set)
    monkeypatch.setattr(rt.docker, "compose_create", spy_create)
    run_job(Ctx(rt), {})
    assert events.index("create:cs-plex") < events.index("set:segmented")
    assert nets(rt, "plex") == {"cs-media"}


def test_a_failure_after_the_redeploy_returns_restores_rows_and_the_deployment(srt, monkeypatch):
    """S6: the redeploy succeeded and activated a new deployment; the later step's failure undoes both."""
    before = records.active_deployment(srt.db, "sonarr").id

    def boom(rt, m):
        raise RuntimeError("the peer join failed")

    monkeypatch.setattr(stack_net, "reapply", boom)
    run_job(Ctx(srt), {})
    assert status(srt, "sonarr") == "rolled_back"
    assert records.active_deployment(srt.db, "sonarr").id == before
    assert nets(srt, "sonarr") == {CORE}


def test_the_shared_tunnel_is_rendered_with_a_moved_members_stack_net(srt, monkeypatch):
    """S7: a VPN member's reach after the move comes from the tunnel's re-render over its stack net."""
    calls = []

    def reconcile(ctx, app_id, **kw):
        m = ctx.runtime.registry.get("sonarr")
        calls.append((app_id, stack_net.vpn_nets(ctx.runtime, m), status(ctx.runtime, "sonarr")))
        return None

    monkeypatch.setattr(shared_vpn, "reconcile", reconcile)
    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: [])
    run_job(Ctx(srt), {})
    assert [c for c in calls if c[0] is None] == [(None, ("cs-arr",), "segmented")]  # the tunnel's final render


def test_a_vpn_member_unhealthy_after_the_tunnel_render_makes_it_partial(srt, monkeypatch):
    """S9: a post-tunnel gate failure is not ``done``, even though the app's own move was fine."""
    monkeypatch.setattr(redeploy, "health_gate", lambda *a, **kw: None)
    monkeypatch.setattr(shared_vpn, "reconcile", lambda *a, **kw: None)
    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: ["radarr"])

    def gate(ctx, m, **kw):
        if m.id == "radarr":
            raise LifecycleError("radarr is unhealthy after the tunnel")

    monkeypatch.setattr(health, "health_gate", gate)
    run_job(Ctx(srt), {})
    assert status(srt, "radarr") == "segmented"  # its move passed
    assert stack_net.phase(srt.db) == "partial"
    row = activity.list_recent(srt.db, action=segment.PARTIAL_ACTION)[0]
    assert row.detail["tunnel_unhealthy"] == ["radarr"]


def test_docker_errors_are_masked_before_a_log_row_or_the_cli(srt):
    """NIT: a Docker error naming subnets never reaches a log line, a row or ``cs net segment`` output verbatim."""
    assert segment._mask("network 10.89.1.0/24 overlaps 10.89.2.0/24") == "network <addr> overlaps <addr>"
    assert segment._mask("fd00:1::/80 is taken") == "<addr> is taken"
    assert segment._mask("2001:db8::1 and 1:2:3:4") == "<addr> and <addr>"


def test_masking_leaves_times_and_normal_colons_alone(srt):
    """NIT: a clock (``12:30:45``, two colons) is not an IPv6 address and must stay readable."""
    assert segment._mask("failed at 12:30:45, retried at 23:59:59") == "failed at 12:30:45, retried at 23:59:59"
    assert segment._mask("std::vector") == "std::vector"


def test_streamed_compose_output_is_masked_too(life, tmp_path, monkeypatch, bad):
    """NIT: compose streams through ctx.log; the job wraps the context so that path cannot bypass _mask."""
    rt = build(life, tmp_path, monkeypatch, only=("sonarr",))
    install(rt, "sonarr")
    real = rt.docker.compose_up

    def up(project, stack_dir, **kw):
        if (on_line := kw.get("on_line")) is not None:
            on_line("network 10.89.1.0/24 overlaps 10.89.2.0/24")
        return real(project, stack_dir, **kw)

    monkeypatch.setattr(rt.docker, "compose_up", up)
    ctx = Ctx(rt)
    run_job(ctx, {})
    assert "<addr>" in ctx.text and "10.89.1.0/24" not in ctx.text


def test_the_edge_step_restores_its_snapshot_when_the_redeploy_fails(life, tmp_path, monkeypatch, bad):
    """NIT: the edge's failure path puts its snapshot back and brings it up again before the job ends partial."""
    rt = build(life, tmp_path, monkeypatch, only=("traefik",))
    install(rt, "traefik")
    before = len([c for c in rt.docker.calls if c.method == "compose_up" and c.args["project"] == "cs-traefik"])

    def boom(*a, **kw):
        raise RuntimeError("the edge would not start")

    monkeypatch.setattr(redeploy, "redeploy_app", boom)
    ctx = Ctx(rt)
    with pytest.raises(RuntimeError):
        segment._edge_step(ctx)
    ups = [c for c in rt.docker.calls if c.method == "compose_up" and c.args["project"] == "cs-traefik"]
    assert len(ups) == before + 1 and "putting it back" in ctx.text
    assert rt.docker.inspect_container("cs-traefik")["State"]["Running"] is True


def test_cleanup_leftovers_removes_attempt_copies_and_half_swapped_stacks(srt):
    """NIT: a crash can leave the per-attempt dir and a ``.cs-netseg-*`` stack dir; the next run clears both."""
    (srt.paths.root / segment.SNAP_ATTEMPT / "sonarr").mkdir(parents=True)
    (srt.paths.stacks / ".cs-netseg-sonarr-1").mkdir()
    segment._cleanup_leftovers(srt)
    assert not (srt.paths.root / segment.SNAP_ATTEMPT).exists()
    assert not (srt.paths.stacks / ".cs-netseg-sonarr-1").exists()
    assert (srt.paths.stacks / "sonarr").is_dir()  # a real stack dir is never touched


def test_bring_back_keeps_going_when_one_member_fails(srt, monkeypatch):
    """NIT: every stopped member gets its chance; one failure is a warning, not the end of the recovery."""
    seen: list[str] = []

    def reup(ctx, app_id):
        seen.append(app_id)
        if app_id == "loki":
            raise RuntimeError("still broken")

    monkeypatch.setattr(segment, "_force_reup", reup)
    ctx = Ctx(srt)
    segment._bring_back(ctx, ["loki", "sonarr"])
    assert seen == ["loki", "sonarr"] and "could not be brought back" in ctx.text


# -- the API trigger: the phase is only reset for a call that can run ---------------------------------------------


def test_the_api_defaults_retry_off_and_records_its_own_source(runner_rt):
    """NIT: the API used to default ``retry`` on (the CLI defaults off) and record ``source: cli``."""
    from stackhull.api.routers import network as network_api

    resp = SimpleNamespace(headers={})
    network_api.start_segment(runner_rt, resp)
    assert runner_rt.submitted[-1][1] == {"retry": False, "source": "api"}
    network_api.start_segment(runner_rt, resp, network_api.SegmentIn())
    assert runner_rt.submitted[-1][1] == {"retry": False, "source": "api"}
    network_api.start_segment(runner_rt, resp, network_api.SegmentIn(retry=True))
    assert runner_rt.submitted[-1][1] == {"retry": True, "source": "api"}


def test_the_api_checks_the_conflict_before_resetting_a_reverted_phase(runner_rt):
    from stackhull.api.errors import ApiError
    from stackhull.api.routers import network as network_api

    stack_net.set_phase(runner_rt.db, "reverted")
    conn = runner_rt.db.connection()
    conn.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, log_path)"
                 " VALUES ('net.segment',NULL,'running','2026-12-01T03:00:00Z','system','x.log')")  # fmt: skip
    conn.commit()
    with pytest.raises(ApiError):
        network_api.start_segment(runner_rt, SimpleNamespace())
    assert stack_net.phase(runner_rt.db) == "reverted"  # nothing changed


def test_the_api_refuses_from_the_pre_swap_venv_before_resetting_the_phase(runner_rt, monkeypatch):
    from stackhull.api.errors import ApiError
    from stackhull.api.routers import network as network_api

    stack_net.set_phase(runner_rt.db, "reverted")
    monkeypatch.setattr(segment, "pre_swap_venv", lambda: True)
    with pytest.raises(ApiError):
        network_api.start_segment(runner_rt, SimpleNamespace())
    assert stack_net.phase(runner_rt.db) == "reverted" and runner_rt.submitted == []


def core_target_runtime(life, tmp_path, monkeypatch, apps):
    """Build a runtime from raw ``(id, group, port, extra)`` manifests (an app may carry ``extra_hosts``)."""
    (tmp_path / "apps").mkdir(exist_ok=True)
    for app_id, group, port, extra in apps:
        d = tmp_path / "apps" / app_id
        d.mkdir(parents=True, exist_ok=True)
        image, tag = (("docker.io/library/traefik", "v3.7.19") if app_id == "traefik"
                      else (f"example.com/{app_id}", "1"))  # fmt: skip
        health = f"{{ http: {{ container: main, port: {port}, path: / }}, timeout: 3 }}"
        (d / "app.yml").write_text(APP.format(id=app_id, group=group, port=port, extra=extra, health=health,
                                              image=image, tag=tag), encoding="utf-8")  # fmt: skip
    monkeypatch.setattr(link_net, "_held", lambda: ("network",))
    monkeypatch.setattr(shared_vpn, "_held", lambda: ("network", shared_vpn.LOCK))
    monkeypatch.setattr(selfupdate, "migration_running", lambda root=None: False)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: OK)
    return life.build()


def test_drop_core_keeps_a_compose_declared_core_join(life, tmp_path, monkeypatch):
    """WP-295: a container that joins core for an ``extra_hosts`` target on core keeps it; only a bridge is dropped."""
    rt = core_target_runtime(life, tmp_path, monkeypatch, [
        ("traefik", "builtin", 80, ""),
        ("web", "media", 8080, "    extra_hosts: [{ name: edge, target: traefik }]\n"),
        ("plain", "media", 8081, ""),
    ])
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt)
    stack_net.set_app_state(rt.db, "web", "media", "cs-media", "segmented")  # web is on its stack net; traefik on core
    assert stack_net.extra_nets_by_container(rt, rt.registry.get("web")) == {"main": (CORE,)}
    rt.docker.add_container("cs-web", networks=[CORE, "cs-media"])
    rt.docker.add_container("cs-plain", networks=[CORE, "cs-media"])
    ctx = Ctx(rt)
    assert segment._drop_core(ctx, "web") == []
    assert nets(rt, "web") == {CORE, "cs-media"}  # the declared join is not a leftover
    assert segment._drop_core(ctx, "plain") == []
    assert nets(rt, "plain") == {"cs-media"}  # a genuine temporary bridge is still dropped


# -- WP-306: the core bridge is live only; the stack file always describes the final layout ------------------------


def compose_nets(rt, app_id):
    """Return ``(top-level networks, the main service's networks)`` from an app's rendered compose file."""
    import yaml

    d = yaml.safe_load((rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8"))
    return d.get("networks") or {}, d["services"][app_id]["networks"]


def names_core(rt, app_id):
    top, svc = compose_nets(rt, app_id)
    return CORE in top or CORE in svc


def core_connects(rt, container):
    return [c.args for c in rt.docker.calls
            if c.method == "network_connect" and c.args["network"] == CORE and c.args["container"] == container]


def aliases_on(rt, app_id, network):
    return rt.docker.inspect_container(f"cs-{app_id}")["NetworkSettings"]["Networks"][network]["Aliases"]


def start_migration(rt):
    """What ``_run`` does before the per-app walk, so a test can call ``_move`` one app at a time."""
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt)
    stack_net.set_phase(rt.db, "running")


def test_during_the_move_the_bridge_is_live_and_the_file_never_names_core(srt, monkeypatch):
    """Right before the finish every moved app is on core live (home aliases, below the home route), not in its file."""
    seen: dict[str, object] = {}
    real = segment._finish

    def spy(ctx, outcome, tunnel_bad=None):
        seen.update({a: nets(srt, a) for a in ("sonarr", "radarr", "plex", "loki")})
        seen["files"] = {a: names_core(srt, a) for a in ("sonarr", "radarr", "plex", "loki")}
        seen["pending"] = drift.check_apps_pending_redeploy(srt)
        return real(ctx, outcome, tunnel_bad)

    monkeypatch.setattr(segment, "_finish", spy)
    run_job(Ctx(srt), {})
    assert seen["sonarr"] == seen["radarr"] == {"cs-arr", CORE} and seen["plex"] == {"cs-media", CORE}
    assert seen["loki"] == {"cs-observe"}  # off the core network by design: no bridge
    assert seen["files"] == dict.fromkeys(("sonarr", "radarr", "plex", "loki"), False)
    assert seen["pending"] is None  # the move's deployment already is the plain render
    for app_id in ("sonarr", "radarr", "plex"):
        (call,) = core_connects(srt, f"cs-{app_id}")
        assert call["gw_priority"] == stack_net.JOIN_GW_PRIORITY  # core never takes the default route (WP-303)
        assert call["aliases"] == [app_id]  # the aliases it has on its home stack net
    assert not core_connects(srt, "cs-loki")


def test_the_bridge_reuses_the_home_aliases_service_name_first_without_the_short_id():
    info = {"Id": "0123456789abcdef"}
    endpoint = {"Aliases": ["cs-sonarr", "sonarr", "0123456789ab", "sonarr-v1"]}
    assert segment._home_aliases(info, endpoint, "sonarr") == ["sonarr", "cs-sonarr", "sonarr-v1"]
    assert segment._home_aliases(info, {}, "sonarr-exporter") == ["sonarr-exporter"]


def test_a_moved_app_keeps_its_live_bridge_aliases_on_core(srt):
    start_migration(srt)
    with hold(srt, "network", "app:sonarr"):
        assert segment._move(Ctx(srt), "sonarr") == "segmented"
    assert nets(srt, "sonarr") == {"cs-arr", CORE}
    assert aliases_on(srt, "sonarr", CORE) == aliases_on(srt, "sonarr", "cs-arr")
    assert not names_core(srt, "sonarr")


def test_a_done_run_leaves_no_core_in_any_file_or_live_and_nothing_pending_or_drifted(srt):
    run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "done"
    for app_id, net in (("sonarr", "cs-arr"), ("radarr", "cs-arr"), ("plex", "cs-media"), ("loki", "cs-observe")):
        assert not names_core(srt, app_id) and net in compose_nets(srt, app_id)[1]
        assert nets(srt, app_id) == {net}  # the live bridge is gone too
    assert drift.check_apps_pending_redeploy(srt) is None  # doctor apps.pending_redeploy
    report = drift.check_drift(srt)  # what the nightly job records for doctor apps.drift
    assert report.drift == {} and report.skipped == []


def test_a_partial_run_keeps_the_live_bridge_through_a_reconcile_and_the_files_stay_plain(srt, bad):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "partial" and status(srt, "radarr") == "rolled_back"
    stack_net._job(Ctx(srt), {})  # the scheduled net.stack_reconcile during the partial phase
    assert nets(srt, "sonarr") == {"cs-arr", CORE} and nets(srt, "plex") == {"cs-media", CORE}
    assert not names_core(srt, "sonarr") and not names_core(srt, "plex")
    assert names_core(srt, "radarr")  # put back on its pre-migration file, on core
    assert drift.check_apps_pending_redeploy(srt) is None


@pytest.mark.parametrize("how", ["raises", "silent"])
def test_a_core_bridge_failure_rolls_the_move_back(srt, monkeypatch, how):
    real = srt.docker.network_connect

    def connect(network, container, **kw):
        if network == CORE and container == "cs-sonarr":
            if how == "raises":
                raise RuntimeError("endpoint create failed")
            return None  # Docker answered and nothing joined: the check after the connect catches it
        return real(network, container, **kw)

    before = records.active_deployment(srt.db, "sonarr")
    monkeypatch.setattr(srt.docker, "network_connect", connect)
    ctx = Ctx(srt)
    run_job(ctx, {})
    assert status(srt, "sonarr") == "rolled_back" and stack_net.phase(srt.db) == "partial"
    assert "cs-sonarr could not be joined to the core network" in ctx.text
    assert nets(srt, "sonarr") == {CORE} and names_core(srt, "sonarr")  # back on its snapshot
    assert records.active_deployment(srt.db, "sonarr").id == before.id  # the move's deployment was undone
    assert status(srt, "radarr") == "segmented"  # the job went on with the next app


def test_an_operator_declared_core_join_stays_in_the_file_and_live_after_the_finish(life, tmp_path, monkeypatch, bad):
    """WP-295: an ``extra_hosts`` target on core is a compose join, so the bridge skips it and the finish keeps it."""
    rt = core_target_runtime(life, tmp_path, monkeypatch, [
        ("traefik", "builtin", 80, ""),
        ("web", "media", 8080, "    extra_hosts: [{ name: edge, target: traefik }]\n"),
    ])
    records.upsert_app(rt.db, "traefik", options={"network": {"static_v4": "auto"}}, exposure="internal",
                       auth_mode="none")  # fmt: skip - the target needs a static address on its home (core)
    records.mark_installed(rt.db, "traefik", 1)
    records.set_desired_state(rt.db, "traefik", "running")
    with hold(rt, "network", "app:traefik"):
        redeploy_app(StubCtx(rt), "traefik")
    install(rt, "web")
    run_job(Ctx(rt), {})
    assert stack_net.phase(rt.db) == "done" and status(rt, "web") == "segmented"
    assert CORE in compose_nets(rt, "web")[1] and "cs-media" in compose_nets(rt, "web")[1]
    assert nets(rt, "web") == {CORE, "cs-media"}
    assert not core_connects(rt, "cs-web")  # compose joined it; no live bridge was ever added
    assert drift.check_apps_pending_redeploy(rt) is None


def test_a_stopped_app_gets_the_live_bridge_on_its_created_container(life, tmp_path, monkeypatch, bad):
    rt = build(life, tmp_path, monkeypatch, only=("sonarr", "plex"))
    install(rt, "sonarr", "plex")
    records.set_desired_state(rt.db, "plex", "stopped")
    rt.docker.containers["cs-plex"].status = "exited"  # what ``cs stop`` leaves: a created, not running, container
    start_migration(rt)
    with hold(rt, "network", "app:plex"):  # the segment job holds both around a move (WP-321)
        assert segment._move(Ctx(rt), "plex") == segment.STOPPED
    c = rt.docker.inspect_container("cs-plex")
    assert c["State"]["Running"] is False and nets(rt, "plex") == {"cs-media", CORE}
    (call,) = core_connects(rt, "cs-plex")
    assert call["gw_priority"] == stack_net.JOIN_GW_PRIORITY and call["aliases"] == ["plex"]
    assert not names_core(rt, "plex")


# -- WP-308: the bridge survives a recreate, a resume and comes before the health gate ----------------------------


def recreate(rt, app_id):
    """A recreate of an installed app (what a redeploy, a rotate or an update does): a new container, live joins lost."""
    with hold(rt, "network", f"app:{app_id}"):
        redeploy_app(StubCtx(rt), app_id, force_recreate=True)


def drop_bridge(rt, app_id):
    """What a cancel between the up and the bridge, or a plain recreate outside Stackhull, leaves: the app off core."""
    rt.docker.network_disconnect(CORE, f"cs-{app_id}", force=True)
    assert CORE not in nets(rt, app_id)


def gate_on(monkeypatch, gate):
    monkeypatch.setattr(redeploy, "health_gate", gate)
    monkeypatch.setattr(health, "health_gate", gate)


@pytest.mark.parametrize("phase", ["partial", "running"])
def test_a_recreate_of_a_moved_app_before_done_puts_the_core_bridge_back(srt, bad, phase):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "partial" and status(srt, "sonarr") == "segmented"
    stack_net.set_phase(srt.db, phase)  # "running": a recreate while the job itself is mid-walk
    before = len(core_connects(srt, "cs-sonarr"))
    recreate(srt, "sonarr")
    assert nets(srt, "sonarr") == {"cs-arr", CORE}  # the recreate dropped the live join; the post-up reapply re-adds it
    assert len(core_connects(srt, "cs-sonarr")) == before + 1
    call = core_connects(srt, "cs-sonarr")[-1]
    assert call["gw_priority"] == stack_net.JOIN_GW_PRIORITY and call["aliases"] == ["sonarr"]
    assert aliases_on(srt, "sonarr", CORE) == aliases_on(srt, "sonarr", "cs-arr")
    assert not names_core(srt, "sonarr") and drift.check_apps_pending_redeploy(srt) is None  # still live only
    before = len(core_connects(srt, "cs-radarr"))
    bad.clear()
    recreate(srt, "radarr")  # rolled back: on its legacy file, core is its home; nothing is bridged
    assert nets(srt, "radarr") == {CORE} and len(core_connects(srt, "cs-radarr")) == before


def test_once_done_a_recreate_or_a_reconcile_never_adds_core_back(srt):
    run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "done"
    before = len(core_connects(srt, "cs-sonarr"))
    recreate(srt, "sonarr")
    stack_net._job(Ctx(srt), {})
    assert stack_net.rebridge(srt, srt.registry.get("sonarr")) == []
    assert nets(srt, "sonarr") == {"cs-arr"} and len(core_connects(srt, "cs-sonarr")) == before


def test_the_reconcile_re_bridges_a_moved_app_that_lost_its_bridge(srt, bad):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    drop_bridge(srt, "sonarr")
    stack_net._job(Ctx(srt), {})  # startup and the 15-minute schedule submit this job
    assert nets(srt, "sonarr") == {"cs-arr", CORE}
    assert aliases_on(srt, "sonarr", CORE) == aliases_on(srt, "sonarr", "cs-arr")
    assert nets(srt, "radarr") == {CORE}  # rolled back: never bridged a second time


def test_a_cancel_between_the_up_and_the_bridge_is_bridged_by_the_reconcile_and_the_resume(srt, monkeypatch):
    """The app is up on its stack net with its row still ``pending``: both repair paths bridge it before the walk."""
    start_migration(srt)
    stack_net.set_app_state(srt.db, "sonarr", "arr", "cs-arr", "pending", attempt=True)
    stack_net.set_phase(srt.db, "pending")  # the up without the bridge, as a cancel right after it leaves it
    with hold(srt, "network", "app:sonarr"):
        redeploy_app(StubCtx(srt), "sonarr", network_override="cs-arr")
    stack_net.set_phase(srt.db, "partial")  # what ``_partial`` records for the cancelled run
    assert nets(srt, "sonarr") == {"cs-arr"}
    stack_net._job(Ctx(srt), {})
    assert nets(srt, "sonarr") == {"cs-arr", CORE}
    drop_bridge(srt, "sonarr")
    seen = {}
    real = segment._walk

    def spy(ctx):
        seen["sonarr"] = nets(srt, "sonarr")
        return real(ctx)

    monkeypatch.setattr(segment, "_walk", spy)
    ctx = Ctx(srt)
    run_job(ctx, {})  # the resume
    assert seen["sonarr"] == {"cs-arr", CORE}  # bridged again before any app moved
    assert f"bridged to {CORE} again" in ctx.text
    assert stack_net.phase(srt.db) == "done" and nets(srt, "sonarr") == {"cs-arr"}


def test_the_resume_re_bridges_every_segmented_app_before_the_walk(srt, bad, monkeypatch):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    drop_bridge(srt, "sonarr")
    drop_bridge(srt, "plex")
    seen = {}

    def gate(ctx, m, **kw):  # radarr still fails: the others' bridges must be there while it is tried again
        if m.id == "radarr":
            seen.update(sonarr=nets(srt, "sonarr"), plex=nets(srt, "plex"))
            raise LifecycleError("radarr is unhealthy")

    gate_on(monkeypatch, gate)
    run_job(Ctx(srt), {})
    assert seen == {"sonarr": {"cs-arr", CORE}, "plex": {"cs-media", CORE}}
    assert stack_net.phase(srt.db) == "partial" and nets(srt, "sonarr") == {"cs-arr", CORE}


def test_the_bridge_is_live_before_the_health_gate(srt, monkeypatch):
    """An app whose health depends on a legacy peer is gated while it already is on core."""
    at_gate = {}

    def gate(ctx, m, **kw):
        if stack_net.phase(srt.db) == "running":
            at_gate.setdefault(m.id, nets(srt, m.id))

    gate_on(monkeypatch, gate)
    run_job(Ctx(srt), {})
    assert at_gate["sonarr"] == at_gate["radarr"] == {"cs-arr", CORE} and at_gate["plex"] == {"cs-media", CORE}
    assert at_gate["loki"] == {"cs-observe"}  # off core by design: no bridge
    for app_id in ("sonarr", "radarr", "plex"):
        (call,) = core_connects(srt, f"cs-{app_id}")  # one join: the verified step found it already bridged
        assert call["aliases"] == [app_id] and call["gw_priority"] == stack_net.JOIN_GW_PRIORITY
    assert stack_net.phase(srt.db) == "done" and nets(srt, "sonarr") == {"cs-arr"}


def test_a_gate_failure_after_the_early_bridge_rolls_back_to_exactly_the_legacy_layout(srt, monkeypatch):
    at_gate = {}
    before = records.active_deployment(srt.db, "radarr")

    def gate(ctx, m, **kw):
        if m.id == "radarr" and stack_net.phase(srt.db) == "running":
            at_gate["radarr"] = nets(srt, "radarr")
            raise LifecycleError("radarr is unhealthy")

    gate_on(monkeypatch, gate)
    run_job(Ctx(srt), {})
    assert at_gate["radarr"] == {"cs-arr", CORE}  # bridged before its gate ...
    assert status(srt, "radarr") == "rolled_back" and stack_net.phase(srt.db) == "partial"
    assert nets(srt, "radarr") == {CORE} and names_core(srt, "radarr")  # ... and put back on exactly the legacy layout
    assert records.active_deployment(srt.db, "radarr").id == before.id
    stack_net._job(Ctx(srt), {})  # a reconcile adds nothing to the rolled-back app
    assert nets(srt, "radarr") == {CORE}


def test_bridge_home_only_while_running_or_partial_and_only_for_an_app_the_job_took(srt):
    start_migration(srt)
    sonarr = srt.registry.get("sonarr")
    assert stack_net.bridge_home(srt.db, sonarr) is None  # no row yet: still on core, nothing to bridge
    assert stack_net.rebridge(srt, sonarr) == []
    stack_net.set_app_state(srt.db, "sonarr", "arr", "", "failed", error="no row")
    assert stack_net.bridge_home(srt.db, sonarr) is None  # a failure that never left core
    stack_net.set_app_state(srt.db, "sonarr", "arr", "cs-arr", "segmented")
    assert stack_net.bridge_home(srt.db, sonarr) == "cs-arr"
    assert stack_net.rebridge(srt, sonarr) == []  # its container is still on core only: not on cs-arr, not touched
    for phase in ("pending", "done", "reverting", "reverted"):
        stack_net.set_phase(srt.db, phase)
        assert stack_net.bridge_home(srt.db, sonarr) is None
    stack_net.set_phase(srt.db, "partial")
    with stack_net.moving("plex", "cs-media"):
        assert stack_net.bridge_home(srt.db, srt.registry.get("plex")) == "cs-media"
    assert stack_net.bridge_home(srt.db, srt.registry.get("plex")) is None


def test_a_bridge_racing_the_finish_is_dropped_by_the_second_sweep(srt, monkeypatch):
    """A lock-free reapply (net_grants) that bridges between ``_drop_core`` and the ``done`` flip is swept after it."""
    real = stack_net.set_phase
    raced = []

    def flip(db, value):
        if value == "done" and not raced:
            raced.append(True)
            with monkeypatch.context() as mp:  # its legacy check ran while the last app was still pending
                mp.setattr(stack_net, "legacy_left", lambda rt: True)
                stack_net.reapply_app(srt, "sonarr")
            assert CORE in nets(srt, "sonarr")  # the race really re-bridged it after the first sweep
        real(db, value)

    monkeypatch.setattr(stack_net, "set_phase", flip)
    run_job(Ctx(srt), {})
    assert raced and stack_net.phase(srt.db) == "done"
    assert nets(srt, "sonarr") == {"cs-arr"}


def test_a_bridge_that_lands_after_the_done_flip_undoes_itself(srt, bad, monkeypatch):
    bad.add("radarr")
    run_job(Ctx(srt), {})
    drop_bridge(srt, "sonarr")
    real = stack_net.bridge_core

    def flipped_meanwhile(rt, m, home):
        done = real(rt, m, home)
        stack_net.set_phase(rt.db, "done")  # the finish flipped while the connect was in flight
        return done

    monkeypatch.setattr(stack_net, "bridge_core", flipped_meanwhile)
    assert stack_net.rebridge(srt, srt.registry.get("sonarr")) == []
    assert nets(srt, "sonarr") == {"cs-arr"}


def test_a_retry_of_a_done_host_bridges_nothing(srt):
    run_job(Ctx(srt), {})
    assert stack_net.phase(srt.db) == "done" and not stack_net.legacy_left(srt)
    before = sum(c.method == "network_connect" for c in srt.docker.calls)
    ctx = Ctx(srt)
    run_job(ctx, {"retry": True})
    assert sum(c.method == "network_connect" for c in srt.docker.calls) == before
    assert f"bridged to {CORE} again" not in ctx.text
    assert stack_net.phase(srt.db) == "done" and nets(srt, "sonarr") == {"cs-arr"}


def test_a_failed_row_whose_app_runs_on_its_stack_net_is_bridged(srt):
    """A move that failed after the up and could not be undone leaves the app on its stack net: legacy peers need core."""
    start_migration(srt)
    stack_net.set_app_state(srt.db, "sonarr", "arr", "cs-arr", "failed", error="undo failed")
    stack_net.set_phase(srt.db, "pending")  # bring it up on cs-arr only, no bridge
    with hold(srt, "network", "app:sonarr"):
        redeploy_app(StubCtx(srt), "sonarr", network_override="cs-arr")
    assert nets(srt, "sonarr") == {"cs-arr"}
    stack_net.set_phase(srt.db, "partial")
    assert stack_net.rebridge(srt, srt.registry.get("sonarr")) == ["cs-sonarr"]
    assert nets(srt, "sonarr") == {"cs-arr", CORE}
    assert aliases_on(srt, "sonarr", CORE) == aliases_on(srt, "sonarr", "cs-arr")


def test_a_failed_row_whose_app_is_still_on_core_is_left_alone(srt):
    start_migration(srt)
    stack_net.set_app_state(srt.db, "sonarr", "arr", "cs-arr", "failed", error="up failed")
    stack_net.set_phase(srt.db, "partial")
    before = len(core_connects(srt, "cs-sonarr"))
    assert stack_net.rebridge(srt, srt.registry.get("sonarr")) == []
    assert nets(srt, "sonarr") == {CORE} and len(core_connects(srt, "cs-sonarr")) == before


def test_an_edge_reconcile_follows_the_observe_recreate(srt, monkeypatch):
    """WP-326a staleness check: the ping source list names the observe subnets, so a recreate queues ``edge.reconcile``."""
    sent = []
    monkeypatch.setattr(segment.edge, "trigger_reconcile", sent.append)
    segment._job(Ctx(srt), {})
    assert sent == [srt]
    again = []
    monkeypatch.setattr(segment.edge, "trigger_reconcile", again.append)
    segment._recreate_observe(Ctx(srt))  # already equal to its row: nothing recreated, nothing queued
    assert again == []
