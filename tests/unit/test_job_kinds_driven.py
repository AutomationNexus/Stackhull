"""Job kinds run through the real runner over the fake runtime (the companion of ``test_job_kind_contract``).

Every test names the kinds it drives with ``@drives``; the contract test pins those names to its ``DRIVEN`` set.
``Driver.run`` records each kind it actually runs, and the ``world`` fixture fails a test that declared a kind it never
ran, so a declaration cannot stand in for a run. A kind whose right answer on this fake host is a refusal asserts the
refusal's text, so the body is proven to have run and to have stopped for the right reason; the rest assert
``succeeded`` and a line only the body writes. Nothing here reaches the network: registry and DNS lookups are stubbed.
"""

from __future__ import annotations

import functools
import re
import shutil
from pathlib import Path

import pytest
from _cli_helpers import build_runtime, configure
from _lifecycle_helpers import serve
from v1_fixture import build_v1

import stackhull.api.lifespan  # noqa: F401  (imports the API lifespan module, which pulls in the job-kind modules it needs)
from stackhull.apps import generation_upgrade as gu
from stackhull.apps import generations
from stackhull.apps import stalwart_exchange as sx
from stackhull.apps.generation_upgrade import Provider, Report, state
from stackhull.certs import jobs as cert_jobs
from stackhull.certs import preflight as cert_preflight
from stackhull.core import jobs
from stackhull.lifecycle import install, records, redeploy
from stackhull.migrate import jobs as migrate_jobs
from stackhull.net import forward
from stackhull.updates import check as update_check

RAN: set[str] = set()  # every kind Driver.run actually ran in this session
SHIPPED = Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps"
SECRETS = [
    {"name": "pw", "kind": "password", "harvest": "preseed", "env": "APP_PW"},
    {"name": "made", "kind": "api_key", "harvest": "readback"},
]


def drives(*kinds: str):
    """Declare the job kinds a test runs through the runner.

    The declaration is only a claim: ``Driver.run`` refuses a kind the test did not declare, and the ``world`` fixture
    fails the test when a declared kind (narrowed by the test for one parameter) was never run.
    """

    def mark(fn):
        fn.drives = set(kinds)
        return fn

    return mark


def declared() -> set[str]:
    """Every kind a test in this module declares with ``@drives``."""
    return {kind for fn in list(globals().values()) for kind in getattr(fn, "drives", ())}


class Driver:
    """A full runtime over fakes with ``web`` (an app with secrets) in the catalog, and a way to run a kind."""

    def __init__(self, rt, allowed):
        self.rt, self.allowed, self.ran = rt, set(allowed), set()

    def run(self, kind, params=None, *, actor="operator"):
        """Run ``kind`` inline through the runner, record it as run, and return ``(record, log text)``."""
        assert kind in self.allowed, f"{kind} is not declared with @drives on this test"
        rec = self.rt.runner.run_inline(kind, params or {}, actor=actor)
        self.ran.add(kind)
        RAN.add(kind)
        return rec, "\n".join(self.rt.runner.read_log(rec.id)[0])

    def ok(self, kind, params=None, *, actor="operator"):
        """Run ``kind``, require ``succeeded`` and return its log."""
        rec, text = self.run(kind, params, actor=actor)
        assert rec.status == "succeeded", f"{kind}: {rec.status} {rec.error}"
        return text

    def refused(self, kind, params, reason, *, actor="operator"):
        """Run ``kind``, require ``failed`` with ``reason`` in the error and in the log; return the log."""
        rec, text = self.run(kind, params, actor=actor)
        assert rec.status == "failed", f"{kind}: {rec.status}"
        assert reason in (rec.error or ""), rec.error
        assert reason in text
        return text


@pytest.fixture
def world(request, state_dir, tmp_path, monkeypatch):
    """Factory ``world(shipped=(), installed=True)``: a runtime with ``web`` (installed unless told not) and shipped apps."""
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: [])
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path / "install"))
    # the dry-run reads the host's own v1 install: always a synthetic one, never this machine's (built when asked)
    v1 = []

    def host_env():
        if not v1:
            v1.append(build_v1(tmp_path, extras=True))
        return v1[0].env

    monkeypatch.setattr(migrate_jobs, "make_host_env", host_env)
    opened, drivers = [], []

    def build(shipped=(), installed=True):
        srv, port = serve()
        opened.append(srv)
        root = tmp_path / "apps"
        root.mkdir(exist_ok=True)
        for app_id in shipped:
            shutil.copytree(SHIPPED / app_id, root / app_id)
        edge_yml = root / "traefik" / "app.yml"
        if edge_yml.exists():  # the fake daemon answers every probe on one local server
            edge_yml.write_text(re.sub(r"(health: \{ http: \{ container: main, port: )8082", rf"\g<1>{port}",
                                       edge_yml.read_text("utf-8")), "utf-8")  # fmt: skip
        rt = configure(build_runtime(state_dir, tmp_path, apps={"web": {"port": port, "secrets": SECRETS}}))
        opened.append(rt.db)
        rt.secrets.set("web.made", "made-by-the-app", kind="api_key", owner_app="web")
        driver = Driver(rt, getattr(request.function, "drives", set()))
        drivers.append(driver)
        if installed:
            rec = rt.runner.run_inline("app.install", {"app": "web"}, actor="operator")
            assert rec.status == "succeeded", rec.error
        return driver

    yield build
    for thing in opened:
        if hasattr(thing, "shutdown"):
            thing.shutdown()
            thing.server_close()
        else:
            thing.close()
    for driver in drivers:
        assert driver.allowed <= driver.ran, f"declared with @drives but never run: {sorted(driver.allowed - driver.ran)}"


# --- app lifecycle ---------------------------------------------------------------------------------------------

@drives("app.install")
def test_an_install_job_installs_the_app_and_records_it(world):
    d = world(installed=False)
    assert not records.get_app(d.rt.db, "web")
    log = d.ok("app.install", {"app": "web"})
    assert "-- up" in log and records.get_app(d.rt.db, "web").installed


@drives("app.stop", "app.start", "app.restart")
def test_stop_start_and_restart_jobs_move_the_container(world):
    d = world()

    def state():
        return {c.name: c.status for c in d.rt.docker.list_containers({})}["cs-web"]

    assert state() == "running"
    assert "-- stop" in d.ok("app.stop", {"app": "web"})
    assert state() != "running"
    assert "health gate passed" in d.ok("app.start", {"app": "web"})
    assert state() == "running"
    assert "health gate passed" in d.ok("app.restart", {"app": "web"})
    assert state() == "running"


@drives("app.stop", "app.start", "app.redeploy", "secret.rotate", "secret.reharvest", "app.close_ports")
@pytest.mark.parametrize("kind", ["app.stop", "app.start", "app.redeploy", "secret.rotate", "secret.reharvest",
                                  "app.close_ports"])
def test_an_app_job_of_an_app_that_is_not_installed_is_refused(world, kind):
    d = world(installed=False)
    d.allowed = {kind}
    params = {"app": "web", "secret": "pw"}
    d.refused(kind, params, "web is not installed")


@drives("app.redeploy")
def test_a_redeploy_job_with_nothing_changed_reports_no_changes(world):
    d = world()
    assert "no changes" in d.ok("app.redeploy", {"app": "web"})


@drives("secret.rotate")
def test_a_rotate_job_replaces_the_secret_and_the_app_stays_healthy(world):
    d = world()
    old = d.rt.secrets.get("web.pw").reveal()
    log = d.ok("secret.rotate", {"app": "web", "secret": "pw"})
    assert "health gate passed" in log and "-- store" in log
    assert d.rt.secrets.get("web.pw").reveal() != old


@drives("secret.rotate")
def test_a_rotate_job_of_an_unknown_secret_is_refused(world):
    d = world()
    d.refused("secret.rotate", {"app": "web", "secret": "nope"}, "web has no secret nope")


@drives("secret.reharvest")
def test_a_reharvest_job_reads_the_app_back_and_keeps_an_unchanged_value(world):
    d = world()
    assert "made is unchanged" in d.ok("secret.reharvest", {"app": "web", "secret": "made"})


@drives("app.close_ports")
def test_a_close_ports_job_of_an_app_with_no_legacy_ports_has_nothing_to_close(world):
    d = world()
    assert "publishes no legacy host ports" in d.ok("app.close_ports", {"app": "web"})


@drives("app.close_ports")
def test_a_close_ports_job_clears_the_legacy_flag_and_redeploys(world):
    d = world()
    records.set_publish_legacy(d.rt.db, "web", True)
    log = d.ok("app.close_ports", {"app": "web"})
    assert "stopped publishing its legacy host ports" in log
    assert not records.get_app(d.rt.db, "web").publish_legacy


# --- generation upgrade ----------------------------------------------------------------------------------------

@pytest.fixture
def fake_provider(monkeypatch):
    """Register a one-hop provider for ``fakeapp``; ``calls`` lists what it ran."""
    calls: list[str] = []

    def upgrade(ctx):
        calls.append("upgrade")
        db = ctx.runtime.db
        row = state.create(db, "fakeapp", 0, 1, ctx.job_id)
        generations.set_generation(db, "fakeapp", 1)
        state.update(db, row, phase="verify", state="done")

    prov = Provider(app="fakeapp", from_generation=0, to_generation=1, from_label="Fake 1", to_label="Fake 2",
                    preflight=lambda rt: Report([]), upgrade=upgrade, rollback=lambda ctx: calls.append("rollback"),
                    rollback_state=lambda rt: state.latest(rt.db, "fakeapp"), last=lambda rt: None,
                    locks=("app:fakeapp",), update_blocks="2.0.0")  # fmt: skip
    gu.providers()
    monkeypatch.setattr(gu, "_PROVIDERS", {**gu._PROVIDERS, ("fakeapp", 0): prov})
    return calls


@drives("app.generation_upgrade")
def test_a_generation_upgrade_job_runs_the_providers_upgrade(world, fake_provider):
    d = world()
    records.upsert_app(d.rt.db, "fakeapp", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "fakeapp", 1)
    log = d.ok("app.generation_upgrade", {"app": "fakeapp", "to_generation": 1})
    assert fake_provider == ["upgrade"] and "-- checks" in log
    assert generations.installed_generation(d.rt.db, "fakeapp") == 1


@drives("app.generation_upgrade")
def test_a_generation_upgrade_job_of_an_app_with_no_shipped_upgrade_is_refused(world):
    d = world()
    d.refused("app.generation_upgrade", {"app": "web", "to_generation": 1}, "no upgrade of web to generation 1")


@drives("app.generation_upgrade")
def test_a_generation_upgrade_job_is_never_automatic(world, fake_provider):
    d = world()
    d.refused("app.generation_upgrade", {"app": "fakeapp", "to_generation": 1},
              "queued by an operator only, not scheduler", actor="scheduler")
    assert fake_provider == []


# --- edge ------------------------------------------------------------------------------------------------------

@drives("edge.apply")
def test_an_edge_apply_job_installs_traefik_and_writes_the_routes(world):
    d = world(shipped=("traefik",))
    log = d.ok("edge.apply")
    assert "-- install traefik" in log
    assert records.get_app(d.rt.db, "traefik").installed
    assert (d.rt.paths.root / "traefik" / "dynamic").is_dir()


@drives("edge.reconcile", "edge.apply")
def test_an_edge_reconcile_job_rewrites_a_deleted_route_file(world):
    d = world(shipped=("traefik",))
    d.ok("edge.apply")
    victim = next(p for p in (d.rt.paths.root / "traefik" / "dynamic").iterdir() if p.is_file())
    victim.unlink()
    assert "-- write edge files" in d.ok("edge.reconcile")
    assert victim.exists()


# --- scheduled sweeps and reconcilers on a host with nothing to do ---------------------------------------------

QUIET = [
    ("dns.reconcile", "dns reconcile skipped: dns is off"),
    ("adguard.dot_reconcile", "adguard dot reconcile: not_installed"),
    ("health.sweep", "health sweep done, 0 new failure(s)"),
    ("links.sync", "synced 0 link(s), 0 not ok, writes 0"),
    ("net.stack_reconcile", "repaired: nothing"),
    ("vpn.boot_check", "no app is on the shared VPN: nothing to do"),
    ("vpn.ipv6_watch", "vpn ipv6 watch done, 0 new drop(s)"),
    ("vpn.redeploy", "no changes"),
    ("vpn.verify", "no VPN app is installed and wanted running"),
    ("jobs.prune", "wal checkpointed and truncated"),
    ("net.grant_expire", "expired grants: none"),
]


@drives(*(k for k, _ in QUIET))
@pytest.mark.parametrize(("kind", "line"), QUIET)
def test_a_reconciler_with_nothing_to_do_succeeds_and_says_so(world, kind, line):
    d = world()
    d.allowed = {kind}
    assert line in d.ok(kind, actor="scheduler")


@drives("health.sweep")
def test_a_health_sweep_probes_every_installed_app(world):
    d = world()
    assert "-- probe web" in d.ok("health.sweep", actor="scheduler")


@drives("net.forward_check", "edge.apply")
def test_a_forward_check_resolves_each_target_and_counts_it_inconclusive_without_an_answer(world, monkeypatch):
    asked, touched = [], []
    monkeypatch.setattr(forward, "Prober", functools.partial(  # the check builds its own prober: give it stub seams
        forward.Prober, resolver=lambda name: asked.append(name) or [],
        leaf=lambda *a, **k: touched.append("leaf"), fetch=lambda *a: touched.append("fetch"),
        connect=lambda *a: touched.append("connect") or False))  # fmt: skip
    d = world(shipped=("traefik",))
    d.ok("edge.apply")
    log = d.ok("net.forward_check", actor="scheduler")
    assert "could not run" not in log  # the job swallows errors: prove the check itself completed
    assert "forward check: 2 target(s), 2 open, 0 newly verified, 0 broken, 2 inconclusive" in log
    assert asked == ["cs.example.com", "cs.example.com", "example.com"]  # both edge ports, then the apex
    assert touched == []  # with no address there is nothing to connect to


@drives("net.segment")
def test_a_segment_job_allocates_and_creates_the_stack_networks(world):
    d = world()
    log = d.ok("net.segment")
    assert "-- allocate stack networks" in log and "-- create stack networks" in log
    assert any(n.startswith("cs-") for n in d.rt.docker.networks)


# --- refusals on a host that has no such state -----------------------------------------------------------------

@drives("migrate.apply")
def test_a_migrate_apply_job_without_a_stored_dry_run_is_refused(world):
    d = world()
    d.refused("migrate.apply", {"report_id": "no-such-report"}, "the dry-run report is not stored")


@drives("migrate.finalize")
def test_a_migrate_finalize_job_without_an_applied_migration_is_refused(world):
    d = world()
    d.refused("migrate.finalize", {}, "only an applied migration can be finalized")


@drives("migrate.rollback")
def test_a_migrate_rollback_job_without_a_migration_is_refused(world):
    d = world()
    d.refused("migrate.rollback", {}, "there is no migration to roll back")


@drives("system.self_update")
def test_a_self_update_job_refuses_a_version_that_is_not_higher(world):
    d = world()
    # "0" is below every real version and below an uninstalled tree's "0+unknown", so it always stops before a venv
    d.refused("system.self_update", {"version": "0", "ts": "20261211T000000Z"},
              "0 is not higher than the running version")


# --- backups, updates, certificates, removal ---------------------------------------------------------------------

@drives("backup.run", "backup.verify")
def test_a_backup_job_writes_a_set_that_the_verify_job_reads_back(world):
    d = world()
    log = d.ok("backup.run")
    assert "sqlite manager cs.db: method=online quick_check=ok" in log
    set_id = d.rt.db.connection().execute("SELECT id FROM backups").fetchone()["id"]
    assert "all 1 archive(s) verified" in d.ok("backup.verify", {"set": set_id})


@pytest.fixture
def registry_up_to_date(monkeypatch):
    """Answer every registry check with ``up_to_date``, so no update job reaches the network."""
    def head(client, app_id, key, repo, tag, pinned, limited):
        return update_check.CheckResult(app_id, key, repo, tag, pinned, None, "up_to_date", True)

    monkeypatch.setattr(update_check, "head", head)


@drives("update.apply", "update.check")
def test_update_jobs_check_the_registry_and_find_the_app_current(world, registry_up_to_date):
    d = world()
    assert "web is up to date" in d.ok("update.apply", {"app": "web", "manual": True, "actor": "operator"})
    assert "checked 1 app(s): 1 request(s), 0 failed" in d.ok("update.check", actor="scheduler")


@drives("update.rollback")
def test_an_update_rollback_job_with_no_earlier_update_is_refused(world):
    d = world()
    d.refused("update.rollback", {"app": "web"}, "nothing to roll back to for web")


@drives("cert.issue")
def test_a_cert_issue_job_prepares_the_edge_and_stops_at_the_dns_preflight(world, monkeypatch):
    asked = []
    monkeypatch.setattr(cert_jobs, "dns_preflight", functools.partial(
        cert_preflight.dns_preflight, resolver=lambda name: asked.append(name) or []))
    d = world(shipped=("traefik",))
    log = d.refused("cert.issue", {}, "DNS preflight failed")
    assert "-- install traefik" in log and "cs.example.com has no A or AAAA record" in log
    assert asked == ["cs.example.com"]


@drives("app.remove")
def test_a_remove_job_takes_the_app_down_and_keeps_its_data(world):
    d = world()
    log = d.ok("app.remove", {"app": "web"})
    assert "removed web; config, data and secrets are kept" in log
    assert "web" not in records.installed_apps(d.rt.db)
    assert "cs-web" not in d.rt.docker.containers


# --- operator jobs with nothing to act on --------------------------------------------------------------------

@drives("credentials.verify")
def test_a_credentials_verify_job_of_an_app_without_a_login_has_nothing_to_check(world):
    d = world()
    assert "web: nothing to check" in d.ok("credentials.verify", {"app": "web"})


@drives("system.drift_check")
def test_a_drift_check_job_looks_at_every_installed_app(world):
    d = world()
    assert "-- check web" in d.ok("system.drift_check", actor="scheduler")


@drives("migrate.dryrun")
def test_a_migrate_dryrun_job_stores_its_report(world):
    d = world()
    assert re.search(r"stored report [0-9a-f-]{36}: \d+ blockers, 10 sections", d.ok("migrate.dryrun"))


@drives("system.cleanup")
def test_a_cleanup_job_with_an_unknown_preview_is_refused(world):
    d = world()
    d.refused("system.cleanup", {"preview_id": "nope"}, "the cleanup preview is unknown or expired")


@drives("app.takeover_undo")
def test_a_takeover_undo_job_with_no_takeover_is_refused(world):
    d = world()
    d.refused("app.takeover_undo", {"app": "web"}, "web has no route takeover to undo")


# --- Stalwart Exchange: a missing install or container is a plain error, never a scope violation ---------------

def _violations(rt):
    return rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'hook.scope_violation'").fetchone()[0]


@drives("stalwart.exchange")
def test_an_exchange_job_when_stalwart_is_not_installed_is_refused(world):
    d = world(shipped=("stalwart",))
    d.refused("stalwart.exchange", {"enable": True}, "Stalwart is not installed")
    assert _violations(d.rt) == 0


@drives("stalwart.exchange")
def test_an_exchange_job_whose_container_is_gone_names_the_redeploy(world):
    d = world(shipped=("stalwart",))
    records.upsert_app(d.rt.db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "stalwart", 1)  # recorded as installed, but no container exists
    rec, _log = d.run("stalwart.exchange", {"enable": False})
    assert rec.status == "failed"
    assert rec.error.endswith("main container cs-stalwart is missing: run `cs redeploy stalwart`"), rec.error
    assert "ScopeError" not in rec.error
    assert _violations(d.rt) == 0


def test_the_exchange_guard_passes_when_stalwart_is_installed_and_its_container_is_there(world):
    d = world(shipped=("stalwart",))
    records.upsert_app(d.rt.db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "stalwart", 1)
    # the fake daemon filters by label, so the container must carry Stalwart's real compose project label
    d.rt.docker.add_container("cs-stalwart", project="cs-stalwart")
    sx._check_present(d.rt)  # no raise: installed, and its main container is there


def test_the_exchange_status_of_a_generation_one_app_without_a_container_answers_plainly(world):
    d = world(shipped=("stalwart",))
    records.upsert_app(d.rt.db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "stalwart", 1)
    generations.set_generation(d.rt.db, "stalwart", 1)
    d.rt.secrets.set("stalwart.admin_password", "pw-for-the-test", kind="password", owner_app="stalwart")
    got = sx.status(d.rt)
    assert got.get("enabled") is None
    assert "main container cs-stalwart is missing: run `cs redeploy stalwart`" in got["message"]
    failed = d.rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'hook.failed'").fetchone()[0]
    assert failed == 0 and _violations(d.rt) == 0


def test_the_exchange_status_of_a_stopped_container_is_unknown_and_writes_no_failure(world):
    d = world(shipped=("stalwart",))
    records.upsert_app(d.rt.db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "stalwart", 1)
    generations.set_generation(d.rt.db, "stalwart", 1)
    d.rt.secrets.set("stalwart.admin_password", "pw-for-the-test", kind="password", owner_app="stalwart")
    d.rt.docker.add_container("cs-stalwart", project="cs-stalwart", status="exited")
    got = sx.status(d.rt)  # present but stopped: no bridge address, as while a role step pauses it
    assert got["applicable"] is True and got.get("enabled") is None
    failed = d.rt.db.connection().execute("SELECT COUNT(*) FROM activity WHERE action = 'hook.failed'").fetchone()[0]
    assert failed == 0 and _violations(d.rt) == 0


def test_the_exchange_status_read_without_a_container_is_not_a_scope_violation(world):
    d = world(shipped=("stalwart",))
    records.upsert_app(d.rt.db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(d.rt.db, "stalwart", 1)
    got = sx.status(d.rt)  # the hook reads the running tag first; with no container that is "unknown", not a violation
    assert got["applicable"] is True and got["enabled"] is None
    assert _violations(d.rt) == 0


def test_every_kind_declared_here_is_registered():
    assert declared() <= set(jobs._KINDS)


def test_every_kind_declared_here_ran_at_least_once(request):
    """Close the hole a narrowed driver leaves: a declaration whose own test never ran is still a claim.

    The record is per process, so under ``-n`` each worker sees only its own slice; CI runs serially.
    """
    if hasattr(request.config, "workerinput"):
        pytest.skip("the ran-kind record is per process, so this ratchet needs a single-process run")
    assert not declared() - RAN, f"declared with @drives but never run: {sorted(declared() - RAN)}"
