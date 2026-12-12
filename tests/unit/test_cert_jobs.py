"""WP-15a2: the issue job, coalescing, the daily check, backoff and the uncovered-host hook."""

from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cert_helpers import add_app, cert_runtime, throwaway_bundle

from stackhull import notify
from stackhull.certs import jobs, store, swap
from stackhull.certs.jobs import daily_check, needs_issue, on_edge_applied, queue_issue
from stackhull.certs.lego import LegoOutput
from stackhull.certs.store import CertStore
from stackhull.certs.verify import VerifyResult
from stackhull.core.checks import CheckResult
from stackhull.core.jobs import JobRunner
from stackhull.core.locks import LockBusy, acquire
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import edge

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
NAMES = ("cs.example.com",)


def edge_held(rt) -> bool:
    """Whether another thread can NOT take the ``edge`` lock right now."""
    out = []

    def probe():
        try:
            with acquire("edge", timeout=0.1, paths=rt.paths):
                out.append(False)
        except LockBusy:
            out.append(True)

    t = threading.Thread(target=probe)
    t.start()
    t.join()
    return out[0]


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = cert_runtime(life, tmp_path, monkeypatch)
    rt.docker = FakeDocker()
    rt.runner = JobRunner(rt)
    rt.applies = []
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
        monkeypatch.setattr(swap.os, "readlink", lambda p: Path(p).read_text())  # and reads it back
    monkeypatch.setattr(jobs, "dns_preflight", lambda rt_, names: [CheckResult("certs.dns", "ok", "fine")])
    monkeypatch.setattr(edge, "apply_edge", lambda ctx, **kw: rt.applies.append((kw, edge_held(rt))))
    monkeypatch.setattr(store, "apply_edge", lambda ctx: rt.applies.append(({"point": True}, edge_held(rt))))
    rt.docker.script_lego()
    # WP-22: step 4 handshakes the edge; these tests have no TLS endpoint (test_certs_swap.py has them)
    monkeypatch.setattr(swap, "wait_for_leaf", lambda *a, **kw: VerifyResult(True, "x", "x"))
    yield rt
    rt.runner.stop(timeout=5)


def run(rt):
    return rt.runner.run_inline("cert.issue", {"name": "default"}, actor="operator")


def logtext(rt, job):
    return "\n".join(rt.runner.read_log(job.id)[0])


def current(cs) -> str:
    link = cs.root / "default" / "current"
    return link.read_text() if os.name == "nt" else os.readlink(link)


def lego_dir(rt) -> Path:
    return rt.paths.root / "acme" / "lego" / "certificates"


def test_issue_stores_points_activates_and_cleans_lego_copy(rt):
    job = run(rt)
    cs = CertStore(rt)
    assert job.status == "succeeded", job.error
    row = cs.row()
    assert (row["version"], row["status"], row["staging"]) == (1, "active", 0)
    assert cs.active() == 1 and current(cs) == "v1"
    assert not list(lego_dir(rt).glob("default.*"))  # lego's copy of the key is gone
    acts = [r["action"] for r in rt.db.connection().execute("SELECT action FROM activity")]
    assert "cert.issued" in acts


def test_locks_edge_only_around_apply_and_swap_never_around_lego(rt, monkeypatch):
    held = []
    real = jobs.run_lego
    monkeypatch.setattr(jobs, "run_lego", lambda rt_, req: held.append(edge_held(rt)) or real(rt_, req))
    assert run(rt).status == "succeeded"
    assert held == [False]  # lego ran with no lock held
    assert rt.applies[0] == ({"hooks": False}, True)  # step 1 apply: under the lock, without hooks
    assert rt.applies[1] == ({"point": True}, True)  # step 4 point: under the lock


def test_a_bundle_with_the_active_serial_is_refused_and_cleaned(rt, monkeypatch):
    assert run(rt).status == "succeeded"
    d = CertStore(rt).version_dir("default", 1)
    same = LegoOutput((d / "fullchain.pem").read_bytes(), (d / "privkey.pem").read_bytes())
    monkeypatch.setattr(jobs, "run_lego", lambda *a: same)
    job = run(rt)
    row = CertStore(rt).row()
    assert job.status == "failed" and "no new certificate" in job.error
    # WP-189: v1 is valid and still served, so the row stays active and carries the failure
    assert (row["status"], row["version"]) == ("active", 1) and "no new certificate" in row["last_error"]
    assert CertStore(rt).versions() == [1]
    assert not list(lego_dir(rt).glob("default.*"))


def test_a_failed_run_keeps_the_old_version_redacts_and_emits_cert_failed(rt):
    assert run(rt).status == "succeeded"
    sunk = []
    notify.SINKS.append(lambda event, data: sunk.append((event, data)))
    try:
        rt.docker.script_lego(exit_code=1, stderr_tail=f"boom token={TOKEN}")
        rt.secrets.set("cloudflare.dns_token", TOKEN, kind="token")
        job = run(rt)
    finally:
        notify.SINKS.clear()
    row = CertStore(rt).row()
    assert job.status == "failed" and TOKEN not in (job.error or "") and TOKEN not in logtext(rt, job)
    assert (row["status"], row["version"]) == ("active", 1) and TOKEN not in row["last_error"]  # WP-189
    assert row["last_attempt_at"] and len(row["last_error"]) <= 500
    assert sunk == [("cert_failed", {"job_id": job.id, "name": "default"})]
    assert not list(lego_dir(rt).glob("default.*"))


def test_cert_failed_goes_into_emitted_so_no_extra_job_failed_is_sent(rt):
    seen = []
    rt.runner.add_listener(lambda e: seen.append(e) if e.type == "status" else None)
    rt.docker.script_lego(exit_code=1)
    run(rt)
    assert "cert_failed" in seen[-1].data["emitted"]


def test_a_preflight_fail_ends_the_job_before_lego_runs(rt, monkeypatch):
    bad = [CheckResult("certs.dns", "fail", "cs.example.com has no record")]
    monkeypatch.setattr(jobs, "dns_preflight", lambda *a: bad)
    job = run(rt)
    assert job.status == "failed" and "no record" in job.error
    assert not rt.docker.lego_runs
    row = CertStore(rt).row()
    assert row["status"] == "failed" and row["version"] == 0 and CertStore(rt).active() is None


def test_cancel_after_lego_stores_no_version_and_keeps_the_issued_certificate(rt, monkeypatch):
    real = jobs.run_lego

    def cancelling(rt_, req):
        out = real(rt_, req)
        rt.runner.cancel(next(iter(rt.runner._running)))
        return out

    monkeypatch.setattr(jobs, "run_lego", cancelling)
    job = run(rt)
    cs = CertStore(rt)
    assert job.status == "cancelled"
    assert cs.versions() == [] and cs.active() is None
    assert cs.has_issued("default")  # the CA's certificate waits for the next issue, not a new order
    assert not list(lego_dir(rt).glob("default.*"))


def test_cancel_during_the_swap_does_not_stop_it(rt, monkeypatch):
    real = store.CertStore.point

    def point(self, ctx, name, n):
        rt.runner.cancel(next(iter(rt.runner._running)))
        ctx.step("inside the swap")  # the proxy: a step without a cancellation point
        ctx.check_cancel()
        real(self, ctx, name, n)

    monkeypatch.setattr(store.CertStore, "point", point)
    job = run(rt)
    assert job.status == "succeeded" and CertStore(rt).versions() == [1]


def test_secrets_stay_out_of_argv_env_job_log_and_activity(rt):
    rt.secrets.set("cloudflare.dns_token", TOKEN, kind="token")
    certs = rt.settings.certs.model_copy(update={"challenge": "dns01_cloudflare"})
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    job = run(rt)
    assert job.status == "succeeded", job.error
    call = rt.docker.lego_runs[0]
    assert TOKEN not in " ".join(call["argv"]) and TOKEN not in str(call["env"]) and call["token"] == TOKEN
    rows = str([dict(r) for r in rt.db.connection().execute("SELECT * FROM activity")])
    phrase = rt.secrets.get(store.PFX_SECRET).reveal()
    for secret in (TOKEN, phrase):
        assert secret not in rows and secret not in logtext(rt, job)


def test_issues_of_one_certificate_run_one_at_a_time(rt):
    """M3 gate run 3: two issues shared lego's data dir; one purged the other's certificate."""
    held, release, out = threading.Event(), threading.Event(), {}

    def holder():
        with acquire("cert:default", timeout=1, paths=rt.paths):
            held.set()
            release.wait(10)

    t = threading.Thread(target=holder)
    t.start()
    assert held.wait(2)
    worker = threading.Thread(target=lambda: out.setdefault("job", run(rt)))
    worker.start()
    worker.join(1.5)
    try:
        assert worker.is_alive() and not rt.docker.lego_runs  # waiting for cert:default
    finally:
        release.set()
        t.join()
        worker.join(10)
    assert out["job"].status == "succeeded" and len(rt.docker.lego_runs) == 1
    assert "waiting for lock cert:default" in logtext(rt, out["job"])


def test_a_due_only_issue_ends_without_lego_when_nothing_is_due(rt):
    seed(rt, staging=True)
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded" and not rt.docker.lego_runs
    assert "nothing to issue" in logtext(rt, job) and CertStore(rt).versions() == [1]
    add_app(rt, "appsso")
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded" and len(rt.docker.lego_runs) == 1
    assert "due: appsso.example.com not covered" in logtext(rt, job)


def test_a_manual_issue_never_reuses_a_due_only_job(rt):
    due = queue_issue(rt, when_due=True)
    assert queue_issue(rt, when_due=True) == due
    manual = queue_issue(rt)
    assert manual != due and queue_issue(rt) == manual
    assert queue_issue(rt, when_due=True) in (due, manual)  # a manual job does at least as much


def test_coalescing_reuses_the_queued_job_and_queues_after_it_starts(rt):
    first = queue_issue(rt)
    assert queue_issue(rt) == first
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status='running' WHERE id=?", (first,))
    second = queue_issue(rt)
    assert second != first and queue_issue(rt) == second


def seed(rt, names=NAMES, days=90, staging=False):
    crt, key = throwaway_bundle(names, days=days, staging=staging)
    cs = CertStore(rt)
    n = cs.write_version("default", crt, key, names)
    cs.point(SimpleNamespace(), "default", n)
    cs.activate("default", n)


def test_needs_issue_reasons(rt):
    assert needs_issue(rt) == "no certificate is referenced"
    seed(rt, days=10)
    assert "days remain" in needs_issue(rt)
    seed(rt, staging=True)  # certs.staging defaults to true
    assert needs_issue(rt) is None
    assert needs_issue(rt, now=datetime.now(UTC) + timedelta(days=80)) is not None
    add_app(rt, "appsso")
    assert "appsso.example.com not covered" in needs_issue(rt)
    seed(rt, ("cs.example.com", "appsso.example.com"), staging=False)
    assert needs_issue(rt) == "the staging setting changed"
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"domain": None})})
    assert needs_issue(rt) is None


def test_the_daily_check_queues_once_and_honours_the_24h_backoff(rt):
    first = daily_check(rt)
    assert first is not None and "at" in jobs.LAST_CHECK and daily_check(rt) == first
    with rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status='failed'")
        conn.execute("INSERT INTO certs(name, status, last_attempt_at, updated_at) VALUES ('default','failed',?,?)",
                     (datetime.now(UTC).isoformat(), "x"))
    assert daily_check(rt) is None
    assert queue_issue(rt) > first  # a manual issue always runs
    old = (datetime.now(UTC) - timedelta(hours=25)).isoformat()
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET last_attempt_at=?", (old,))
    assert daily_check(rt) is not None


def test_a_wildcard_requires_both_names(rt):
    certs = rt.settings.certs.model_copy(update={"challenge": "dns01_cloudflare", "wildcard": True})
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    assert jobs.required_names(rt) == ("example.com", "*.example.com")


@pytest.fixture
def accepting(monkeypatch):
    monkeypatch.setattr(JobRunner, "accepting", property(lambda self: True))


def queued(rt):
    return [j.kind for j in rt.runner.list(status="queued")]


def test_the_hook_queues_for_an_uncovered_host_only_with_an_active_certificate(rt, accepting):
    add_app(rt, "appsso")
    on_edge_applied(rt)
    assert queued(rt) == []  # no certificate yet: not the hook's job
    seed(rt, NAMES)
    on_edge_applied(rt)
    on_edge_applied(rt)
    assert queued(rt) == ["cert.issue"]  # and coalesced
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE status='queued'").fetchone()
    assert json.loads(row["params_json"]) == {"name": "default", "when_due": True}


def test_the_hook_stays_quiet_when_a_wildcard_covers_the_host(rt, accepting):
    seed(rt, ("cs.example.com", "*.example.com"))
    add_app(rt, "appsso")
    on_edge_applied(rt)
    assert queued(rt) == []


def test_the_hook_queues_for_an_uncovered_external_route_only_when_it_is_served(rt, accepting):
    from stackhull.lifecycle import external_routes

    seed(rt, NAMES)
    external_routes.create_route(rt, "off", "http://192.0.2.10", enabled=False, trigger=False)
    with rt.db.transaction() as conn:  # a row that no longer validates is not served either
        conn.execute("INSERT INTO external_routes VALUES ('bad', 'http://127.0.0.1', 1, 'sso', 1, 'operator', 'x', 'x')")
    on_edge_applied(rt)
    assert queued(rt) == []
    external_routes.create_route(rt, "router", "http://192.0.2.10", trigger=False)
    on_edge_applied(rt)
    assert queued(rt) == ["cert.issue"]


def test_the_hook_is_registered_and_queues_nothing_without_a_daemon(rt):
    assert on_edge_applied in edge.POST_APPLY
    seed(rt)
    add_app(rt, "appsso")
    on_edge_applied(rt)  # the runner is not accepting: the CLI path queues nothing
    assert queued(rt) == []


def test_the_schedule_registers_the_daily_check(rt):
    seen = []
    jobs.register_schedule(SimpleNamespace(register=lambda n, t, fn: seen.append((n, fn))))
    assert seen == [("certs.check", daily_check)]


def test_the_renewal_threshold_is_30_days(rt):
    seed(rt, staging=True, days=60)
    row = CertStore(rt).row()
    not_after = datetime.fromisoformat(row["not_after"].replace("Z", "+00:00"))
    assert needs_issue(rt, now=not_after - timedelta(days=31)) is None
    assert needs_issue(rt, now=not_after - timedelta(days=29)) == "29 days remain"


# ------------------------------------------------------------------ WP-189: a failure never demotes a valid version


def test_a_failure_with_an_expired_version_marks_the_row_failed(rt, monkeypatch):
    assert run(rt).status == "succeeded"
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET not_after='2000-01-01T00:00:00Z'")
    rt.docker.script_lego(exit_code=1, stderr_tail="boom")
    assert run(rt).status == "failed"
    assert CertStore(rt).row()["status"] == "failed"


def test_an_active_row_carrying_a_failure_backs_off_and_a_success_clears_it(rt):
    assert run(rt).status == "succeeded"
    rt.docker.script_lego(exit_code=1, stderr_tail="boom")
    assert run(rt).status == "failed"
    row = CertStore(rt).row()
    assert row["status"] == "active" and row["last_error"] and jobs.in_backoff(rt)
    assert not jobs.in_backoff(rt, now=datetime.now(UTC) + timedelta(hours=25))
    rt.docker.script_lego()
    assert run(rt).status == "succeeded"
    row = CertStore(rt).row()
    assert row["status"] == "active" and row["last_error"] is None and not jobs.in_backoff(rt)


def test_the_daily_check_restores_a_row_a_failure_demoted_by_an_older_version(rt):
    assert run(rt).status == "succeeded"
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET status='failed', last_error='PreflightError: x'")
    daily_check(rt)
    row = CertStore(rt).row()
    assert (row["status"], row["last_error"]) == ("active", "PreflightError: x")


# ------------------------------------------------------------------ an issued certificate survives an interrupted swap


class ManagerDied(BaseException):
    """Stands in for the manager process dying: nothing in the job catches it."""


def cancel_after_lego(rt, monkeypatch):
    real = jobs.run_lego

    def cancelling(rt_, req):
        out = real(rt_, req)
        rt.runner.cancel(next(iter(rt.runner._running)))
        return out

    monkeypatch.setattr(jobs, "run_lego", cancelling)
    return real


def failing_lock(exc):
    @contextmanager
    def locked(ctx, extra=()):
        raise exc
        yield  # a generator, so this is a context manager like the real one

    return locked


def staged_serial(rt) -> str:
    meta = json.loads((CertStore(rt).issued_dir("default") / "meta.json").read_text())
    return meta["serial"]


def test_interrupted_swap_reuses_the_issued_certificate(rt, monkeypatch):
    real = cancel_after_lego(rt, monkeypatch)
    assert run(rt).status == "cancelled" and len(rt.docker.lego_runs) == 1
    serial = staged_serial(rt)
    monkeypatch.setattr(jobs, "run_lego", real)
    job = run(rt)
    cs = CertStore(rt)
    assert job.status == "succeeded", job.error
    assert len(rt.docker.lego_runs) == 1  # no second order
    assert cs.row()["serial"] == serial and cs.active() == 1 and not cs.has_issued("default")
    assert "no new order" in logtext(rt, job)


def test_a_failed_lock_wait_keeps_the_issued_certificate(rt, monkeypatch):
    real_locked = swap.locked
    monkeypatch.setattr(swap, "locked", failing_lock(LockBusy("edge is held")))
    job = run(rt)
    assert job.status == "failed" and CertStore(rt).has_issued("default")
    assert jobs.in_backoff(rt) and daily_check(rt) is None  # a recorded failure backs off, bundle or not
    assert not jobs.in_backoff(rt, now=datetime.now(UTC) + timedelta(hours=25))
    monkeypatch.setattr(swap, "locked", real_locked)
    assert run(rt).status == "succeeded" and len(rt.docker.lego_runs) == 1


def test_a_death_in_the_lock_wait_is_swapped_after_start_without_a_new_order(rt, monkeypatch):
    seed(rt, staging=True)  # an active certificate that is not due: a due-only job alone would do nothing
    assert needs_issue(rt) is None
    real_locked = swap.locked
    monkeypatch.setattr(swap, "locked", failing_lock(ManagerDied()))
    with pytest.raises(ManagerDied):
        run(rt)
    assert CertStore(rt).has_issued("default") and len(rt.docker.lego_runs) == 1
    monkeypatch.setattr(swap, "locked", real_locked)
    jobs.start_staged_issues(rt)
    row = rt.db.connection().execute("SELECT params_json FROM jobs WHERE status='queued'").fetchone()
    assert json.loads(row["params_json"]) == {"name": "default", "when_due": True}
    serial = staged_serial(rt)
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    cs = CertStore(rt)
    assert job.status == "succeeded", job.error
    assert len(rt.docker.lego_runs) == 1 and cs.row()["serial"] == serial and cs.active() == 2
    assert not cs.has_issued("default")


def test_the_start_hook_is_registered_after_the_safety_net():
    from stackhull.api import lifespan
    from stackhull.certs import swap as cert_swap

    hooks = lifespan.STARTUP_HOOKS
    assert hooks.index(cert_swap.start_safety_net) < hooks.index(jobs.start_staged_issues)


def test_the_start_hook_queues_nothing_without_a_staged_certificate(rt):
    jobs.start_staged_issues(rt)
    assert queued(rt) == []


def test_the_daily_check_queues_a_staged_certificate_that_is_not_due(rt, monkeypatch):
    seed(rt, staging=True)
    assert daily_check(rt) is None  # nothing due
    crt, key = throwaway_bundle(NAMES)
    CertStore(rt).stage_issued("default", crt, key, {"staging": True})
    assert daily_check(rt) is not None


@pytest.mark.parametrize("bad", ["mismatched key", "expired", "other staging", "names missing"])
def test_an_unusable_staged_certificate_is_discarded_and_ordered_afresh(rt, bad):
    crt, key = throwaway_bundle(NAMES, days=-1 if bad == "expired" else 90)
    if bad == "mismatched key":
        key = throwaway_bundle(NAMES)[1]
    if bad == "names missing":
        crt, key = throwaway_bundle(("other.example.com",))
    CertStore(rt).stage_issued("default", crt, key, {"staging": bad != "other staging"})
    job = run(rt)
    assert job.status == "succeeded", job.error
    assert len(rt.docker.lego_runs) == 1 and not CertStore(rt).has_issued("default")
    assert "is not used" in logtext(rt, job)


def test_a_staged_certificate_already_stored_is_discarded_without_an_order(rt):
    assert run(rt).status == "succeeded"
    cs = CertStore(rt)
    d = cs.version_dir("default", 1)  # a death after the swap, before the staged copy was removed
    cs.stage_issued("default", (d / "fullchain.pem").read_bytes(), (d / "privkey.pem").read_bytes(),
                    {"staging": True})
    with rt.db.transaction() as conn:  # make it not due, so a due-only job has nothing else to do
        conn.execute("UPDATE certs SET staging=1")
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded" and len(rt.docker.lego_runs) == 1
    assert not cs.has_issued("default") and cs.versions() == [1]
    assert "already stored" in logtext(rt, job)


def stage_v1_with_current_lagging(rt) -> CertStore:
    """A death after the row referenced v1 and before ``current`` served it, with the bundle still staged."""
    assert run(rt).status == "succeeded"
    cs = CertStore(rt)
    d = cs.version_dir("default", 1)
    cs.stage_issued("default", (d / "fullchain.pem").read_bytes(), (d / "privkey.pem").read_bytes(),
                    {"staging": True})
    (cs.root / "default" / "current").unlink()
    with rt.db.transaction() as conn:  # not due, so a due-only job has nothing else to do
        conn.execute("UPDATE certs SET staging=1")
    return cs


def test_a_referenced_certificate_that_is_not_served_yet_is_kept_and_swapped(rt):
    cs = stage_v1_with_current_lagging(rt)
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded", job.error
    assert len(rt.docker.lego_runs) == 1 and current(cs) == "v2" and not cs.has_issued("default")
    assert "is not used" not in logtext(rt, job)


def test_a_swap_the_safety_net_finished_during_the_lock_wait_is_not_written_again(rt, monkeypatch):
    cs = stage_v1_with_current_lagging(rt)
    real_locked = swap.locked

    @contextmanager
    def net_finishes_first(ctx, extra=()):
        cs.activate("default", 1)  # the safety net held the locks first and completed v1
        with real_locked(ctx, extra):
            yield

    monkeypatch.setattr(swap, "locked", net_finishes_first)
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded", job.error
    assert cs.versions() == [1] and current(cs) == "v1" and not cs.has_issued("default")
    assert "already stored as v1" in logtext(rt, job)


def test_a_failed_swap_keeps_the_certificate_once_and_discards_it_the_second_time(rt, monkeypatch):
    def broken(ctx, name, fullchain, key, names=()):
        raise swap.SwapError("the edge does not serve the new certificate")

    monkeypatch.setattr(swap, "run", broken)
    cs = CertStore(rt)
    assert run(rt).status == "failed" and cs.has_issued("default")  # a transient failure keeps it
    assert jobs.in_backoff(rt) and not jobs.swap_pending(cs, "default")
    assert run(rt).status == "failed" and not cs.has_issued("default")
    assert len(rt.docker.lego_runs) == 1 and jobs.in_backoff(rt)


def test_a_bad_bundle_in_the_swap_is_discarded_at_once(rt, monkeypatch):
    def broken(ctx, name, fullchain, key, names=()):
        raise store.CertError("the key does not match the certificate")

    monkeypatch.setattr(swap, "run", broken)
    assert run(rt).status == "failed" and not CertStore(rt).has_issued("default")


def test_a_consumer_failure_after_the_swap_removes_the_stored_copy(rt, monkeypatch):
    real = swap.run

    def consumer_fails(ctx, name, fullchain, key, names=()):
        real(ctx, name, fullchain, key, names)
        raise swap.SwapError("1 consumer check(s) failed: appsso: handshake")

    monkeypatch.setattr(swap, "run", consumer_fails)
    job = run(rt)
    cs = CertStore(rt)
    assert job.status == "failed" and cs.active() == 1 and not cs.has_issued("default")
    assert "its staged copy is removed" in logtext(rt, job)


def test_a_bad_bundle_whose_revert_requeues_it_stops_after_the_second_swap(rt, monkeypatch, accepting):
    seed(rt, staging=True)
    add_app(rt, "appsso")  # uncovered: every edge apply would queue an issue

    def reverting(ctx, name, fullchain, key, names=()):
        on_edge_applied(rt)  # the revert re-applies the edge, which runs the post-apply hooks
        raise swap.SwapError("the edge does not serve the new certificate")

    monkeypatch.setattr(swap, "run", reverting)
    assert run(rt).status == "failed" and len(rt.docker.lego_runs) == 1
    for _ in range(10):  # bounded: a loop would keep queueing
        ids = [j.id for j in rt.runner.list(status="queued")]
        if not ids:
            break
        with rt.db.transaction() as conn:  # run_inline stands in for the runner picking the queued job up
            for job_id in ids:
                conn.execute("UPDATE jobs SET status='cancelled' WHERE id=?", (job_id,))
        rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert queued(rt) == [] and len(rt.docker.lego_runs) == 1
    assert not CertStore(rt).has_issued("default")


def test_unfinished_issue_engages_the_backoff(rt, monkeypatch):
    real = jobs.run_lego
    seen = []

    def dies(rt_, req):
        seen.append(dict(CertStore(rt).row() or {}))
        raise ManagerDied

    monkeypatch.setattr(jobs, "run_lego", dies)
    with pytest.raises(ManagerDied):
        run(rt)
    assert seen[0]["last_error"] == jobs.UNFINISHED  # written before lego started
    with rt.db.transaction() as conn:  # the restart sweep ends the job the dead manager left running
        conn.execute("UPDATE jobs SET status='interrupted' WHERE status='running'")
    row = CertStore(rt).row()
    assert row["last_error"] == jobs.UNFINISHED and row["last_attempt_at"]
    assert jobs.in_backoff(rt) and daily_check(rt) is None
    monkeypatch.setattr(jobs, "run_lego", real)
    assert run(rt).status == "succeeded"  # a manual issue ignores the backoff
    row = CertStore(rt).row()
    assert row["last_error"] is None and not jobs.in_backoff(rt)


def test_an_issue_in_flight_is_not_a_failure_and_a_new_host_still_queues(rt, monkeypatch, accepting):
    seed(rt, staging=True)
    real = jobs.run_lego
    seen = []

    def lego(rt_, req):
        seen.append((CertStore(rt).row()["last_error"], jobs.in_backoff(rt)))
        add_app(rt, "appsso")  # a host the running issue does not cover is added meanwhile
        on_edge_applied(rt)
        return real(rt_, req)

    monkeypatch.setattr(jobs, "run_lego", lego)
    assert run(rt).status == "succeeded"
    assert seen == [(jobs.UNFINISHED, False)]
    assert queued(rt) == ["cert.issue"]  # the new host gets its own issue, not a 24 h wait


def test_a_due_only_issue_with_nothing_due_clears_an_unfinished_marker(rt):
    seed(rt, staging=True)
    jobs._mark_attempt(rt, "default")  # left by an issue that died inside lego
    job = rt.runner.run_inline("cert.issue", {"name": "default", "when_due": True}, actor="system")
    assert job.status == "succeeded" and not rt.docker.lego_runs
    row = CertStore(rt).row()
    assert row["last_error"] is None and row["status"] == "active" and not jobs.in_backoff(rt)


def test_a_staged_certificate_that_cannot_be_checked_is_discarded_and_ordered_afresh(rt, monkeypatch):
    crt, key = throwaway_bundle(NAMES)
    CertStore(rt).stage_issued("default", crt, key, {"staging": True})

    def broken(rt_, name, staged):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(jobs, "_unusable", broken)
    job = run(rt)
    assert job.status == "succeeded", job.error
    assert len(rt.docker.lego_runs) == 1 and not CertStore(rt).has_issued("default")
    assert "could not be checked: RuntimeError" in logtext(rt, job)


def test_a_failing_staged_check_records_the_failure(rt, monkeypatch):
    def broken(ctx, name):
        raise OSError("disk went away")

    monkeypatch.setattr(jobs, "_staged", broken)
    assert run(rt).status == "failed" and not rt.docker.lego_runs
    row = CertStore(rt).row()
    assert row is not None and "OSError" in row["last_error"] and jobs.in_backoff(rt)


def test_a_staged_next_tlsa_key_is_swapped_in_and_rotated(rt, monkeypatch):
    from cryptography.hazmat.primitives import serialization

    from stackhull.dns.extras import spki_sha256

    crt, key = throwaway_bundle(NAMES)
    CertStore(rt).stage_issued("default", crt, key, {"staging": True})
    spki = spki_sha256(serialization.load_pem_private_key(key, None).public_key())
    rotated = []
    monkeypatch.setattr(jobs.tlsa_keys, "next_spki", lambda rt_, name: spki)
    monkeypatch.setattr(jobs.tlsa_keys, "rotate", lambda rt_, name: rotated.append(name))
    job = run(rt)
    assert job.status == "succeeded", job.error
    assert not rt.docker.lego_runs and rotated == ["default"]


def test_one_certificate_failing_in_the_start_hook_does_not_skip_another(rt, monkeypatch):
    cs = CertStore(rt)
    crt, key = throwaway_bundle(NAMES)
    for name in ("broken", "default"):
        cs.stage_issued(name, crt, key, {"staging": True})
    seen = []

    def queue(rt_, name, actor="operator", when_due=False):
        if name == "broken":
            raise RuntimeError("boom")
        seen.append((name, when_due))

    monkeypatch.setattr(jobs, "all_names", lambda rt_: ["broken", "default"])
    monkeypatch.setattr(jobs, "queue_issue", queue)
    jobs.start_staged_issues(rt)
    assert seen == [("default", True)]


def test_the_staged_certificate_is_ignored_by_version_listing_and_prune(rt):
    for _ in range(3):
        seed(rt)
    cs = CertStore(rt)
    crt, key = throwaway_bundle(NAMES)
    cs.stage_issued("default", crt, key, {"staging": True})
    assert cs.versions() == [2, 3]  # prune kept two versions
    cs.prune("default")
    assert cs.has_issued("default") and cs.staged_issued("default").fullchain == crt
    assert cs.versions() == [2, 3]


def test_a_failed_restage_keeps_the_bundle_staged_before(rt, monkeypatch):
    cs = CertStore(rt)
    old_crt, old_key = throwaway_bundle(NAMES)
    cs.stage_issued("default", old_crt, old_key, {"staging": True})
    real = Path.rename

    def rename(self, target):
        if self.name.startswith(".issued.tmp-"):
            raise OSError("disk went away")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    crt, key = throwaway_bundle(NAMES)
    with pytest.raises(OSError):
        cs.stage_issued("default", crt, key, {"staging": True})
    monkeypatch.setattr(Path, "rename", real)
    assert cs.staged_issued("default").fullchain == old_crt
    assert sorted(p.name for p in (cs.root / "default").iterdir() if p.name.startswith(".issued")) == []


def test_clearing_the_staged_bundle_removes_half_written_copies(rt):
    cs = CertStore(rt)
    crt, key = throwaway_bundle(NAMES)
    cs.stage_issued("default", crt, key, {"staging": True})
    base = cs.root / "default"
    for left in (".issued.tmp-0001", ".issued.old-0002"):  # a death between the two renames leaves these
        (base / left).mkdir()
        (base / left / "privkey.pem").write_bytes(key)
    cs.clear_issued("default")
    assert not cs.has_issued("default")
    assert [p.name for p in base.iterdir() if p.name.startswith(".issued")] == []
