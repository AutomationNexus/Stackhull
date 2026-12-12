"""WP-192: the ``credentials.verify`` job, its post-deploy listener and its daily schedule.

The app verifiers themselves are covered by ``tests/contract/test_credentials_verify.py``; here the
hook answer is faked. All values are fakes.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _panel_helpers import install

from stackhull.core import activity
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import credentials_verify as cv
from stackhull.lifecycle.hooks import Verdict

FAKE = "synthetic-verify-value-4711"


@pytest.fixture
def world(papi, monkeypatch):
    """The ``withsec`` fixture app installed with stored values, a settable hook answer."""
    rt = papi.rt
    install(rt, "withsec")
    for n in ("pw", "fixed", "made"):
        rt.secrets.set(f"withsec.{n}", f"{FAKE}-{n}", kind="password", owner_app="withsec")
    w = SimpleNamespace(rt=rt, answer=SimpleNamespace(ok=True, value={}, status="succeeded"), calls=[])

    def fake_phase(ctx, app_id, phase):
        w.calls.append((app_id, phase))
        return w.answer() if callable(w.answer) else w.answer

    monkeypatch.setattr(cv, "run_phase", fake_phase)
    monkeypatch.setattr(cv, "has_verifier", lambda rt_, app_id: app_id == "withsec")
    w.run = lambda app="withsec": rt.runner.run_inline(cv.KIND, {"app": app} if app else {}, actor="operator")
    w.check = lambda: rt.runner.run_inline(cv.KIND, {"app": "withsec", "manual": True}, actor="operator")
    w.meta = lambda n: rt.secrets.meta(f"withsec.{n}")
    return w


def answer(**verdicts):
    return SimpleNamespace(ok=True, value=verdicts, status="succeeded")


def rows(rt):
    return [r.detail for r in activity.list_recent(rt.db, 100, action=cv.ACTION, target="withsec")]


def job_log(rt, job):
    return rt.runner.log_path(job.id).read_text(encoding="utf-8")


def test_accepted_and_rejected_set_in_use_and_unknown_keeps_it(world):
    world.rt.secrets.mark("withsec.made", True)
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200), fixed=Verdict("rejected", "login refused", 401),
                          made=Verdict("unknown", "unreachable"))  # fmt: skip
    job = world.run()
    assert job.status == "succeeded"
    assert world.meta("pw").in_use is True and world.meta("pw").verified_at
    assert world.meta("fixed").in_use is False and world.meta("fixed").verified_at
    assert world.meta("made").in_use is True and world.meta("made").verified_at is None  # untouched
    got = {d["name"]: (d["verdict"], d["reason"], d["status"]) for d in rows(world.rt)}
    assert got == {"pw": ("accepted", "login accepted", "2xx"), "fixed": ("rejected", "login refused", "4xx"),
                   "made": ("unknown", "unreachable", None)}  # fmt: skip
    text = job_log(world.rt, job)
    assert "withsec pw: accepted (2xx, login accepted)" in text
    assert "withsec fixed: rejected (4xx, login refused)" in text
    assert FAKE not in text and FAKE not in str(rows(world.rt))


def test_a_rejected_value_is_authoritative_over_a_marked_in_use(world):
    world.rt.secrets.mark("withsec.pw", True)
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    world.run()
    assert world.meta("pw").in_use is False


def test_bad_verdicts_and_undeclared_names_are_ignored(world):
    world.answer = answer(pw="accepted", fixed=Verdict("maybe"), pw_hash=Verdict("accepted"), other=Verdict("accepted"))
    job = world.run()
    assert job.status == "succeeded" and rows(world.rt) == []
    assert all(world.meta(n).verified_at is None for n in ("pw", "fixed", "made"))
    assert "ignored" in job_log(world.rt, job)


def test_a_reason_that_is_not_a_keyword_is_replaced(world):
    world.answer = answer(pw=Verdict("accepted", f"body said {FAKE}! <html>" * 3, 200))
    world.run()
    assert rows(world.rt)[0]["reason"] == "unexpected reply"


@pytest.mark.parametrize(("res", "reason"), [
    (SimpleNamespace(ok=False, value=None, status="timeout"), "check timed out"),
    (SimpleNamespace(ok=False, value=None, status="failed"), "check failed"),
    (SimpleNamespace(ok=True, value="accepted", status="succeeded"), "check failed"),
])  # fmt: skip
def test_a_failed_hook_marks_every_stored_name_unknown(world, res, reason):
    world.rt.secrets.mark("withsec.pw", False)
    world.answer = res
    assert world.run().status == "succeeded"
    assert {(d["name"], d["verdict"], d["reason"]) for d in rows(world.rt)} == {
        (n, "unknown", reason) for n in ("pw", "fixed", "made")}
    assert world.meta("pw").in_use is False


def test_a_missing_value_is_reported_not_stored(world):
    world.rt.secrets.delete("withsec.made")
    world.answer = answer(made=Verdict("accepted", "login accepted", 200))
    world.run()
    assert rows(world.rt) == [{"name": "made", "verdict": "unknown", "reason": "not stored", "status": "2xx",
                               "job_id": rows(world.rt)[0]["job_id"]}]  # fmt: skip


def test_a_value_rotated_during_the_check_is_left_alone(world):
    def rotate():
        world.rt.secrets.set("withsec.pw", f"{FAKE}-new", kind="password", owner_app="withsec")
        return answer(pw=Verdict("accepted", "login accepted", 200))

    world.answer = rotate
    world.run()
    assert world.meta("pw").verified_at is None
    assert rows(world.rt)[0]["reason"] == "value changed meanwhile"


def test_an_app_with_a_queued_job_is_not_checked(world):
    world.rt.runner.submit("app.redeploy", {"app": "withsec"}, app_id="withsec", actor="operator")  # queued
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    job = world.run()
    assert world.calls == []
    assert rows(world.rt) == []  # a skip carries no new information: no activity row
    assert "withsec: not checked (app busy)" in job_log(world.rt, job)
    assert world.meta("pw").in_use is True and world.meta("pw").verified_at is None  # the row is as it was


def test_a_skip_keeps_the_last_real_check(world):
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    world.run()
    world.rt.runner.submit("app.redeploy", {"app": "withsec"}, app_id="withsec", actor="operator")
    world.run()
    got = cv.last_checks(world.rt.db, "withsec")
    assert got["pw"]["verdict"] == "accepted" and len(rows(world.rt)) == 1


@pytest.mark.parametrize("how", ["ledger", "job"])
def test_nothing_is_checked_while_a_migration_runs(world, monkeypatch, how):
    if how == "ledger":
        monkeypatch.setattr("stackhull.migrate.ledger.is_running", lambda *a, **k: True)
    else:
        world.rt.runner.submit("migrate.apply", {}, actor="operator")  # queued
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    job = world.run()
    assert world.calls == [] and rows(world.rt) == []
    assert "not checked (migration running)" in job_log(world.rt, job)


def test_a_migrate_dryrun_does_not_stop_the_check(world):
    world.rt.runner.submit("migrate.dryrun", {}, actor="operator")  # read-only: no reason to wait
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    world.run()
    assert world.calls == [("withsec", cv.PHASE)]


def test_an_app_on_its_v1_image_is_not_checked(world, monkeypatch):
    monkeypatch.setattr(cv, "on_v1_image", lambda rt, m: True)
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    job = world.run()
    assert world.calls == [] and rows(world.rt) == []
    assert "not checked (app on v1 image)" in job_log(world.rt, job)
    assert world.meta("pw").in_use is True and world.meta("pw").verified_at is None  # the refusal was not run


def test_all_apps_checks_only_apps_with_a_verifier_and_survives_a_crash(world, monkeypatch):
    install(world.rt, "plain")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    job = world.run(None)
    assert world.calls == [("withsec", cv.PHASE)]
    assert job.status == "succeeded"

    def boom():
        raise RuntimeError(FAKE)

    world.answer = boom
    job = world.run(None)
    assert job.status == "succeeded"
    assert "verify failed: RuntimeError" in job_log(world.rt, job) and FAKE not in job_log(world.rt, job)


def test_last_checks_returns_the_latest_row_per_name(world):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    world.run()
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    world.check()  # a refused value is only re-tried by a manual check
    got = cv.last_checks(world.rt.db, "withsec")
    assert set(got) == {"pw"} and got["pw"]["verdict"] == "accepted" and got["pw"]["ts"]


def test_last_checks_drops_a_check_of_an_earlier_value(world):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401), fixed=Verdict("accepted", "ok", 200))
    world.run()
    with world.rt.db.transaction() as conn:  # the value changed after the check (a rotation or a new entry)
        conn.execute("UPDATE secrets_index SET rotated_at = '2999-01-01T00:00:00Z' WHERE name = 'withsec.pw'")
    got = cv.last_checks(world.rt.db, "withsec")
    assert "pw" not in got and got["fixed"]["verdict"] == "accepted"


def test_a_refused_value_is_never_retried_automatically(world):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401), fixed=Verdict("accepted", "ok", 200))
    world.run()
    assert len(world.calls) == 1 and len(rows(world.rt)) == 2
    job = world.run()  # automatic (post-deploy, daily): no hook run, so no request; nothing new recorded
    assert len(world.calls) == 1 and len(rows(world.rt)) == 2
    text = job_log(world.rt, job)
    assert "withsec pw: skipped: already rejected, rotate or re-check after fixing" in text
    assert "fixed" not in text and FAKE not in text
    assert world.meta("pw").in_use is False and world.meta("fixed").in_use is True
    got = {r["name"]: (r["verdict"], r["reason"]) for r in cv.verify_app(_ctx(world), "withsec")}
    assert got == {"pw": ("rejected", "login refused"), "fixed": ("unknown", cv.BLOCKED),
                   "made": ("unknown", cv.BLOCKED)}  # fmt: skip
    assert len(world.calls) == 1


def _ctx(world):
    logged = []
    return SimpleNamespace(runtime=world.rt, job_id=0, log=logged.append)


def test_a_manual_check_makes_exactly_one_fresh_attempt(world):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    world.run()
    world.check()
    assert len(world.calls) == 2 and len(rows(world.rt)) == 2  # one more hook run, its verdict recorded
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    world.check()
    assert len(world.calls) == 3 and world.meta("pw").in_use is True
    world.run()  # accepted now: automatic runs check it again
    assert len(world.calls) == 4


def test_a_new_value_clears_the_block(world):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    world.run()
    with world.rt.db.transaction() as conn:  # a rotation or an entered value: rotated_at moves past the check
        conn.execute("UPDATE secrets_index SET rotated_at = '2999-01-01T00:00:00Z' WHERE name = 'withsec.pw'")
    world.run()
    assert len(world.calls) == 2


def test_request_dedupes_against_a_queued_equal_or_wider_run(world):
    first = cv.request(world.rt, "withsec", actor="operator")
    assert cv.request(world.rt, "withsec", actor="operator") == first
    wide = cv.request(world.rt, None, actor="operator")
    assert wide != first  # wider: queued
    assert cv.request(world.rt, "other", actor="operator") == wide  # covered by the queued all-apps run
    assert world.rt.db.connection().execute("SELECT COUNT(*) FROM jobs WHERE kind = ?", (cv.KIND,)).fetchone()[0] == 2
    forced = cv.request(world.rt, "withsec", actor="operator", manual=True)
    assert forced not in (first, wide)  # a queued automatic run never stands in for a manual check
    assert cv.request(world.rt, "withsec", actor="operator", manual=True) == forced
    assert cv.request(world.rt, "withsec", actor="system") == first  # a manual run covers an automatic one


def test_the_job_takes_no_lock_and_no_app(world):
    jid = cv.request(world.rt, "withsec", actor="operator")
    job = world.rt.runner.get(jid)
    assert job.app_id is None  # never makes the app look busy to a deploy
    from stackhull.core import jobs

    assert jobs._KINDS[cv.KIND].locks({"app": "withsec"}, world.rt) == []


@pytest.mark.parametrize("kind", cv.TRIGGERS)
def test_the_listener_queues_a_check_after_each_successful_deploy(world, monkeypatch, kind):
    jid = world.rt.runner.submit(kind, {"app": "withsec"}, app_id="withsec", actor="operator")
    sub = []
    monkeypatch.setattr(cv, "request", lambda rt, app, *, actor: sub.append((app, actor)))
    listener = cv._after_deploy(world.rt)
    listener(JobEvent(jid, "log", {}))
    listener(JobEvent(jid, "status", {"status": "failed"}))
    assert sub == []
    listener(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == [("withsec", "system")]


def test_the_listener_ignores_other_kinds_apps_without_a_verifier_and_errors(world, monkeypatch):
    sub = []
    monkeypatch.setattr(cv, "request", lambda rt, app, *, actor: sub.append(app))
    listener = cv._after_deploy(world.rt)
    for kind, app in (("app.stop", "withsec"), ("app.redeploy", "plain")):
        jid = world.rt.runner.submit(kind, {"app": app}, app_id=app, actor="operator")
        listener(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == []
    listener(JobEvent(999999, "status", {"status": "succeeded"}))  # an unknown job never raises


def test_an_install_with_requires_checks_every_app(world, monkeypatch):
    jid = world.rt.runner.submit("app.install", {"app": "plain", "with_requires": True}, app_id="plain", actor="operator")
    sub = []
    monkeypatch.setattr(cv, "request", lambda rt, app, *, actor: sub.append(app))
    cv._after_deploy(world.rt)(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == [None]


def test_a_redeploy_with_no_changes_still_triggers_a_check(world, monkeypatch):
    """The 'no changes' redeploy returns early but still succeeds: the listener only sees the status."""
    jid = world.rt.runner.submit("app.redeploy", {"app": "withsec"}, app_id="withsec", actor="operator")
    world.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (jid,))
    sub = []
    monkeypatch.setattr(cv, "request", lambda rt, app, *, actor: sub.append(app))
    cv._after_deploy(world.rt)(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == ["withsec"]


def test_the_schedule_runs_daily_and_checks_every_app(world, monkeypatch):
    got = {}
    cv.register_schedule(SimpleNamespace(register=lambda name, every, fn: got.update(n=name, e=every, f=fn)))
    assert got["n"] == cv.KIND and got["e"].at == cv.DAILY_AT
    sub = []
    monkeypatch.setattr(cv, "request", lambda rt, app, *, actor: sub.append((app, actor)))
    got["f"](world.rt)
    assert sub == [(None, "scheduler")]


def test_status_class():
    assert cv.status_class(401) == "4xx" and cv.status_class(204) == "2xx"
    assert cv.status_class(None) is None and cv.status_class("401") is None and cv.status_class(99) is None


# -- #31: a stored value that stopped working is reported ----------------------------------------------------------


@pytest.fixture
def sunk(monkeypatch):
    from stackhull.notify import events

    got = []
    monkeypatch.setattr(events, "emit", lambda event, **f: got.append((event, f)))
    return got


def test_an_automatic_refusal_sends_one_credential_rejected_notice(world, sunk):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401), fixed=Verdict("accepted", "ok", 200))
    world.run()
    assert sunk == [("credential_rejected", {"app": "withsec", "name": "pw", "status": "4xx"})]
    assert FAKE not in str(sunk)
    world.run()  # the next automatic run sends no login for a refused value, so no second notice either
    assert len(sunk) == 1


def test_a_manual_check_reports_in_the_job_not_as_a_notice(world, sunk):
    world.answer = answer(pw=Verdict("rejected", "login refused", 401))
    world.check()
    assert sunk == [] and rows(world.rt)[0]["verdict"] == "rejected"


def test_a_link_scoped_sync_of_the_app_is_waited_for(world, monkeypatch):
    """A sync for one link restarts its two apps, so a check waits for it like an app-scoped one."""
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('withsec', 'other', 'api', 'auto', 'ok')"
    )
    conn.commit()
    link_id = conn.execute("SELECT id FROM links").fetchone()["id"]
    sync = reconcile.request_sync(world.rt, {"link_id": link_id}, actor="operator")
    assert not conn.execute("SELECT app_id FROM jobs WHERE id = ?", (sync,)).fetchone()["app_id"]
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)  # the link worker finishes while the check waits
            world.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync,))
            world.rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = world.check()
    assert ticked, job_log(world.rt, job)
    assert rows(world.rt)[0]["verdict"] == "accepted"


def test_a_link_sync_that_never_finishes_skips_the_check_as_busy(world, monkeypatch):
    # B1 bounds the wait: a sync that never ends keeps the check from parking a worker behind it forever.
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('other', 'withsec', 'api', 'auto', 'ok')"
    )
    conn.commit()
    reconcile.request_sync(world.rt, {"provider": "withsec"}, actor="system")
    monkeypatch.setattr(cv, "LINK_WAIT_S", 0.0)
    job = world.check()
    assert job.status == "succeeded" and not rows(world.rt)
    assert "not checked" in job_log(world.rt, job)


def test_a_link_scoped_sync_of_another_link_is_not_waited_for(world, monkeypatch):
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('otherone', 'othertwo', 'api', 'auto', 'ok')"
    )
    conn.commit()
    link_id = conn.execute("SELECT id FROM links").fetchone()["id"]
    sync = reconcile.request_sync(world.rt, {"link_id": link_id}, actor="operator")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    monkeypatch.setattr(cv.time, "sleep", lambda s: pytest.fail("the check waited for another link's sync"))
    job = world.check()
    assert job.status == "succeeded"
    conn.execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync,))
    conn.commit()
    assert rows(world.rt)[0]["verdict"] == "accepted"


def test_an_unscoped_sync_of_apps_without_links_is_not_waited_for(world, monkeypatch):
    # a full sync iterates the stored links, so an app no link names is not restarted by it.
    from stackhull.links import reconcile

    reconcile.request_sync(world.rt, actor="system")  # every link; withsec has none
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    monkeypatch.setattr(cv.time, "sleep", lambda s: pytest.fail("the check waited for an unscoped sync"))
    job = world.check()
    assert job.status == "succeeded" and rows(world.rt)[0]["verdict"] == "accepted"


def test_an_unscoped_sync_of_an_app_with_a_link_is_waited_for(world, monkeypatch):
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('withsec', 'other', 'api', 'auto', 'ok')"
    )
    conn.commit()
    sync = reconcile.request_sync(world.rt, actor="system")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)  # the sync finishes while the check waits
            world.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync,))
            world.rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = world.check()
    assert ticked, job_log(world.rt, job)
    assert rows(world.rt)[0]["verdict"] == "accepted"


def test_a_sync_scoped_to_the_provider_is_waited_for_by_its_consumer(world, monkeypatch):
    # S2'': a provider-scoped (or app-scoped) sync restarts a consumer whose link hook wrote files, so the
    # consumer's check waits too -- otherwise a good value is logged in beside the restart and reads as rejected.
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('withsec', 'other', 'api', 'auto', 'ok')"
    )
    conn.commit()
    sync = reconcile.request_sync(world.rt, {"provider": "other"}, actor="system")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)  # the provider's sync finishes while the consumer's check waits
            world.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync,))
            world.rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = world.check()
    assert ticked, job_log(world.rt, job)
    assert rows(world.rt)[0]["verdict"] == "accepted"


def test_a_sync_scoped_to_the_consumer_is_waited_for_by_its_provider(world, monkeypatch):
    # an app-scoped sync configures that app's rows, and a provider's ``configure`` hook can cycle it, so the
    # provider's check waits too.
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('other', 'withsec', 'api', 'auto', 'ok')"
    )
    conn.commit()
    sync = reconcile.request_sync(world.rt, {"app": "other"}, actor="operator")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)  # the consumer's sync finishes while its provider's check waits
            world.rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync,))
            world.rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = world.check()
    assert ticked, job_log(world.rt, job)
    assert rows(world.rt)[0]["verdict"] == "accepted"


def test_a_consumer_on_an_off_link_does_not_wait_for_the_provider_sync(world, monkeypatch):
    # a link that is off is not re-synced, so it restarts nothing and must not hold the check.
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('withsec', 'other', 'api', 'off', 'ok')"
    )
    conn.commit()
    reconcile.request_sync(world.rt, {"provider": "other"}, actor="system")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    monkeypatch.setattr(cv.time, "sleep", lambda s: pytest.fail("the check waited for an off link's sync"))
    job = world.check()
    assert job.status == "succeeded" and rows(world.rt)[0]["verdict"] == "accepted"


def test_a_sync_scoped_to_an_unrelated_app_is_not_waited_for(world, monkeypatch):
    from stackhull.links import reconcile

    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('otherone', 'othertwo', 'api', 'auto', 'ok')"
    )
    conn.commit()
    reconcile.request_sync(world.rt, {"app": "otherone"}, actor="operator")
    world.answer = answer(pw=Verdict("accepted", "login accepted", 200))
    monkeypatch.setattr(cv.time, "sleep", lambda s: pytest.fail("the check waited for an unrelated app's sync"))
    job = world.check()
    assert job.status == "succeeded" and rows(world.rt)[0]["verdict"] == "accepted"


def test_a_value_held_after_a_refusal_does_not_wait_for_a_sync(world, monkeypatch):
    # the refusal check runs before the wait: a refused value sends no login anyway, so it must not wait.
    from stackhull.links import reconcile

    world.answer = answer(pw=Verdict("rejected", "login refused", 401), fixed=Verdict("accepted", "ok", 200))
    world.run()
    conn = world.rt.db.connection()
    conn.execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('other', 'withsec', 'api', 'auto', 'ok')"
    )
    conn.commit()
    reconcile.request_sync(world.rt, {"provider": "withsec"}, actor="system")
    monkeypatch.setattr(cv.time, "sleep", lambda s: pytest.fail("a refused value waited for a sync"))
    got = {r["name"]: r["verdict"] for r in cv.verify_app(_ctx(world), "withsec")}
    assert got == {"pw": "rejected", "fixed": "unknown", "made": "unknown"}
