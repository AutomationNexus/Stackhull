"""The Exchange toggle hook, the ``stalwart.exchange`` job, the role-step back-off and the failure row."""

from __future__ import annotations

import time

import pytest
from _links_helpers import LinkCtx
from test_stalwart_exchange import MANUAL, existing, marker, role_helpers, rows
from test_stalwart_hooks import phase

from stackhull.apps import stalwart_exchange as sx
from stackhull.apps.stalwart_upgrade import job
from stackhull.core import jobs, redaction
from stackhull.updates import selfrollback

FAIL = "cs-role-permissions-failed"


def put_failure(env, age, attempts=1):
    path = env.dir("stalwart") / "g1" / "etc" / FAIL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{int(time.time() - age)} {attempts}\n", encoding="utf-8")
    return path


def break_helper(env, monkeypatch):
    from test_stalwart_exchange import break_role_helper

    break_role_helper(env, monkeypatch)


def test_enable_runs_the_role_step_first_then_sets_the_flag_and_restarts(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    res = phase(env, "exchange", True, mode="reconcile")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and marker(env) == "1.2"
    assert fake.single["Exchange"]["enable"] is True and fake.set_calls["Exchange"] == 1
    assert env.rt.docker.containers["cs-stalwart"].status == "running"


def test_enable_with_old_roles_writes_nothing_and_says_the_manual_fix(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, marker="1.2")  # the marker claims done, the roles are old
    fake.roles_current = False
    res = phase(env, "exchange", True, mode="reconcile")
    assert not res.ok and MANUAL in res.message
    assert "Exchange" not in fake.set_calls and fake.single["Exchange"]["enable"] is False


def test_enable_twice_changes_and_restarts_nothing_the_second_time(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, roles=True, marker="1.2")
    assert phase(env, "exchange", True, mode="reconcile").ok
    restarts = len(env.rt.docker.restarts) if hasattr(env.rt.docker, "restarts") else None
    assert phase(env, "exchange", True, mode="reconcile").ok
    assert fake.set_calls["Exchange"] == 1
    assert restarts is None or len(env.rt.docker.restarts) == restarts


def test_disable_turns_it_off_and_a_second_disable_is_a_no_op(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, roles=True, marker="1.2")
    assert phase(env, "exchange", True, mode="reconcile").ok
    assert phase(env, "exchange", False, mode="reconcile").ok
    assert fake.single["Exchange"]["enable"] is False and fake.set_calls["Exchange"] == 2
    assert phase(env, "exchange", False, mode="reconcile").ok and fake.set_calls["Exchange"] == 2


def test_exchange_status_reads_the_flag_and_the_marker_in_check_mode(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, roles=True, marker="1.2")
    res = phase(env, "exchange_status", mode="check")
    assert res.ok, res.message
    assert res.value["enabled"] is False and res.value["roles_current"] is True and res.value["role_failure"] is None
    assert fake.set_calls == {}


def test_the_job_is_registered_with_the_app_lock_and_is_classified_safe():
    assert sx.KIND in jobs._KINDS and jobs._KINDS[sx.KIND].locks(None, None) == ["app:stalwart"]
    assert "stalwart.exchange" not in selfrollback.SAFE_JOBS  # it mutates live state, so it is conditional
    assert "stalwart.exchange" in selfrollback.CONDITIONALLY_SAFE


# ---- the back-off --------------------------------------------------------------------------------------


def test_a_failed_role_step_is_not_retried_by_a_reconcile_within_the_backoff(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    break_helper(env, monkeypatch)
    assert phase(env, "configure", mode="reconcile").ok
    assert (env.dir("stalwart") / "g1" / "etc" / FAIL).exists()
    before = len(env.rt.docker.containers)
    assert phase(env, "configure", mode="reconcile").ok
    assert len(rows(env, "hook.stalwart.role_migration_failed")) == 1 and len(env.rt.docker.containers) == before


def test_an_expired_backoff_retries_and_a_success_clears_the_failure(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    path = put_failure(env, age=3 * 86400, attempts=1)
    assert phase(env, "configure", mode="reconcile").ok
    assert marker(env) == "1.2" and len(role_helpers(env)) == 1
    assert not path.exists() or not path.read_text(encoding="utf-8").strip()


def test_an_operator_initiated_configure_ignores_the_backoff(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    put_failure(env, age=10, attempts=3)
    assert phase(env, "configure", mode="redeploy").ok
    assert marker(env) == "1.2" and len(role_helpers(env)) == 1


def test_the_backoff_grows_and_is_bounded(pilot, monkeypatch):
    from stackhull.apps.stalwart import hooks

    mod = hooks if hasattr(hooks, "_wait_after") else None
    if mod is None:
        pytest.skip("hooks are loaded by path")
    assert [mod._wait_after(n) for n in (1, 2, 3)] == [3600, 7200, 14400] and mod._wait_after(40) == 86400


# ---- the failure row-------------------------------------------------------------------------------------------


def test_a_main_that_does_not_answer_after_the_helper_is_a_recorded_failure(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    from stackhull.lifecycle import hookctx

    real, calls = hookctx.Http.wait_ready, []

    def wait(self, path="/", wait=120.0):
        calls.extend([path] if fake.migrations else [])
        if len(calls) >= 1:  # the helper is gone (migrated): the real app does not answer
            raise OSError("down")
        return real(self, path, wait)

    monkeypatch.setattr(hookctx.Http, "wait_ready", wait)
    assert phase(env, "configure", mode="reconcile").ok  # a configure still never fails
    (row,) = rows(env, "hook.stalwart.role_migration_failed")
    assert "did not answer again" in row.detail["reason"] and marker(env) is None
    assert (env.dir("stalwart") / "g1" / "etc" / FAIL).exists()


def test_the_failure_row_is_distinct_and_carries_no_secret(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    break_helper(env, monkeypatch)
    jctx = LinkCtx(env.rt)
    from stackhull.lifecycle import hookctx

    assert hookctx.run_phase(jctx, "stalwart", "configure", mode="reconcile").ok
    (row,) = rows(env, "hook.stalwart.role_migration_failed")
    assert set(row.detail) >= {"attempts", "retry_in", "reason", "retry"} and not rows(env, "hook.failed")
    assert redaction.redact(str(row.detail)) == str(row.detail)


# ---- the real hook through _roles ------------------------------------------------------------------


def test_roles_runs_the_real_post_update_hook_and_reads_the_marker_afresh(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    jctx = LinkCtx(env.rt)
    assert job._roles(jctx) == ""
    assert marker(env) == "1.2" and fake.migrations == 1
    assert job._roles(jctx) == "" and fake.migrations == 1  # the marker (re-read) makes the second run a no-op


def test_roles_returns_the_verdict_note_when_the_real_step_fails(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    break_helper(env, monkeypatch)
    jctx = LinkCtx(env.rt)
    note = job._roles(jctx)
    assert note.startswith("; role permissions NOT migrated: ") and "admin UI" in note


# ---- fix round 1 ----------------------------------------------------------------------------------------


def test_enable_on_a_release_before_1_2_refuses_before_any_helper_boot(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.1.1")
    res = phase(env, "exchange", True, mode="reconcile")
    assert not res.ok and "Stalwart 1.2 is needed for Exchange" in res.message and "cs update stalwart" in res.message
    assert phase(env, "exchange", False, mode="reconcile").message == res.message  # disable refuses too
    assert not role_helpers(env) and marker(env) is None and not rows(env, "hook.stalwart.role_migration")


def test_status_on_a_release_before_1_2_is_not_applicable(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.1.1")
    res = phase(env, "exchange_status", mode="check")
    assert res.ok and res.value["applicable"] is False and res.value["roles_current"] is False


def test_a_future_or_broken_failure_marker_is_bounded(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    put_failure(env, age=-10 * 365 * 86400)  # a clock ten years ahead
    res = phase(env, "exchange_status", mode="check")
    assert res.ok and 0 < res.value["role_failure"]["retry_in"] <= 86400
    path = env.dir("stalwart") / "g1" / "etc" / FAIL
    path.write_text("nan 3\n", encoding="utf-8")
    assert phase(env, "exchange_status", mode="check").ok and phase(env, "configure", mode="reconcile").ok


def test_the_status_probe_survives_a_stalwart_that_does_not_answer(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, roles=True, marker="1.2")
    fake = existing(env, monkeypatch, roles=True, marker="1.2")
    fake.single["Exchange"]["enable"] = True
    from stackhull.lifecycle import hookctx

    real = hookctx.Http.get

    def get(self, path, **kw):
        if path.startswith("/autodiscover"):
            raise OSError("mid-restart")
        return real(self, path, **kw)

    monkeypatch.setattr(hookctx.Http, "get", get)
    res = phase(env, "exchange_status", mode="check")
    assert res.ok and res.value["autodiscover"] == "unreachable" and not rows(env, "hook.failed")


def test_a_role_failure_offers_a_notification(pilot, monkeypatch):
    import types

    from stackhull.lifecycle import hookctx
    from stackhull.notify import events

    assert "role_migration_failed" in events.EVENTS
    env = pilot("stalwart")
    existing(env, monkeypatch)
    break_helper(env, monkeypatch)
    seen = []
    fake = types.ModuleType("stackhull.notify.events")
    fake.emit = lambda event, **kw: seen.append((event, kw))
    fake.EVENTS = events.EVENTS
    import stackhull.notify as notif

    monkeypatch.setattr(notif, "events", fake)
    assert hookctx.run_phase(LinkCtx(env.rt), "stalwart", "configure", mode="reconcile").ok
    assert seen == [("role_migration_failed", {"app": "stalwart", "attempts": "1"})]


def _cond_rows():
    import sqlite3

    from stackhull.updates import selfrollback

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE activity (id INTEGER PRIMARY KEY, ts TEXT, action TEXT, detail_json TEXT)")
    return conn, selfrollback


def test_the_exchange_predicate_refuses_while_exchange_is_on_and_passes_after_a_disable():
    conn, sr = _cond_rows()
    import json

    conn.execute("INSERT INTO activity (ts, action, detail_json) VALUES ('2026-12-05T00:00:00Z', ?, ?)",
                 ("hook.stalwart.exchange", json.dumps({"enabled": True})))
    assert "exchange disable" in sr._stalwart_exchange_safe(conn, "2026-12-01T00:00:00Z")
    conn.execute("INSERT INTO activity (ts, action, detail_json) VALUES ('2026-12-05T01:00:00Z', ?, ?)",
                 ("hook.stalwart.exchange", json.dumps({"enabled": False})))
    assert sr._stalwart_exchange_safe(conn, "2026-12-01T00:00:00Z") is None
    conn.execute("INSERT INTO activity (ts, action, detail_json) VALUES ('2026-12-05T02:00:00Z', ?, ?)",
                 ("hook.stalwart.exchange", "{not json"))
    assert sr._stalwart_exchange_safe(conn, "2026-12-01T00:00:00Z")  # a row it cannot read fails closed


def test_exchange_status_says_the_roles_are_not_current_when_the_marker_predates_the_running_release(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.4", roles=True, marker="1.2")
    assert phase(env, "exchange_status", mode="check").value["roles_current"] is False
    (env.dir("stalwart") / "g1" / "etc" / "cs-role-permissions").write_text("1.2.4\n", encoding="utf-8")
    assert phase(env, "exchange_status", mode="check").value["roles_current"] is True


def test_enable_on_1_2_4_with_the_1_2_marker_runs_the_step_first(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag="v1.2.4", marker="1.2")
    res = phase(env, "exchange", True, mode="reconcile")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and marker(env) == "1.2.4" and fake.set_calls["Exchange"] == 1
