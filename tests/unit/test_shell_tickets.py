"""The shell toggle, the exec ticket route and the ticket store."""

from __future__ import annotations

import threading
import time

import pytest
from _shell_helpers import Shell

from stackhull.api.shell_sessions import IDLE_LIMIT, MAX_TICKETS, TICKET_TTL, ShellSessions
from stackhull.docker.fake import FakeTty


@pytest.fixture
def sh(cli, monkeypatch, cheap_hash):
    s = Shell(cli, monkeypatch)
    yield s
    s.mgr.close_all("error")


def test_shell_off_by_default(sh):
    assert sh.rt.settings.auth.shell_enabled is False
    r = sh.ticket()
    assert (r.status_code, r.json()["code"]) == (403, "shell_disabled")


def test_turning_the_shell_on_needs_a_recent_reauth_and_writes_a_row(sh):
    sh.clock.advance(seconds=400)
    r = sh.browser.request("PUT", "/api/settings/auth", json={"shell_enabled": True})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert sh.rt.settings.auth.shell_enabled is False
    assert sh.browser.post("/api/auth/reauth", {"password": "fake-password-for-tests-1"}).status_code == 200
    sh.turn_on()
    assert sh.rt.settings.auth.shell_enabled is True
    row = sh.audit("settings.update")[-1]
    assert row["actor"] == "operator" and "shell_enabled" in str(row["detail"])


@pytest.mark.parametrize("key", ["reauth_window", "session_ttl", "session_idle"])
def test_changing_the_session_policy_needs_a_recent_reauth(sh, key):
    """A stolen cookie must not widen the re-auth window (or the session) for itself."""
    sh.clock.advance(seconds=400)
    before = getattr(sh.rt.settings.auth, key)
    r = sh.browser.request("PUT", "/api/settings/auth", json={key: 3000})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert getattr(sh.rt.settings.auth, key) == before
    # the panel sends every field on save: an unchanged value stays free
    assert sh.browser.request("PUT", "/api/settings/auth", json={key: before}).status_code == 200
    assert sh.browser.post("/api/auth/reauth", {"password": "fake-password-for-tests-1"}).status_code == 200
    assert sh.browser.request("PUT", "/api/settings/auth", json={key: 3000}).status_code == 200
    assert getattr(sh.rt.settings.auth, key) == 3000


@pytest.mark.parametrize(("key", "cap"), [("reauth_window", 3600), ("session_idle", 7 * 86400),
                                          ("session_ttl", 90 * 86400)])  # fmt: skip
def test_the_session_policy_is_capped(sh, key, cap):
    assert sh.browser.request("PUT", "/api/settings/auth", json={key: cap}).status_code == 200  # a fresh login
    for value in (cap + 1, 10**9):
        r = sh.browser.request("PUT", "/api/settings/auth", json={key: value})
        assert (r.status_code, r.json()["code"]) == (422, "validation_error")
        assert key in str(r.json()["detail"]["errors"][0]["loc"])
    assert getattr(sh.rt.settings.auth, key) == cap


def test_a_stored_value_above_its_cap_is_clamped_on_read_and_doctor_warns(sh):
    import json

    from stackhull.core import totp

    assert totp.check_session_caps(sh.rt.check_context) is None
    with sh.rt.db.transaction() as conn:  # an old row from before the caps
        conn.execute("INSERT INTO settings(key, value_json, updated_at) VALUES ('auth', ?, '') "
                     "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json",
                     (json.dumps({"reauth_window": 10**9, "shell_enabled": False}),))  # fmt: skip
    assert sh.rt.store.get("auth").reauth_window == 3600
    res = totp.check_session_caps(sh.rt.check_context)
    assert (res.id, res.status, res.data["keys"]) == ("auth.session_caps", "warn", ["reauth_window"])
    assert sh.browser.get("/api/settings/auth").json()["values"]["reauth_window"] == 3600
    # saving the clamped value back is no change, so it needs no re-auth, and it ends the warning
    sh.clock.advance(seconds=4000)
    assert sh.browser.request("PUT", "/api/settings/auth", json={"reauth_window": 3600}).status_code == 200
    assert totp.check_session_caps(sh.rt.check_context) is None


def test_turning_the_shell_off_and_unchanged_keys_need_no_reauth(sh):
    sh.turn_on()
    sh.clock.advance(seconds=400)
    assert sh.browser.request("PUT", "/api/settings/auth", json={"reauth_window": 300}).status_code == 200
    assert sh.browser.request("PUT", "/api/settings/auth", json={"shell_enabled": False}).status_code == 200


def test_the_ticket_route_needs_csrf_and_a_recent_reauth(sh):
    sh.turn_on()
    r = sh.browser.post("/api/apps/web/exec/ticket", {"container": "main"}, csrf=False)
    assert r.status_code == 403 and "ticket" not in r.text
    sh.clock.advance(seconds=400)
    r = sh.ticket()
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")


def test_the_local_token_has_no_panel_login_to_bind_a_ticket_to(sh):
    sh.turn_on()
    r = sh.api.client().post("/api/apps/web/exec/ticket", json={"container": "main"})
    assert r.status_code == 403


def test_a_ticket_response_names_the_risks_of_the_container(sh):
    sh.turn_on()
    body = sh.ticket().json()
    assert set(body) == {"ticket", "expires_in", "risky", "risks"}
    assert (body["expires_in"], body["risky"], body["risks"]) == (30, False, [])
    sh.rt.docker.add_container(
        "cs-web-risky", labels={"cs.managed": "true"}, inspect_extra={
            "HostConfig": {"Privileged": True, "CapAdd": ["NET_ADMIN"]},
            "Mounts": [{"Source": "/var/run/docker.sock"}]})  # fmt: skip
    from stackhull.api.routers.exec import _risks

    assert _risks(sh.rt.docker.inspect_container("cs-web-risky")) == ["privileged", "net_admin", "docker_sock"]
    assert _risks({"HostConfig": {"Binds": ["/var/run/docker.sock:/s"]}}) == ["docker_sock"]
    assert _risks(None) == []


def test_the_ticket_route_refuses_unknown_targets(sh):
    sh.turn_on()
    assert sh.ticket("nope").status_code == 404  # no such container
    assert sh.ticket("main", "ghost").status_code == 404  # no such app
    assert sh.ticket("main", "idle").status_code == 404  # a known app that is not installed


def test_shell_refuses_manager_container(sh):
    sh.turn_on()
    for key in ("stackhull", "manager", "stray", "../cs-idle", "web"):
        r = sh.ticket(key)
        assert r.status_code == 404, key
    assert sh.ticket("main").status_code == 200  # the one real target
    assert sh.ticket("db").status_code == 200  # and a sidecar of the same app


def test_tickets_are_single_use_and_bound():
    now = [100.0]
    mgr = ShellSessions(clock=lambda: now[0])
    t = mgr.issue("sess", "web", "cs-web")
    assert mgr.redeem(t, "sess", "web", "cs-web") is True
    assert mgr.redeem(t, "sess", "web", "cs-web") is False  # spent
    for other in (("s2", "web", "cs-web"), ("sess", "web", "cs-web-db"), ("sess", "idle", "cs-web")):
        t = mgr.issue("sess", "web", "cs-web")
        assert mgr.redeem(t, *other) is False
        assert mgr.redeem(t, "sess", "web", "cs-web") is False  # a wrong try spends it too


def test_tickets_expire_after_thirty_seconds_and_are_random():
    now = [100.0]
    mgr = ShellSessions(clock=lambda: now[0])
    assert TICKET_TTL == 30
    t = mgr.issue("s", "web", "cs-web")
    now[0] += 29.9
    assert mgr.redeem(t, "s", "web", "cs-web") is True
    t2, t3 = mgr.issue("s", "web", "cs-web"), mgr.issue("s", "web", "cs-web")
    assert t2 != t3 and len(t2) >= 40
    now[0] += 30.1
    assert mgr.redeem(t2, "s", "web", "cs-web") is False and mgr.redeem("", "s", "web", "cs-web") is False


def test_the_ticket_store_is_bounded_and_memory_only(sh):
    mgr = ShellSessions()
    first = mgr.issue("s", "web", "cs-web")
    for _ in range(MAX_TICKETS):
        mgr.issue("s", "web", "cs-web")
    assert len(mgr._tickets) <= MAX_TICKETS and mgr.redeem(first, "s", "web", "cs-web") is False
    sh.turn_on()
    ticket = sh.ticket().json()["ticket"]
    rows = sh.rt.db.connection().execute("SELECT * FROM activity").fetchall()
    assert ticket not in " ".join(str(tuple(r)) for r in rows)


def test_a_shell_opened_after_close_all_is_still_swept():
    """Turning the shell off stops the sweeper; the next shell must get a new one, or no limit applies."""
    now = [1000.0]
    mgr = ShellSessions(clock=lambda: now[0], tick=0.01)
    hooks = {"check": lambda: None, "output": lambda _d: True, "closed": lambda: None,
             "audit": lambda _a, _d: None}  # fmt: skip
    mgr.admit({"app": "web"}, **hooks)
    mgr.close_all("disabled")
    live = mgr.admit({"app": "web"}, **hooks)
    now[0] += IDLE_LIMIT + 1
    deadline = time.monotonic() + 3
    while live.reason is None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert live.reason == "idle"
    mgr.close_all("error")


@pytest.mark.parametrize("finished", [True, False])
def test_a_shell_closed_while_its_exec_is_being_created_never_runs(finished):
    """``admit`` takes the slot before the exec exists; a close in that gap must still end the exec."""
    mgr = ShellSessions(tick=0.01)
    rows = []
    hooks = {"check": lambda: None, "output": lambda _d: True, "closed": lambda: None,
             "audit": lambda a, _d: rows.append(a)}  # fmt: skip
    live = mgr.admit({"app": "web"}, **hooks)
    if finished:
        mgr.close_all("disabled")  # the toggle turned off: close and finish before the exec returns
    else:
        live.close("disabled")  # the sweeper: close only, the route finishes later
    tty = FakeTty("cs-web", ["sh"], None)
    live.start(tty)
    live.finish()
    assert tty.closed and tty.exited()
    assert all(not t.is_alive() for t in live._threads)
    assert rows == [] and not mgr.live()  # it never ran, so neither an open nor a close row
    mgr.close_all("error")


def test_a_shell_closed_before_its_threads_start_finishes_cleanly():
    """The toggle can turn off after the exec attaches but before ``start`` runs the threads."""
    mgr = ShellSessions(tick=0.01)
    rows, opening, release = [], threading.Event(), threading.Event()

    def audit(action, _data):
        rows.append(action)
        if action == "shell.open":
            opening.set()
            release.wait(5)

    hooks = {"check": lambda: None, "output": lambda _d: True, "closed": lambda: None, "audit": audit}
    live = mgr.admit({"app": "web"}, **hooks)
    tty = FakeTty("cs-web", ["sh"], None)
    starter = threading.Thread(target=live.start, args=(tty,))
    starter.start()
    assert opening.wait(5)  # the exec is attached, the threads are not started yet
    closer = threading.Thread(target=mgr.close_all, args=("disabled",))
    closer.start()
    time.sleep(0.05)
    release.set()
    closer.join(10)
    starter.join(5)
    assert not closer.is_alive() and tty.closed
    assert all(not t.is_alive() for t in live._threads)
    assert rows == ["shell.open", "shell.close"] and not mgr.live()
