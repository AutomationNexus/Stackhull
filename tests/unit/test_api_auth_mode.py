"""``PUT /api/apps/{id}/auth-mode`` (re-auth, allowed set, the login check, one call, one row)."""

from __future__ import annotations

import pytest
from _auth_helpers import Browser, freeze, setup_admin
from _panel_helpers import install

from stackhull.lifecycle import edge, login_guard, records

PATH = "/api/apps/login/auth-mode"


@pytest.fixture
def calls(monkeypatch, papi):
    """Record ``set_app_edge`` calls and apply the auth change to the row."""
    seen = []

    def fake(ctx, app_id, *, exposure=None, auth=None):
        seen.append((app_id, auth))
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = ? WHERE id = ?", (auth, app_id))

    monkeypatch.setattr(edge, "set_app_edge", fake)
    return seen


def answer(monkeypatch, status):
    got = None if status is None else (status, {})
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: got)


def rows(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = 'app.auth_mode'")]


def test_no_session_csrf_or_fresh_reauth_is_refused(papi, monkeypatch):
    install(papi.rt, "login")
    assert papi.client(token=False).put(PATH, json={"mode": "sso"}).status_code == 401
    setup_admin(papi)
    clock = freeze(monkeypatch)
    b = Browser(papi)
    b.login()
    r = b.request("PUT", PATH, csrf=False, json={"mode": "sso"})
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")
    clock.advance(seconds=400)
    r = b.request("PUT", PATH, json={"mode": "sso"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert rows(papi.rt) == []


def test_a_mode_outside_the_allowed_set_is_a_field_error_and_changes_nothing(papi, calls):
    install(papi.rt, "ssoonly")
    r = papi.client().put("/api/apps/ssoonly/auth-mode", json={"mode": "app"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["mode"]
    install(papi.rt, "plain")  # no own login: app is never allowed
    assert papi.client().put("/api/apps/plain/auth-mode", json={"mode": "app"}).status_code == 422
    assert papi.client().put("/api/apps/plain/auth-mode", json={"mode": "x", "y": 1}).status_code == 422
    assert calls == [] and rows(papi.rt) == []


def test_an_unknown_or_not_installed_app_is_refused(papi, calls):
    assert papi.client().put("/api/apps/nope/auth-mode", json={"mode": "sso"}).status_code == 404
    assert papi.client().put(PATH, json={"mode": "sso"}).status_code == 409


def test_a_valid_switch_calls_set_app_edge_once_and_writes_one_row(papi, calls):
    install(papi.rt, "login", auth_mode="app")
    r = papi.client().put(PATH, json={"mode": "sso"})
    assert r.status_code == 200, r.text
    assert r.json() == {"app": "login", "auth_mode": "sso", "exposure": "lan"}
    assert calls == [("login", "sso")]
    got = rows(papi.rt)
    assert len(got) == 1 and got[0]["actor"] == "operator" and got[0]["target"] == "login"


def test_a_repeat_of_the_current_mode_is_a_no_op(papi, calls):
    install(papi.rt, "login", auth_mode="app")
    r = papi.client().put(PATH, json={"mode": "app"})
    assert r.status_code == 200 and r.json()["auth_mode"] == "app"
    assert calls == [] and rows(papi.rt) == []


@pytest.mark.parametrize("status", [200, None])
def test_app_mode_needs_the_login_to_be_on(papi, calls, monkeypatch, status):
    install(papi.rt, "login", auth_mode="sso")
    answer(monkeypatch, status)  # 2xx = the login is off; no answer = could not be checked
    r = papi.client().put(PATH, json={"mode": "app"})
    assert (r.status_code, r.json()["code"]) == (409, "app_login_off")
    assert "own login is off or could not be checked" in r.json()["message"]
    assert calls == [] and rows(papi.rt) == []
    assert records.get_app(papi.rt.db, "login").auth_mode == "sso"


def test_app_mode_goes_through_when_the_login_is_on(papi, calls, monkeypatch):
    install(papi.rt, "login", auth_mode="sso")
    answer(monkeypatch, 403)
    r = papi.client().put(PATH, json={"mode": "app"})
    assert r.status_code == 200 and r.json()["auth_mode"] == "app"
    assert calls == [("login", "app")] and len(rows(papi.rt)) == 1


def test_a_staged_app_switches_manually_only_once_its_setup_is_finished(papi, calls, monkeypatch):
    """The manual switch reads the setup check, not a login check the app does not have yet."""
    install(papi.rt, "staged", auth_mode="sso")
    answer(monkeypatch, 200)  # setup still open
    r = papi.client().put("/api/apps/staged/auth-mode", json={"mode": "app"})
    assert (r.status_code, r.json()["code"]) == (409, "app_login_off")
    assert calls == [] and rows(papi.rt) == []
    assert records.get_app(papi.rt.db, "staged").auth_mode == "sso"
    answer(monkeypatch, 403)  # the expected answer: setup finished
    r = papi.client().put("/api/apps/staged/auth-mode", json={"mode": "app"})
    assert r.status_code == 200 and r.json()["auth_mode"] == "app"
    assert calls == [("staged", "app")] and len(rows(papi.rt)) == 1


def test_a_staged_app_with_a_login_check_needs_both_probes(papi, calls, monkeypatch):
    """An app declares a login check too (autobrr); the switch waits for the setup AND the login."""
    install(papi.rt, "stagedlogin", auth_mode="sso")
    answers = [(403, {}), (200, {})]  # setup finished, but the login is not on
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: answers.pop(0))
    r = papi.client().put("/api/apps/stagedlogin/auth-mode", json={"mode": "app"})
    assert (r.status_code, r.json()["code"]) == (409, "app_login_off")
    assert calls == [] and rows(papi.rt) == []
    answers = [(403, {}), (403, {})]
    r = papi.client().put("/api/apps/stagedlogin/auth-mode", json={"mode": "app"})
    assert r.status_code == 200 and r.json()["auth_mode"] == "app"
    assert calls == [("stagedlogin", "app")] and len(rows(papi.rt)) == 1


def test_a_failed_edge_job_is_a_409_with_no_row(papi, monkeypatch):
    install(papi.rt, "login", auth_mode="app")

    def boom(*a, **k):
        raise RuntimeError("edge down")

    monkeypatch.setattr(edge, "set_app_edge", boom)
    r = papi.client().put(PATH, json={"mode": "sso"})
    assert r.status_code == 409 and rows(papi.rt) == []
