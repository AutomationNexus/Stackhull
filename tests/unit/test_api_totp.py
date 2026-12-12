"""The second factor through the API: the login challenge, re-auth, enrol and disable."""

from __future__ import annotations

import logging

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, USER, Browser, cookies_of, freeze, setup_admin

from stackhull.core import auth as core
from stackhull.core import totp

BAD = "wrong-password-123"


@pytest.fixture(autouse=True)
def cheap_recovery_hash(monkeypatch):
    """Recovery codes' argon2id at test size (the production parameters take ~19 MiB a hash)."""
    from argon2 import PasswordHasher

    monkeypatch.setattr(core, "_DERIVED_ARGON2",
                        PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))  # fmt: skip


@pytest.fixture
def api(cli, cheap_hash):
    api = make_api(cli)
    setup_admin(api)
    return api


@pytest.fixture
def clock(monkeypatch):
    return freeze(monkeypatch)


def wrong_code(secret: str) -> str:
    """A six-digit code that matches none of the three accepted steps."""
    accepted = {totp.code_for(secret, totp.step_at() + offset) for offset in (-1, 0, 1)}
    return next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in accepted)


def enrol(browser: Browser) -> tuple[str, list[str]]:
    """Enrol from a logged-in browser: returns the secret and the ten recovery codes."""
    r = browser.post("/api/auth/totp/enroll")
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = browser.post("/api/auth/totp/confirm", {"code": totp.current_code(secret)})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def signed_in(api) -> Browser:
    """A browser with a session and the factor enrolled (the clock is frozen by the caller)."""
    browser = Browser(api)
    assert browser.login().status_code == 200
    return browser


# -- the password step only earns a challenge ---------------------------------------------


def test_a_password_with_a_factor_sets_no_session_and_asks_for_a_code(api, clock):
    owner = signed_in(api)
    enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    r = b.login()
    assert (r.status_code, r.json()) == (200, {"redirect": None, "next": "totp"})
    assert "cs_admin" not in b.cookies and "cs_csrf" not in b.cookies and "cs_sso" not in b.cookies
    assert b.get("/api/auth/session").status_code == 401
    morsel = cookies_of(r)["cs_challenge"]
    assert morsel["httponly"] and morsel["secure"] and morsel["samesite"] == "strict"
    assert (morsel["path"], morsel["max-age"], morsel["domain"]) == ("/api/auth", "300", "")


def test_the_code_step_starts_the_session_as_the_password_step_did(api, clock):
    owner = signed_in(api)
    secret, _ = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    assert b.login().json()["next"] == "totp"
    r = b.post("/api/auth/login/totp", {"code": totp.current_code(secret)})
    assert (r.status_code, r.json()) == (200, {"redirect": None, "next": None})
    assert "cs_admin" in b.cookies and "cs_challenge" not in b.cookies
    assert b.get("/api/auth/session").status_code == 200


def test_the_confirming_code_cannot_then_log_in(api, clock):
    owner = signed_in(api)
    r = owner.post("/api/auth/totp/enroll")
    secret = r.json()["secret"]
    assert owner.post("/api/auth/totp/confirm", {"code": totp.current_code(secret)}).status_code == 200
    b = Browser(api)
    b.login()
    # the confirming code's step is spent, so the replay guard refuses it
    assert b.post("/api/auth/login/totp", {"code": totp.current_code(secret)}).status_code == 401


def test_a_wrong_code_looks_exactly_like_a_wrong_password(api, clock):
    owner = signed_in(api)
    secret, _ = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    b.login()
    wrong = b.post("/api/auth/login/totp", {"code": wrong_code(secret)})
    bad = Browser(api).post("/api/auth/login", {"username": USER, "password": BAD})
    assert wrong.status_code == bad.status_code == 401
    assert wrong.json() == bad.json() == {
        "code": "unauthorized", "message": "invalid credentials", "detail": None,
    }
    assert "set-cookie" not in wrong.headers and "set-cookie" not in bad.headers
    assert "x-request-id" in wrong.headers and "x-request-id" in bad.headers  # per request, so it differs
    skip = {"set-cookie", "x-request-id"}
    assert {k: v for k, v in wrong.headers.items() if k not in skip} == \
        {k: v for k, v in bad.headers.items() if k not in skip}  # fmt: skip


def test_a_dead_cookie_and_a_missing_cookie_answer_the_same(api, clock):
    b = Browser(api)
    r = b.post("/api/auth/login/totp", {"code": "123456"})
    assert (r.status_code, r.json()) == (401, {
        "code": "unauthorized", "message": "invalid credentials", "detail": None,
    })
    assert "cs_challenge" not in b.cookies


def test_the_body_must_carry_exactly_one_code(api):
    b = Browser(api)
    both = b.post("/api/auth/login/totp", {"code": "123456", "recovery_code": "ABCDE-FGHIJ"})
    neither = b.post("/api/auth/login/totp", {})
    for r in (both, neither):
        assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert all("input" not in e for e in neither.json()["detail"]["errors"])


# -- attempts, expiry and the limiter -----------------------------------------------------


def test_five_wrong_codes_kill_the_challenge(api, clock):
    owner = signed_in(api)
    secret, _ = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    b.login()
    for attempt in range(5):
        r = b.post("/api/auth/login/totp", {"code": wrong_code(secret)})
        assert r.status_code == 401
        assert (r.headers.get("set-cookie") is not None) == (attempt == 4)
    assert "cs_challenge" not in b.cookies
    assert api.rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0


def test_a_correct_password_between_wrong_codes_still_locks_the_ip(api, clock):
    """The password step must not clear the failure record, or the limiter stops bounding guesses."""
    owner = signed_in(api)
    secret, _ = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    for _ in range(5):
        assert b.login().json() == {"redirect": None, "next": "totp"}
        assert b.post("/api/auth/login/totp", {"code": wrong_code(secret)}).status_code == 401
    r = b.login()  # the sixth password step never reaches the password check
    assert (r.status_code, r.json()["code"]) == (429, "rate_limited")
    assert int(r.headers["retry-after"]) > 0


def test_an_expired_challenge_fails_and_is_cleared(api, clock):
    owner = signed_in(api)
    secret, _ = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    b.login()
    clock.advance(minutes=5, seconds=1)
    r = b.post("/api/auth/login/totp", {"code": totp.current_code(secret)})
    assert (r.status_code, r.json()["message"]) == (401, "invalid credentials")
    assert "cs_challenge" not in b.cookies


# -- recovery codes -----------------------------------------------------------------------


def test_a_recovery_code_works_once_and_only_once(api, clock):
    owner = signed_in(api)
    _, codes = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    b.login()
    r = b.post("/api/auth/login/totp", {"recovery_code": codes[0].lower()})
    assert r.status_code == 200 and b.get("/api/auth/session").status_code == 200
    assert api.client().get("/api/auth/totp").json()["recovery_codes_left"] == 9
    clock.advance(seconds=30)
    again = Browser(api)
    again.login()
    assert again.post("/api/auth/login/totp", {"recovery_code": codes[0]}).status_code == 401
    assert api.client().get("/api/auth/totp").json()["recovery_codes_left"] == 9


def test_using_a_recovery_code_is_recorded_without_the_code(api, clock):
    owner = signed_in(api)
    _, codes = enrol(owner)
    clock.advance(seconds=30)
    b = Browser(api)
    b.login()
    assert b.post("/api/auth/login/totp", {"recovery_code": codes[3]}).status_code == 200
    rows = api.rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action='auth.recovery_code_used'"
    ).fetchall()
    assert len(rows) == 1 and '"left": 9' in rows[0]["detail_json"]
    assert codes[3] not in rows[0]["detail_json"]
    login = api.rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action='auth.login' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert '"via": "recovery"' in login["detail_json"]


# -- re-auth ------------------------------------------------------------------------------


def test_reauth_needs_the_code_once_the_factor_is_on(api, clock):
    a = signed_in(api)
    secret, _ = enrol(a)
    clock.advance(seconds=30)
    assert a.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 401
    assert a.post("/api/auth/reauth", {"password": PASSWORD, "code": wrong_code(secret)}).status_code == 401
    clock.advance(seconds=30)
    r = a.post("/api/auth/reauth", {"password": PASSWORD, "code": totp.current_code(secret)})
    assert r.status_code == 200 and r.json()["reauth_valid_until"]


def test_reauth_accepts_a_recovery_code(api, clock):
    a = signed_in(api)
    _, codes = enrol(a)
    clock.advance(seconds=30)
    r = a.post("/api/auth/reauth", {"password": PASSWORD, "recovery_code": codes[0]})
    assert r.status_code == 200 and r.json()["reauth_valid_until"]
    assert api.client().get("/api/auth/totp").json()["recovery_codes_left"] == 9


def test_session_info_reports_the_second_factor(api, clock):
    a = signed_in(api)
    assert a.get("/api/auth/session").json()["totp_enabled"] is False
    enrol(a)
    body = a.get("/api/auth/session").json()
    assert (body["username"], body["totp_enabled"]) == (USER, True)


# -- enrol, confirm, disable --------------------------------------------------------------


def test_enrol_confirm_and_disable_all_need_a_recent_reauth(api, clock):
    a = signed_in(api)
    clock.advance(seconds=301)  # the window is 300 s
    for method, path, body in (("POST", "/api/auth/totp/enroll", None),
                               ("POST", "/api/auth/totp/confirm", {"code": "123456"}),
                               ("DELETE", "/api/auth/totp", None)):  # fmt: skip
        r = a.request(method, path, json=body)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), path


def test_enrolling_while_enabled_is_a_conflict(api, clock):
    a = signed_in(api)
    enrol(a)
    r = a.post("/api/auth/totp/enroll")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")


def test_confirm_without_an_enrolment_is_a_conflict(api):
    a = signed_in(api)
    r = a.post("/api/auth/totp/confirm", {"code": "123456"})
    assert (r.status_code, r.json()["code"]) == (409, "conflict")


def test_confirm_with_a_wrong_code_changes_nothing(api):
    a = signed_in(api)
    secret = a.post("/api/auth/totp/enroll").json()["secret"]
    assert a.post("/api/auth/totp/confirm", {"code": wrong_code(secret)}).status_code == 401
    assert a.get("/api/auth/totp").json()["enabled"] is False
    assert a.get("/api/auth/totp").json()["recovery_codes_left"] == 0


def test_confirm_revokes_every_other_session(api, clock):
    a, other = signed_in(api), signed_in(api)
    r = a.post("/api/auth/totp/enroll")
    secret = r.json()["secret"]
    assert a.post("/api/auth/totp/confirm", {"code": totp.current_code(secret)}).status_code == 200
    assert other.get("/api/auth/session").status_code == 401
    assert a.get("/api/auth/session").status_code == 200


def test_disable_needs_reauth_with_a_code_and_forgets_the_secrets(api, clock):
    a = signed_in(api)
    secret, _ = enrol(a)
    clock.advance(seconds=30)
    a.post("/api/auth/reauth", {"password": PASSWORD, "code": totp.current_code(secret)})
    assert a.request("DELETE", "/api/auth/totp").status_code == 204
    status = a.get("/api/auth/totp").json()
    assert (status["enabled"], status["recovery_codes_left"]) == (False, 0)
    assert not api.rt.secrets.exists(core.TOTP_SECRET) and not api.rt.secrets.exists(core.TOTP_PENDING)
    assert api.rt.db.connection().execute("SELECT COUNT(*) FROM admin_totp").fetchone()[0] == 0


def test_the_enrol_and_confirm_answers_are_never_cached_and_the_codes_are_shown_once(api, clock):
    a = signed_in(api)
    r = a.post("/api/auth/totp/enroll")
    assert r.headers["cache-control"] == "no-store"
    secret = r.json()["secret"]
    assert r.json()["otpauth_uri"].startswith("otpauth://totp/")
    r = a.post("/api/auth/totp/confirm", {"code": totp.current_code(secret)})
    assert r.headers["cache-control"] == "no-store"
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and all(not x.startswith("otpauth") for x in codes)
    assert a.post("/api/auth/totp/enroll").status_code == 409  # the codes are never re-served
    assert codes[0] not in a.get("/api/auth/totp").text


# -- the local token ----------------------------------------------------------------------


def test_the_local_token_reads_and_disables_but_cannot_enrol(api, clock):
    token = api.client()
    assert token.get("/api/auth/totp").json() == {
        "enabled": False, "enrolled_at": None, "recovery_codes_left": 0,
    }
    assert token.post("/api/auth/totp/enroll").status_code == 401
    assert token.post("/api/auth/totp/confirm", json={"code": "123456"}).status_code == 401
    a = signed_in(api)
    enrol(a)
    assert token.get("/api/auth/totp").json()["enabled"] is True
    assert token.delete("/api/auth/totp").status_code == 204  # root-equivalent
    assert token.get("/api/auth/totp").json()["enabled"] is False


def test_the_session_route_still_refuses_the_local_token(api):
    assert api.client().get("/api/auth/session").status_code == 401


# -- the secret and the codes leave the server exactly twice --------------------------


def test_the_secret_and_the_codes_never_reach_a_log_an_activity_row_or_a_later_answer(
    api, clock, caplog
):
    caplog.set_level(logging.DEBUG)
    a = signed_in(api)
    enrol_answer = a.post("/api/auth/totp/enroll")
    secret = enrol_answer.json()["secret"]
    confirm_answer = a.post("/api/auth/totp/confirm", {"code": totp.current_code(secret)})
    codes = confirm_answer.json()["recovery_codes"]
    later = [a.get("/api/auth/totp").text, a.get("/api/auth/session").text]
    clock.advance(seconds=30)
    b = Browser(api)
    later.append(b.login().text)
    later.append(b.post("/api/auth/login/totp", {"code": totp.current_code(secret)}).text)
    later.append(b.get("/api/auth/totp").text)
    rows = [r["detail_json"] for r in
            api.rt.db.connection().execute("SELECT detail_json FROM activity").fetchall()]  # fmt: skip
    haystack = "\n".join(later + rows) + caplog.text
    assert secret not in haystack
    for code in codes:
        assert code not in haystack and code.replace("-", "") not in haystack
    assert secret in enrol_answer.text and codes[0] in confirm_answer.text  # the two allowed places


def test_a_password_change_needs_the_code_once_the_factor_is_on(api, clock):
    """A stolen session plus the password is not enough to replace it while TOTP is on."""
    a = signed_in(api)
    secret, codes = enrol(a)
    clock.advance(seconds=30)
    new = "another-fake-password-2"
    for extra in ({}, {"code": wrong_code(secret)}, {"recovery_code": "aaaaa-aaaaa"}):
        r = a.post("/api/auth/password", {"current_password": PASSWORD, "new_password": new, **extra})
        assert (r.status_code, r.json()["code"]) == (401, "unauthorized"), extra
    assert core.verify_login(api.rt.db, USER, PASSWORD)  # unchanged
    clock.advance(seconds=30)
    body = {"current_password": PASSWORD, "new_password": new, "code": totp.current_code(secret)}
    assert a.post("/api/auth/password", body).status_code == 204
    body = {"current_password": new, "new_password": PASSWORD + "-3", "recovery_code": codes[0]}
    assert a.post("/api/auth/password", body).status_code == 204
