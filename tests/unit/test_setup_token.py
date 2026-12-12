"""The one-time setup token - hashed, single use, expiring, dead after setup."""

from __future__ import annotations

import logging
import threading

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, USER, Browser, freeze

from stackhull.core import activity
from stackhull.core import auth as core

pytestmark = pytest.mark.usefixtures("cheap_hash")


def _setup(browser, token, password=PASSWORD):
    return browser.post("/api/auth/setup", {"token": token, "username": USER, "password": password})


def test_setup_token_hashed_single_use_expiring(cli, monkeypatch):
    api = make_api(cli)
    clock = freeze(monkeypatch)
    token = core.issue_setup_token(api.rt.db)
    rows = api.rt.db.connection().execute("SELECT * FROM setup_tokens").fetchall()
    assert [r["token_hash"] for r in rows] == [core._digest(token)] and token not in repr(tuple(rows[0]))
    assert _setup(Browser(api), "wrong-token").json()["code"] == "invalid_setup_token"
    clock.advance(hours=24, seconds=1)
    r = _setup(Browser(api), token)
    assert (r.status_code, r.json()["code"]) == (403, "invalid_setup_token")
    clock.advance(hours=-24)
    fresh = core.issue_setup_token(api.rt.db)
    assert _setup(Browser(api), fresh).status_code == 200
    clock.advance(seconds=-1)
    assert api.rt.db.connection().execute("SELECT count(*) FROM setup_tokens").fetchone()[0] == 0


def test_setup_token_dead_once_admin_exists(cli):
    api = make_api(cli)
    token = core.issue_setup_token(api.rt.db)
    other = Browser(api)
    assert other.client.get("/api/auth/setup").json() == {"setup_required": True}
    assert _setup(Browser(api), token).status_code == 200
    assert api.rt.db.connection().execute("SELECT count(*) FROM setup_tokens").fetchone()[0] == 0
    r = _setup(Browser(api), token)
    assert (r.status_code, r.json()["code"]) == (409, "already_set_up")
    assert other.client.get("/api/auth/setup").json() == {"setup_required": False}
    with pytest.raises(core.AdminExists):
        core.issue_setup_token(api.rt.db)


def test_a_used_token_is_403_not_reusable_after_reset(cli):
    api = make_api(cli)
    token = core.issue_setup_token(api.rt.db)
    assert _setup(Browser(api), token).status_code == 200
    core.reset_admin(api.rt.db)
    assert _setup(Browser(api), token).status_code == 403


def test_issuing_a_new_token_invalidates_the_previous_one(cli):
    api = make_api(cli)
    first, second = core.issue_setup_token(api.rt.db), core.issue_setup_token(api.rt.db)
    assert _setup(Browser(api), first).status_code == 403
    assert _setup(Browser(api), second).status_code == 200


def test_two_concurrent_setups_make_exactly_one_admin(cli):
    api = make_api(cli)
    token = core.issue_setup_token(api.rt.db)
    codes, gate = [], threading.Barrier(2)

    def go():
        gate.wait()
        codes.append(_setup(Browser(api), token).status_code)

    threads = [threading.Thread(target=go) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(codes) in ([200, 403], [200, 409])
    assert api.rt.db.connection().execute("SELECT count(*) FROM admin").fetchone()[0] == 1


def test_setup_policy_and_secrecy(cli, caplog):
    api = make_api(cli)
    token = core.issue_setup_token(api.rt.db)
    caplog.set_level(logging.DEBUG)
    assert _setup(Browser(api), token, "short").status_code == 422
    r = Browser(api).post("/api/auth/setup", {"token": token, "username": "same-name-12", "password": "same-name-12"})
    assert r.status_code == 422
    good = Browser(api)
    assert _setup(good, token).status_code == 200 and "cs_admin" in good.cookies
    seen = caplog.text + "".join(str(a.detail) + a.action for a in activity.list_recent(api.rt.db))
    assert token not in seen and PASSWORD not in seen and good.cookies["cs_admin"] not in seen
    assert any(a.action == "auth.setup" for a in activity.list_recent(api.rt.db))
