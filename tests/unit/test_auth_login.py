"""Login, the shared rate limiter and forwarded-header trust."""

from __future__ import annotations

import pytest
from _api_helpers import BRIDGE, make_api
from _auth_helpers import PASSWORD, PROXY, USER, Browser, freeze, setup_admin, trust_proxy
from starlette.requests import HTTPConnection

from stackhull.api import auth as web
from stackhull.core import activity
from stackhull.core import auth as core

pytestmark = pytest.mark.usefixtures("cheap_hash")
BAD = "wrong-password-123"
CONTAINER = ("172.30.0.11", 40000)  # the core network's subnet: what a container's TCP peer looks like


@pytest.fixture
def api(cli):
    api = make_api(cli)
    setup_admin(api)
    return api


def _lan(api, n=1):
    """A LAN client as the edge serves it today: Traefik (a trusted peer) forwards its address."""
    return Browser(api, base=BRIDGE, peer=PROXY,
                   headers={"host": "cs.example.com", "x-forwarded-for": f"198.51.100.{n}"})


def test_login_sets_the_session_and_a_bad_login_is_generic(api):
    b = Browser(api)
    r = b.login()
    assert r.status_code == 200 and r.json() == {"redirect": None} and "cs_admin" in b.cookies
    assert b.get("/api/auth/session").json()["username"] == USER
    for who in ((BAD, USER), (PASSWORD, "nobody")):
        r = Browser(api).login(*who)
        assert (r.status_code, r.json()["message"]) == (401, "invalid credentials")


def test_login_rate_limited(api, monkeypatch):
    clock = freeze(monkeypatch)
    b = Browser(api)
    for _ in range(4):
        assert b.login(BAD).status_code == 401
    assert b.login(BAD).status_code == 401  # the 5th failure earns the lock
    r = b.login(PASSWORD)  # the right password is refused while locked
    assert r.status_code == 429 and r.headers["retry-after"] == "61" and r.json()["code"] == "rate_limited"
    clock.advance(seconds=61)
    assert b.login(BAD).status_code == 401  # 6th failure: lock doubles
    assert b.login(PASSWORD).headers["retry-after"] == "121"
    for expected in (241, 481, 961, 1921, 3601, 3601):
        clock.advance(seconds=int(b.login(PASSWORD).headers["retry-after"]) + 1)
        assert b.login(BAD).status_code == 401
        assert b.login(PASSWORD).headers["retry-after"] == str(expected)
    clock.advance(seconds=3602)
    assert b.login(PASSWORD).status_code == 200  # a success clears the record
    assert b.login(BAD).status_code == 401 and b.login(BAD).status_code == 401
    assert b.login(PASSWORD).status_code == 200


def test_old_failures_leave_the_window(api, monkeypatch):
    clock = freeze(monkeypatch)
    b = Browser(api)
    for _ in range(4):
        b.login(BAD)
        clock.advance(minutes=4)
    assert b.login(PASSWORD).status_code == 200


def test_locked_means_the_hasher_is_not_called(api, monkeypatch):
    b = Browser(api)
    for _ in range(5):
        b.login(BAD)
    calls = []
    monkeypatch.setattr(core, "verify_password", lambda *a: calls.append(a) or True)
    assert b.login(PASSWORD).status_code == 429 and calls == []


def test_global_ceiling_locks_lan_but_never_loopback(api, monkeypatch):
    freeze(monkeypatch)
    trust_proxy(monkeypatch)
    for n in range(4):  # 4 addresses x 5 failures = 20 (each IP also locks itself)
        for _ in range(5):
            assert _lan(api, n).login(BAD).status_code == 401
    assert _lan(api, 9).login(PASSWORD).status_code == 429  # a fresh LAN IP is caught
    assert Browser(api).login(PASSWORD).status_code == 200  # loopback is not


def test_a_successful_sign_in_clears_the_global_lock_for_everyone(api, monkeypatch):
    freeze(monkeypatch)
    trust_proxy(monkeypatch)
    for n in range(4):  # 4 addresses x 5 failures = 20: the global record locks every remote address
        for _ in range(5):
            assert _lan(api, n).login(BAD).status_code == 401
    assert _lan(api, 9).login(PASSWORD).status_code == 429

    assert Browser(api).login(PASSWORD).status_code == 200  # the operator signs in over loopback
    assert _lan(api, 9).login(PASSWORD).status_code == 200  # and that clears it for everyone


def test_an_untrusted_bridge_peer_cannot_reach_login_whatever_it_claims(api):
    """``172.30.0.11`` on the bridge listener is a container; login is refused before the limiter."""
    for i in range(5):
        r = Browser(api, base=BRIDGE, peer=CONTAINER).request(
            "POST", "/api/auth/login", json={"username": USER, "password": BAD},
            headers={"x-forwarded-for": f"203.0.113.{i}"})
        assert r.status_code == 403 and r.json()["code"] == "forbidden"
    assert not [a for a in activity.list_recent(api.rt.db) if a.action == "auth.login_failed"]


def test_client_ip_ignores_xff_from_an_untrusted_peer(api, monkeypatch):
    """The limiter's key: an untrusted peer's claimed ``X-Forwarded-For`` is never believed."""
    def conn(peer, xff):
        return HTTPConnection({"type": "http", "headers": [(b"x-forwarded-for", xff)],
                               "client": peer})  # fmt: skip
    assert web.client_ip(conn(CONTAINER, b"203.0.113.7")) == CONTAINER[0]
    trust_proxy(monkeypatch)
    assert web.client_ip(conn(PROXY, b"198.51.100.9, 203.0.113.7")) == "203.0.113.7"


def test_xff_from_a_trusted_peer_uses_the_last_entry(api, monkeypatch):
    trust_proxy(monkeypatch)
    b = Browser(api, base=BRIDGE, peer=PROXY, headers={"host": "cs.example.com"})
    for i in range(5):
        b.request("POST", "/api/auth/login", json={"username": USER, "password": BAD},
                  headers={"x-forwarded-for": f"198.51.100.{i}, 203.0.113.7"})
    r = b.request("POST", "/api/auth/login", json={"username": USER, "password": PASSWORD},
                  headers={"x-forwarded-for": "198.51.100.99, 203.0.113.7"})
    assert r.status_code == 429
    r = b.request("POST", "/api/auth/login", json={"username": USER, "password": PASSWORD},
                  headers={"x-forwarded-for": "198.51.100.99, 203.0.113.8"})
    assert r.status_code == 200


def test_failures_are_recorded_with_the_ip_only(api):
    Browser(api).login(BAD, "typed-user-name")
    rows = [a for a in activity.list_recent(api.rt.db) if a.action == "auth.login_failed"]
    assert len(rows) == 1 and rows[0].detail == {"ip": "127.0.0.1", "via": "login"}
    assert "typed-user-name" not in str(rows[0]) and BAD not in str(rows[0])


def test_login_and_reauth_share_one_limiter(api):
    b = Browser(api)
    b.login()
    for _ in range(4):
        assert b.post("/api/auth/reauth", {"password": BAD}).status_code == 401
    assert Browser(api).login(BAD).status_code == 401  # the 5th failure, from login
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 429


def test_setup_and_login_share_one_limiter(cli):
    api = make_api(cli)  # no admin yet: setup failures count towards the same lock
    for _ in range(3):
        r = Browser(api).post("/api/auth/setup", {"token": "nope", "username": USER, "password": PASSWORD})
        assert r.status_code == 403
    assert Browser(api).login(BAD).status_code == 401
    assert Browser(api).login(BAD).status_code == 401
    r = Browser(api).post("/api/auth/setup", {"token": "nope", "username": USER, "password": PASSWORD})
    assert r.status_code == 429
