"""Immich's admin claim, login and one-time API key (LINKS section 3)."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest
from _links_helpers import LinkCtx
from fakes.immich import FakeImmich

from stackhull.lifecycle import hookctx

API_KEY = "immich.api_key"


@pytest.fixture
def im_env(pilot, monkeypatch):
    """``im_env()`` -> the pilot with an Immich fake behind ``immich`` (``env.im``).

    The pilot seeds every declared secret; the real install seeds only the ``preseed`` ones, so the ``api_key`` (a
    hook-created ``harvest: none``) is removed here, as a fresh install has it.
    """

    def build():
        env = pilot("immich")
        env.rt.secrets.delete(API_KEY)
        env.im = FakeImmich()
        others = hookctx._transport

        def transport(method, url, headers, body, timeout):
            if urlsplit(url).hostname == "immich":
                return env.im.handle(method, _path(url), headers, body)
            return others(method, url, headers, body, timeout)

        monkeypatch.setattr(hookctx, "_transport", transport)
        return env

    return build


def _path(url):
    u = urlsplit(url)
    return u.path + (f"?{u.query}" if u.query else "")


def harvest(env, ctx=None, **kw):
    opts = {"stage": "readback", "mode": "install", **kw}
    return hookctx.run_phase(ctx or LinkCtx(env.rt), "immich", "harvest", **opts)


def stored(env):
    return env.rt.secrets.get(API_KEY).reveal()


def test_harvest_claims_the_admin_and_stores_one_api_key(im_env):
    env = im_env()
    assert harvest(env).ok
    assert env.im.initialized and env.im.password == env.key("immich", "admin_password")
    assert stored(env) == "fake-immich-key-1"
    # the admin StackHull makes carries the fixed address, so a re-harvest can log in again
    sign_up = next(body for _m, p, _h, body in env.im.requests if p == "/api/auth/admin-sign-up")
    assert b'"email": "admin@cs.invalid"' in sign_up


def test_harvest_only_runs_at_readback(im_env):
    env = im_env()
    for stage in ("preseed", "rotate"):
        assert harvest(env, stage=stage).ok
    assert not env.im.requests
    assert not env.rt.secrets.exists(API_KEY)


def test_a_second_run_creates_no_second_key(im_env):
    env = im_env()
    harvest(env)
    assert harvest(env).ok
    assert stored(env) == "fake-immich-key-1"
    assert sum(1 for m, p, _h, _b in env.im.requests if p == "/api/api-keys" and m == "POST") == 1


def test_a_key_made_by_an_earlier_run_is_left_alone(im_env):
    env = im_env()
    env.rt.secrets.set(API_KEY, "operator-made-key", kind="api_key", owner_app="immich")
    assert harvest(env).ok
    assert stored(env) == "operator-made-key"
    assert not env.im.requests  # the stored key is enough: no sign-up, no login, no create


def test_a_server_that_has_an_admin_skips_the_sign_up_and_logs_in(im_env):
    env = im_env()
    env.im.add_admin(env.key("immich", "admin_password"))
    assert harvest(env).ok
    paths = [p for _m, p, _h, _b in env.im.requests]
    assert "/api/auth/admin-sign-up" not in paths
    assert "/api/auth/login" in paths and "/api/api-keys" in paths
    assert stored(env) == "fake-immich-key-1"


def test_a_refused_stored_password_creates_no_key_and_keeps_the_value(im_env):
    env = im_env()
    env.im.add_admin("an-operator-changed-this")  # the stored admin_password is no longer the server's
    ctx = LinkCtx(env.rt)
    assert harvest(env, ctx).ok
    assert not env.rt.secrets.exists(API_KEY)
    assert "refused" in " ".join(ctx.lines)


def check(env, ctx=None):
    return hookctx.run_phase(ctx or LinkCtx(env.rt), "immich", "login_check", mode="check")


def test_the_login_check_is_a_hook_because_the_declared_probe_cannot_tell_an_admin(im_env):
    env = im_env()
    assert env.rt.registry.get("immich").login_check == "hook"
    # /api/users/me is a 401 with or without an admin, so it can never prove the login is "on"
    assert env.im.handle("GET", "/api/users/me", {}, b"")[0] == 401
    harvest(env)
    assert env.im.handle("GET", "/api/users/me", {}, b"")[0] == 401


def test_login_check_is_off_before_the_first_admin(im_env):
    env = im_env()
    assert not env.im.initialized
    assert check(env).value == "off"


def test_login_check_is_on_once_cs_claims_the_admin_and_can_sign_in(im_env):
    env = im_env()
    assert harvest(env).ok
    assert check(env).value == "on"


def test_login_check_is_unknown_when_someone_else_holds_the_admin(im_env):
    env = im_env()
    env.im.add_admin("an-operator-changed-this")  # StackHull's stored password no longer signs in
    assert check(env).value == "unknown"


def test_login_check_is_on_when_cs_holds_no_password_and_the_server_needs_a_login(im_env):
    """An admin made outside StackHull leaves nothing to sign in with; an unauthenticated 401 proves a login."""
    env = im_env()
    assert harvest(env).ok
    env.rt.secrets.delete("immich.admin_password")  # nothing StackHull could prove itself with
    env.im.requests.clear()
    assert check(env).value == "on"
    assert [(m, urlsplit(p).path) for m, p, _h, _b in env.im.requests] == [
        ("GET", "/api/server/config"), ("GET", "/api/users/me")]  # fmt: skip
    probe = env.im.requests[-1][2]
    assert not {"authorization", "x-api-key", "cookie"} & {k.lower() for k in probe}  # no credential on the probe


def test_login_check_is_off_with_no_password_while_the_server_has_no_admin(im_env):
    env = im_env()
    env.rt.secrets.delete("immich.admin_password")
    assert not env.im.initialized
    assert check(env).value == "off"


def test_login_check_with_no_password_is_unknown_unless_the_probe_answers_401(im_env, monkeypatch):
    env = im_env()
    assert harvest(env).ok
    env.rt.secrets.delete("immich.admin_password")
    answer = env.im.handle
    monkeypatch.setattr(env.im, "handle", lambda m, p, h, b: (200, [], b"{}") if p.endswith("/users/me") else answer(m, p, h, b))
    assert check(env).value == "unknown"
    monkeypatch.setattr(env.im, "handle", lambda m, p, h, b: (500, [], b"") if p.endswith("/users/me") else answer(m, p, h, b))
    assert check(env).value == "unknown"


def test_login_check_with_no_password_is_unknown_when_the_config_does_not_say_initialized(im_env):
    env = im_env()
    assert harvest(env).ok
    env.rt.secrets.delete("immich.admin_password")
    env.im.hardened = True  # /api/server/config is a 401: nothing says the server has an admin
    assert check(env).value == "unknown"


def test_a_hardened_public_config_still_gets_the_admin_claimed(im_env):
    # a proxy can put /api/server/config behind a 401 on a fresh server: StackHull must not take that for "initialized",
    # or the sign-up is skipped, no key is made and the first visitor could become admin
    env = im_env()
    env.im.hardened = True
    assert harvest(env).ok
    assert env.im.initialized and env.im.password == env.key("immich", "admin_password")
    assert stored(env) == "fake-immich-key-1"
    assert check(env).value == "on"
