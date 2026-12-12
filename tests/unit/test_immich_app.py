"""Immich's login policy. Its install window is the pure StackHull sign-in, with no unauthenticated path.

Immich's API holds the first-run claim (``POST /api/auth/admin-sign-up``, open until an admin exists), so the manifest
declares no bypass path: the install renders ``sso`` and nothing is reachable without the StackHull sign-in until the hook
has claimed the admin and ``login_check`` lets the policy move it to Immich's own login.
"""

from __future__ import annotations

import yaml
from _render_helpers import settings as make_settings

from stackhull.apps.registry import Registry
from stackhull.render.traefik import AppEdge, render_edge

M = Registry.load().get("immich")
MANAGER = ("172.30.0.1", 8800)


def routers(mode: str) -> dict:
    out = render_edge(make_settings(), [AppEdge(M, "domain", mode)], MANAGER)
    http = yaml.safe_load(out.files["dynamic/immich.yml"])["http"]
    return http["routers"]


def test_the_install_window_is_pure_sso_with_no_bypass_path():
    assert M.auth.default == "app" and M.auth.allowed == ("app", "sso")
    assert not M.auth.bypass_paths
    assert M.login_policy and M.own_login and M.login_check == "hook"
    assert M.auth_allowed == ("app", "sso")
    assert (M.sso_mode, M.install_auth_mode) == ("sso", "sso")  # not sso+bypass: /api/auth/admin-sign-up stays closed


def test_the_install_mode_renders_one_router_behind_the_cs_sign_in_and_no_bypass_router():
    rs = routers(M.install_auth_mode)
    assert set(rs) == {"app-immich"}
    assert rs["app-immich"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert "/api" not in rs["app-immich"]["rule"]


def test_its_own_login_mode_renders_the_strip_router_and_still_no_bypass_router():
    rs = routers("app")  # where the login policy moves it once the hook proves StackHull holds the admin
    assert set(rs) == {"app-immich"} and rs["app-immich"]["middlewares"] == ["cs-hsts@file", "cs-strip@file"]


def test_a_stored_sso_bypass_mode_resolves_to_plain_sso_never_to_a_bypass_router():
    assert M.effective_auth_mode("sso+bypass") == "sso"  # a row written under the old manifest renders pure sso
    rs = routers("sso+bypass")
    assert set(rs) == {"app-immich"} and rs["app-immich"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
