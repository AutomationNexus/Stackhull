"""One SSO mode per app (the panel's single Login switch) and stored modes resolved on read."""

from __future__ import annotations

import pytest
import yaml
from _api_helpers import Api
from _panel_helpers import install
from _render_helpers import settings as make_settings
from test_manifest import bad, make, ok

from stackhull.apps.custom import CustomAppDefinition, to_manifest
from stackhull.apps.registry import Registry
from stackhull.lifecycle import edge
from stackhull.render.traefik import AppEdge, EdgeRenderError, render_edge

LC = {"path": "/", "expect": [401]}


def test_no_bypass_paths_allows_only_sso():
    assert ok(make()).auth_allowed == ("sso",)
    m = ok(make(own_login=True, login_check=LC))
    assert m.auth_allowed == ("sso", "app") and m.has_login_toggle and m.sso_mode == "sso"


def test_bypass_paths_allow_only_sso_bypass():
    m = ok(make(auth={"default": "sso+bypass", "bypass_paths": ["/api"]}))
    assert m.auth_allowed == ("sso+bypass",) and not m.has_login_toggle
    m = ok(make(own_login=True, login_check=LC, auth={"default": "sso+bypass", "bypass_paths": ["/api"]}))
    assert m.auth_allowed == ("sso+bypass", "app") and m.sso_mode == "sso+bypass"


def test_an_explicit_allowed_list_is_untouched():
    explicit = ["sso", "sso+bypass", "app"]
    m = ok(make(own_login=True, login_check=LC, auth={"default": "sso", "allowed": explicit, "bypass_paths": ["/a"]}))
    assert m.auth_allowed == tuple(explicit) and m.sso_mode == "sso"
    assert ok(make(own_login=True, auth={"default": "app", "allowed": ["app"]})).sso_mode is None


def test_a_default_outside_the_single_sso_mode_is_refused():
    bad(make(auth={"default": "sso", "bypass_paths": ["/api"]}), "not in allowed")
    bad(make(auth={"default": "sso+bypass"}), "not in allowed")


@pytest.mark.parametrize(
    ("auth", "own", "stored", "want"),
    [
        ({"default": "sso"}, False, "sso+bypass", "sso"),  # an old row: the other SSO variant
        ({"default": "sso+bypass", "bypass_paths": ["/api"]}, True, "sso", "sso+bypass"),
        ({"default": "sso+bypass", "bypass_paths": ["/api"]}, True, "sso+bypass", "sso+bypass"),
        ({"default": "sso"}, True, "app", "app"),
        ({"default": "sso"}, False, "app", "app"),  # not allowed at all: unchanged, still refused downstream
        ({"default": "sso"}, False, "none", "none"),
        ({"default": "app", "allowed": ["app"]}, True, "sso", "sso"),  # no SSO mode to resolve to
        # strict first, bypass second: an old plain sso row keeps the bypass it rendered, strict stays strict
        ({"default": "sso+strict", "allowed": ["sso+strict", "sso+bypass"], "bypass_paths": ["/api"]}, False, "sso",
         "sso+bypass"),
        ({"default": "sso+strict", "allowed": ["sso+strict", "sso+bypass"], "bypass_paths": ["/api"]}, False,
         "sso+strict", "sso+strict"),
    ],
)
def test_effective_auth_mode(auth, own, stored, want):
    m = ok(make(auth=auth, own_login=own, login_check=LC if own and auth.get("allowed") is None else None))
    assert m.effective_auth_mode(stored) == want


def test_better_ccflare_has_the_login_switch():
    m = Registry.load().get("better-ccflare")
    assert m.own_login and m.login_check is not None
    assert m.login_check.path == "/api/accounts" and m.login_check.expect == (401,)
    # its own login is the default; a new install renders the strict sign-in first until a login check confirms
    # it. The bypass is a second SSO mode, never the one a fresh install starts on.
    assert m.auth.default == "app" and m.auth.bypass_paths == ("/v1", "/health")
    assert m.auth_allowed == ("sso+strict", "app", "sso+bypass") and m.has_login_toggle
    assert m.login_policy and m.sso_mode == "sso+strict" and m.install_auth_mode == "sso+strict"


def _routers(m, mode):
    out = render_edge(make_settings(), [AppEdge(m, "domain", mode)], ("172.30.0.1", 8800))
    doc = yaml.safe_load(next(v for k, v in out.files.items() if k.endswith(f"{m.id}.yml")))
    return doc["http"]["routers"]


def test_a_stored_plain_sso_still_renders_the_bypass_router():
    """A plain ``sso`` row written by an earlier release keeps its bypass: strict is only the stored sso+strict."""
    m = Registry.load().get("better-ccflare")
    assert m.effective_auth_mode("sso") == "sso+bypass"
    routers = _routers(m, "sso")
    assert routers["app-better-ccflare"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert "app-better-ccflare-bypass" in routers


def test_only_the_bypass_mode_renders_the_bypass_router():
    m = Registry.load().get("better-ccflare")
    strict = _routers(m, "sso+strict")
    assert strict["app-better-ccflare"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert "app-better-ccflare-bypass" not in strict
    bypass = _routers(m, "sso+bypass")  # the opt-in mode keeps its bypass router
    assert "app-better-ccflare-bypass" in bypass
    assert _routers(m, "app")["app-better-ccflare"]["middlewares"] == ["cs-hsts@file", "cs-strip@file"]


def test_a_stored_bypass_on_an_app_without_paths_renders_plain_sso():
    m = Registry.load().get("heimdall")
    routers = _routers(m, "sso+bypass")
    assert routers["app-heimdall"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"] and "app-heimdall-bypass" not in routers


def test_a_mode_the_app_never_allows_is_still_refused():
    with pytest.raises(EdgeRenderError, match="not allowed"):
        _routers(Registry.load().get("heimdall"), "app")


def test_preview_and_edge_report_the_resolved_mode(bundled):
    install(bundled, "better-ccflare", auth_mode="sso", exposure="domain")
    body = Api(bundled).client().post("/api/apps/better-ccflare/install/preview").json()
    assert body["auth"]["mode"] == "sso+bypass" and body["auth"]["allowed"] == ["sso+strict", "app", "sso+bypass"]
    got = next(a for a in edge.edge_apps(bundled) if a.manifest.id == "better-ccflare")
    assert got.auth_mode == "sso+bypass"


def test_strict_is_refused_on_an_app_without_bypass_paths():
    bad(make(auth={"default": "sso+strict", "allowed": ["sso+strict"]}), "sso+strict needs auth.bypass_paths")
    m = ok(make(auth={"default": "sso+strict", "allowed": ["sso+strict"], "bypass_paths": ["/api"]}))
    assert m.effective_auth_mode("sso") == "sso+strict"  # no sso+bypass allowed: the old row has nothing else to mean


def test_a_custom_app_bypass_mode_is_plain_sso():
    base = {"slug": "demo", "image": "example.com/demo", "web_port": 8080}
    m = to_manifest(CustomAppDefinition(**base, auth="sso+bypass"))
    assert m.auth.default == "sso" and m.auth_allowed == ("sso",)
    m = to_manifest(CustomAppDefinition(**base, auth="app", own_login=True, login_check={"path": "/", "expect": [401]}))
    assert m.auth.default == "app" and m.auth_allowed == ("sso", "app")
