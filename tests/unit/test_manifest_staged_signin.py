"""``install_auth`` / ``setup_check`` on the manifest, their validation and their hook declaration."""

from __future__ import annotations

import textwrap

import pytest

from stackhull.apps.manifest import LoginCheck, ManifestError, parse_manifest
from stackhull.lifecycle.hooks import HookLoadError, HookLoader

BASE = """
id: probe
name: Probe
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/probe
    tag: "1"
    runs_as: image
    web_port: 8080
health: { http: { container: main, port: 1, path: / }, timeout: 3 }
exposure: { default: internal, allowed: [internal] }
"""

STAGED = """
own_login: true
auth: { default: app, allowed: [app] }
setup_check: hook
install_auth: sso
"""


def manifest(text: str = ""):
    return parse_manifest(textwrap.dedent(BASE) + textwrap.dedent(text), "probe/app.yml")


def test_a_staged_app_parses_and_offers_its_sso_mode():
    m = manifest(STAGED)
    assert m.auth.default == "app"
    assert m.auth_allowed == ("app", "sso")  # install_auth is appended, not a second SSO variant
    assert (m.sso_mode, m.install_auth_mode, m.staged_signin) == ("sso", "sso", True)
    assert m.has_login_toggle is True


def test_a_declarative_setup_check_keeps_its_probe_shape():
    m = manifest(
        """
        own_login: true
        auth: { default: app, allowed: [app] }
        setup_check: { path: /setup, expect: ["3xx"], location: /login }
        install_auth: sso
        """
    )
    assert isinstance(m.setup_check, LoginCheck)
    assert (m.setup_check.path, m.setup_check.expect, m.setup_check.location) == ("/setup", ("3xx",), "/login")


def test_a_bypass_app_stages_on_sso_bypass():
    m = manifest(
        """
        own_login: true
        auth: { default: app, allowed: [app, sso+bypass], bypass_paths: [/api] }
        setup_check: hook
        install_auth: sso+bypass
        """
    )
    assert (m.sso_mode, m.install_auth_mode) == ("sso+bypass", "sso+bypass")


def test_without_the_fields_every_manifest_behavior_is_unchanged():
    """Backward compatibility: the old shape parses to the same allowed set and the same first-install mode."""
    m = manifest(
        """
        own_login: true
        auth: { default: app }
        login_check: hook
        """
    )
    assert m.auth_allowed == ("sso", "app") and m.sso_mode == "sso"
    assert (m.install_auth, m.setup_check, m.staged_signin) == (None, None, False)
    assert m.install_auth_mode == "app"  # auth.default, as before staged sign-in


def test_setup_check_without_install_auth_is_rejected():
    """Nothing stages the app, so the probe would never be read: refuse it rather than accept a dead field."""
    with pytest.raises(ManifestError, match="setup_check: needs install_auth"):
        manifest(
            """
            own_login: true
            auth: { default: app }
            login_check: hook
            setup_check: hook
            """
        )


def test_install_auth_needs_a_setup_check():
    with pytest.raises(ManifestError, match="install_auth: needs a setup_check"):
        manifest(
            """
            own_login: true
            auth: { default: app, allowed: [app] }
            install_auth: sso
            """
        )


def test_install_auth_must_be_the_apps_one_sso_mode():
    with pytest.raises(ManifestError, match=r"install_auth: must be the app's SSO mode 'sso\+bypass'"):
        manifest(
            """
            own_login: true
            auth: { default: app, allowed: [app, sso+bypass] }
            setup_check: hook
            install_auth: sso
            """
        )


@pytest.mark.parametrize(
    ("text", "message"),
    [
        # sso+bypass needs bypass paths, and sso must not have them
        (
            """
            own_login: true
            auth: { default: app, allowed: [app, sso+bypass] }
            setup_check: hook
            install_auth: sso+bypass
            """,
            "install_auth: sso\\+bypass needs auth.bypass_paths",
        ),
        (
            """
            own_login: true
            auth: { default: app, allowed: [app], bypass_paths: [/api] }
            setup_check: hook
            install_auth: sso
            """,
            "install_auth: sso needs no auth.bypass_paths",
        ),
        # a first install starts behind the SSO mode, so the app's default must be its own login
        (
            """
            own_login: true
            auth: { default: sso }
            setup_check: hook
            install_auth: sso
            """,
            "install_auth: needs own_login: true, 'app' in allowed and auth.default: app",
        ),
        # the two staging mechanisms cannot both own the first install
        (STAGED + "login_policy: true\n", "install_auth: cannot go with login_policy"),
    ],
)
def test_install_auth_rejects_an_inconsistent_first_install(text, message):
    with pytest.raises(ManifestError, match=message):
        manifest(text)


def test_install_auth_is_a_literal():
    with pytest.raises(ManifestError, match="install_auth"):
        manifest(
            """
            own_login: true
            auth: { default: app, allowed: [app] }
            setup_check: hook
            install_auth: app
            """
        )


class _Registry:
    """The three answers ``HookLoader`` asks of a registry."""

    def __init__(self, m, root):
        self.m, self.root = m, root

    def get(self, app_id):
        return self.m

    def app_root(self, app_id):
        return self.root

    def source_of(self, app_id):
        return "bundled"


def test_setup_check_hook_needs_a_function(tmp_path):
    m = manifest(STAGED)
    with pytest.raises(HookLoadError, match="setup_check: hook needs a setup_check function"):
        HookLoader(_Registry(m, tmp_path / "apps"), tmp_path / "apps").module("probe")


def test_a_setup_check_function_must_be_declared(tmp_path):
    m = manifest(
        """
        own_login: true
        auth: { default: app, allowed: [app] }
        login_check: hook
        """
    )
    d = tmp_path / "apps" / "probe"
    d.mkdir(parents=True)
    (d / "hooks.py").write_text("def setup_check(ctx):\n    return 'on'\n", encoding="utf-8")
    with pytest.raises(HookLoadError, match="function setup_check needs setup_check: hook in app.yml"):
        HookLoader(_Registry(m, tmp_path / "apps"), tmp_path / "apps").module("probe")
