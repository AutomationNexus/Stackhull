"""WP-20a: the hook loader (by file location, lazy, validated against the manifest)."""

from __future__ import annotations

import sys

import pytest
from _hook_helpers import make_app

from stackhull.apps.manifest import parse_manifest
from stackhull.apps.registry import Registry
from stackhull.lifecycle.hooks import HookLoader, HookLoadError, hook_name_for

OK = "def pre_install(ctx):\n    return 1\n"


def test_hyphenated_id_loads(tmp_path):
    loader = make_app(tmp_path, "hook-demo", None)
    (tmp_path / "hook-demo" / "hooks.py").write_text(OK + "def login_check(ctx):\n    return 1\n")
    fn = loader.function("hook-demo", "pre_install")
    assert fn is not None and fn.__module__ == "stackhull.apps._hooks.hook_demo"


def test_loading_is_lazy(tmp_path):
    loader = make_app(tmp_path, "lazyapp", OK + "def login_check(ctx):\n    return 1\n")
    name = "stackhull.apps._hooks.lazyapp"
    assert name not in sys.modules
    assert loader.function("lazyapp", "pre_install") is not None
    assert name in sys.modules
    assert loader.module("lazyapp") is loader.module("lazyapp")


def test_no_hooks_file_means_no_function(tmp_path):
    loader = make_app(tmp_path, "nohooks", None, **{"login_check: hook": "login_check: { path: /, expect: 200 }"})
    assert loader.module("nohooks") is None
    assert loader.function("nohooks", "pre_install") is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="symlinks need linux here")
def test_symlinked_hooks_is_refused(tmp_path):
    loader = make_app(tmp_path, "linked", OK + "def login_check(ctx):\n    return 1\n")
    real = tmp_path / "real.py"
    (tmp_path / "linked" / "hooks.py").rename(real)
    (tmp_path / "linked" / "hooks.py").symlink_to(real)
    with pytest.raises(HookLoadError, match="regular file"):
        loader.module("linked")


def test_custom_or_fixture_app_is_refused(tmp_path):
    loader = make_app(tmp_path, "fixapp", OK + "def login_check(ctx):\n    return 1\n")
    m = loader._registry.get("fixapp")
    loader._registry = Registry([m], fixtures={"fixapp": tmp_path / "fixapp"})
    with pytest.raises(HookLoadError, match="only bundled"):
        loader.module("fixapp")


@pytest.mark.parametrize(
    ("body", "name"),
    [
        ("def pre_instal(ctx):\n    pass\n", "pre_instal"),
        ("def link_arr_movies(ctx, provider):\n    pass\n", "link_arr_movies"),
        ("def pre_install(ctx, extra):\n    pass\n", "pre_install"),
        ("def on_cert_renew(ctx):\n    pass\n", "on_cert_renew"),
        ("def precheck_arr_movies(ctx, provider):\n    pass\n", "precheck_arr_movies"),  # WP-274: a verb, per capability
        ("def rotate(ctx):\n    pass\n", "rotate"),  # #31: rotate takes the secret's name
    ],
)
def test_badhooks_fail_naming_the_function(tmp_path, body, name):
    loader = make_app(tmp_path, "bad", body + "def login_check(ctx):\n    return 1\n")
    with pytest.raises(HookLoadError, match=name):
        loader.module("bad")
    assert "stackhull.apps._hooks.bad" not in sys.modules


def test_a_precheck_hook_for_a_consumed_capability_loads(tmp_path):
    # WP-274: ``precheck_<cap>(ctx, provider)`` runs before the provider health gate (reconcile._Sync.precheck)
    loader = make_app(tmp_path, "pre", OK + "def login_check(ctx):\n    return 1\n"
                      "def precheck_arr_tv(ctx, provider):\n    return 1\n")
    assert loader.function("pre", "precheck_arr_tv") is not None


def test_a_rotate_hook_loads_with_its_default_timeout(tmp_path):
    # #31: ``rotate(ctx, name)`` runs after a rotation's gate; an older manager refuses it as "not a known hook"
    loader = make_app(tmp_path, "rot", OK + "def login_check(ctx):\n    return 1\n"
                      "def rotate(ctx, name):\n    return None\n")
    assert loader.function("rot", "rotate") is not None
    assert loader.timeout("rot", "rotate") == 120


def test_login_check_needs_manifest_flag(tmp_path):
    loader = make_app(tmp_path, "nolc", OK + "def login_check(ctx):\n    return 1\n",
                      **{"login_check: hook": "login_check: { path: /, expect: 200 }"})
    with pytest.raises(HookLoadError, match="login_check"):
        loader.module("nolc")


def test_login_check_hook_without_function_names_the_field(tmp_path):
    loader = make_app(tmp_path, "nofn", OK)
    with pytest.raises(HookLoadError, match="login_check: hook"):
        loader.module("nofn")


def test_login_check_hook_without_hooks_file_fails(tmp_path):
    loader = make_app(tmp_path, "nofile", None)
    with pytest.raises(HookLoadError, match="login_check: hook"):
        loader.module("nofile")


def test_import_error_is_a_load_error(tmp_path):
    loader = make_app(tmp_path, "broken", "raise RuntimeError('boom')\n")
    with pytest.raises(HookLoadError, match="RuntimeError: boom"):
        loader.module("broken")


def test_timeouts_are_capped_at_900(tmp_path):
    loader = make_app(tmp_path, "slow", OK + "def login_check(ctx):\n    return 1\n"
                      "TIMEOUTS = {'pre_install': 5000, 'login_check': 7}\n")
    assert loader.timeout("slow", "pre_install") == 900
    assert loader.timeout("slow", "login_check") == 7
    assert loader.timeout("slow", "health") == 30
    assert loader.timeout("slow", "link_arr_tv") == 60


def test_hook_name_for():
    assert hook_name_for("arr:tv", "link") == "link_arr_tv"
    assert hook_name_for("torrent-client", "unlink") == "unlink_torrent_client"


def test_the_hookdemo_fixture_loads_every_hook():
    from _hook_helpers import FIXTURES

    m = parse_manifest((FIXTURES / "hookdemo" / "app.yml").read_text(encoding="utf-8"), "hookdemo")
    loader = HookLoader(Registry([m]), root=FIXTURES)
    for phase in ("harvest", "pre_install", "health", "post_install", "configure", "on_cert_renew",
                  "adopt", "login_check", "link_arr_tv", "unlink_torrent_client"):
        assert loader.function("hookdemo", phase) is not None, phase
    assert loader.timeout("hookdemo", "configure") == 900
