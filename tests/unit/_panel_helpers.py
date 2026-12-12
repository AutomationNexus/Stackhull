"""Builders for the WP-34 panel tests: fixture apps with the login, GPU and VPN facts, and a bundled-catalog runtime."""

from __future__ import annotations

import pytest
from _api_helpers import Api
from _cli_helpers import CliHost, build_runtime, configure, stub_images
from _lifecycle_helpers import ProbeDocker

from stackhull.apps.registry import Registry
from stackhull.core.runtime import BootstrapConfig, open_runtime
from stackhull.lifecycle import records

TEMPLATE = """
id: {id}
name: {id}
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: image
    web_port: {web}
    ports:
      - {{ container: 6881, proto: tcp, default_host: {host} }}
exposure: {{ default: lan, allowed: [lan, domain] }}
health: {{ http: {{ container: main, port: 1, path: / }}, timeout: 3 }}
{extra}
"""
APPS = {
    "plain": "",
    "gpuvpn": "capabilities: [gpu, vpn]",
    "login": "auth: { default: app }\nown_login: true\nlogin_check: { path: /v, expect: [403] }",
    "hooked": "auth: { default: sso }\nown_login: true\nlogin_check: hook",
    "onlyapp": "auth: { default: app, allowed: [app] }\nown_login: true",
    "withsec": (
        "secrets:\n  - { name: pw, kind: password, harvest: preseed }\n"
        "  - { name: fixed, kind: password, harvest: preseed, rotatable: false }\n"
        "  - { name: made, kind: api_key, harvest: readback }\n"
        "  - { name: pw_hash, kind: derived, from: pw, algo: bcrypt }\n"
        "checklist:\n  - { id: step, title: Do the step, unless_secret: made }\n  - { id: other, title: Another }"
    ),
    "tuned": (
        "secrets:\n  - { name: key, kind: api_key, harvest: none, env: TUNED_KEY, rotatable: true }\n"
        "settings:\n"
        "  - { key: strategy, env: LB_STRATEGY, type: enum, choices: [round_robin, session], default: session, label: S }\n"
        "  - { key: retries, env: RETRIES, type: int, min: 0, max: 10, label: Retries }\n"
        "  - { key: debug, env: DEBUG_ON, type: bool, label: Debug }\n"
        "  - { key: note, env: NOTE, type: string, max_length: 8, label: Note }\n"
        "settings_extra_env: { enabled: true }"
    ),
    "ssoonly": "auth: { default: sso, allowed: [sso] }\nexposure_note: x" if False else "auth: { default: sso, allowed: [sso] }",
    # WP-244: an app with bypass paths has ONE SSO mode (sso+bypass); app is the only other choice
    "bypass": "own_login: true\nauth: { default: sso+bypass, bypass_paths: [/api] }\nlogin_check: hook",
    # WP-261i: an app whose own login is the default, and which renders its SSO mode on a first install
    "policy": (
        "own_login: true\nauth: { default: app, allowed: [sso, app] }\n"
        "login_check: { path: /v, expect: [403] }\nlogin_policy: true"
    ),
    # D1: a first install starts behind Stackhull's sign-in; its own login exists only once setup is finished
    "staged": (
        "own_login: true\nauth: { default: app, allowed: [app] }\n"
        "setup_check: { path: /s, expect: [403] }\ninstall_auth: sso"
    ),
    # D1 with both probes (autobrr's shape): the setup check proves the account, the login check that it is on
    "stagedlogin": (
        "own_login: true\nauth: { default: app, allowed: [app] }\n"
        "login_check: { path: /v, expect: [403] }\n"
        "setup_check: { path: /s, expect: [403] }\ninstall_auth: sso"
    ),
    # a policy app with both SSO variants allowed: the first is the strict mode a fresh install starts on, the
    # bypass is the second, and an installed host may still have it stored
    "policybypass": (
        "own_login: true\nauth: { default: app, allowed: [sso+strict, app, sso+bypass], bypass_paths: [/api] }\n"
        "login_check: hook\nlogin_policy: true"
    ),
    # two SSO variants allowed: the guard must fall back to the first (strict), never to the bypass
    "twosso": (
        "own_login: true\nauth: { default: app, allowed: [sso, app, sso+bypass] }\n"
        "login_check: { path: /v, expect: [403] }"
    ),
}


@pytest.fixture
def papi(cli, state_dir, tmp_path, cheap_hash):
    """A configured API over the fixture apps in ``APPS``."""
    root = tmp_path / "apps"
    for i, (app_id, extra) in enumerate(APPS.items()):
        (root / app_id).mkdir(parents=True)
        (root / app_id / "app.yml").write_text(
            TEMPLATE.format(id=app_id, web=22000 + i, host=7000 + i, extra=extra), encoding="utf-8")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    api = Api(rt)
    yield api
    rt.db.close()


@pytest.fixture
def bundled(state_dir, tmp_path):
    """A configured runtime over the bundled catalog (for heimdall and qbittorrent)."""
    rt = configure(open_runtime(
        bootstrap=BootstrapConfig(port=8800, state_dir=state_dir.root),
        docker=ProbeDocker(), registry=Registry.load(), images=stub_images(), host=CliHost()))
    yield rt
    rt.db.close()


def install(rt, app_id, *, auth_mode=None, options=None, exposure="lan"):
    """Mark ``app_id`` installed with the given mode."""
    m = rt.registry.get(app_id)
    records.upsert_app(rt.db, app_id, options=options or {}, exposure=exposure, auth_mode=auth_mode or m.auth.default)
    records.mark_installed(rt.db, app_id, 1)
    return m
