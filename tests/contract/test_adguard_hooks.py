"""Adguard's first-run wizard answer, the kept-config login and the read-only ``adopt``."""

from __future__ import annotations

import json

import pytest
from _links_helpers import LinkCtx

from stackhull.certs import adguard_dot
from stackhull.core import activity
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import ScopeError, V1App


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "adguard", name, *args, **kw)


def adopt(env):
    return phase(env, "adopt", V1App("AdGuard", "/old", {}, "sha256:0"), mode="adopt")


def markers(env):
    return activity.list_recent(env.rt.db, 50, action=adguard_dot.MARKER)


def put_conf(env, text):
    (env.dir("adguard") / "AdGuardHome.yaml").write_text(text, encoding="utf-8")


def test_wizard_open_one_configure_call_with_web_3000_dns_53_and_admin(infra):
    env = infra("adguard")
    env.rt.docker.add_container("cs-adguard", project="cs-adguard", service="main", labels={MANAGED_LABEL: "true"})
    put_conf(env, "http:\n  address: 0.0.0.0:3000\n")  # what AdGuard wrote after the wizard (DoH is set next)
    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "adguard", "post_install", mode="install")
    pw = env.key("adguard", "admin_password")
    assert res.ok, res.message
    assert "insecure_enabled: true" in (env.dir("adguard") / "AdGuardHome.yaml").read_text(encoding="utf-8")
    (body,) = env.adguard.configures
    assert body == {"web": {"ip": "0.0.0.0", "port": 3000}, "dns": {"ip": "0.0.0.0", "port": 53},
                    "username": "admin", "password": pw}
    assert env.adguard.user == ("admin", pw)
    assert all(pw not in line for line in ctx.lines)  # the password never reaches the job log
    (mark,) = markers(env)  # the wizard path marks a fresh install, once, with no value in it
    assert mark.target == "adguard" and mark.detail == {"wizard": True}


def test_wizard_closed_the_stored_password_logs_in_without_a_second_configure(infra):
    env = infra("adguard")
    env.adguard.claim("admin", env.key("adguard", "admin_password"))
    assert phase(env, "post_install", mode="install").ok
    assert not env.adguard.configures and ("POST", "/control/login") in env.adguard.requests
    assert markers(env) == []  # the login path is no fresh install


def test_wizard_closed_with_another_admin_fails_with_the_enter_current_value_message(infra):
    env = infra("adguard")
    env.adguard.claim("admin", "the-operators-own-password")
    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "adguard", "post_install", mode="install")
    assert not res.ok and res.status == "failed"
    assert "already configured with another admin" in res.message and "Enter current value" in res.message
    pw = env.key("adguard", "admin_password")
    assert pw not in res.message and all(pw not in line for line in ctx.lines)


def test_a_failing_configure_is_reported_without_the_password(infra):
    env = infra("adguard")
    real = env.adguard.handle
    env.adguard.handle = lambda m, p, h, b: (500, [], b"") if p.endswith("configure") else real(m, p, h, b)
    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "adguard", "post_install", mode="install")
    assert not res.ok and "500" in res.message
    pw = env.key("adguard", "admin_password")
    assert pw not in res.message and all(pw not in line for line in ctx.lines)


@pytest.mark.parametrize("address,port", [("0.0.0.0:8080", "8080"), ("[::]:3001", "3001")])
def test_adopt_fails_when_the_web_port_is_not_3000(infra, address, port):
    env = infra("adguard")
    put_conf(env, f"http:\n  address: '{address}'\n")
    res = adopt(env)
    assert not res.ok and f"AdGuard's web UI is on port {port}; set it to 3000 in AdGuard first" in res.message


@pytest.mark.parametrize("text", ["http:\n  address: 0.0.0.0:3000\n", "http: {}\n", ""])
def test_adopt_with_port_3000_or_unknown_gives_the_checklist_and_writes_nothing(infra, text):
    env = infra("adguard")
    put_conf(env, text)
    res = adopt(env)
    assert res.ok and res.writes == 0
    assert res.value.checklist == ["AdGuard: the v1 admin is kept; record its password with Enter current value"]
    assert not res.value.secrets_adopted


def test_adopt_mode_refuses_writes(infra):
    env = infra("adguard")
    ctx = hookctx.build_context(LinkCtx(env.rt), "adguard", mode="adopt")
    ctx.arm(30)
    with pytest.raises(ScopeError):
        ctx.files.write("config", "AdGuardHome.yaml", "x")
    with pytest.raises(ScopeError):
        ctx.secrets.put("admin_password", "x")


def test_configure_without_the_certs_mount_never_logs_in_through_the_real_hook_context(infra):
    # an adguard that is no certificate consumer (an adopted v1 whose password may not be recorded)
    env = infra("adguard")
    env.rt.docker.add_container("cs-adguard", project="cs-adguard", service="main", labels={MANAGED_LABEL: "true"})
    put_conf(env, "http:\n  address: 0.0.0.0:3000\ntls:\n  enabled: true\n  server_name: adguard.example.com\n")
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and ("POST", "/control/login") not in env.adguard.requests
    marker = env.dir("adguard") / "cs-tls.failed"
    assert not marker.exists(), marker.read_text()


def test_an_adopted_v1_never_gets_the_fresh_marker_and_the_reconcile_leaves_it(infra):
    # the migration cutover runs adopt, health and configure (never post_install); none of them marks
    env = infra("adguard")
    env.rt.docker.add_container("cs-adguard", project="cs-adguard", service="main", labels={MANAGED_LABEL: "true"})
    text = "http:\n  address: 0.0.0.0:3000\ndns:\n  allowed_clients:\n    - phone-of-alice\n"
    put_conf(env, text)
    assert adopt(env).ok
    assert phase(env, "configure", mode="install").ok
    assert markers(env) == []
    assert adguard_dot.marker_id(env.rt) is None and adguard_dot.reconcile(env.rt) == "no_marker"
    assert (env.dir("adguard") / "AdGuardHome.yaml").read_text(encoding="utf-8") == text  # byte for byte
    assert activity.list_recent(env.rt.db, 50, action="adguard.dot.*") == []


OWN_ADMIN_CONF = (
    "http:\n  address: 0.0.0.0:3000\n"
    "users:\n  - name: operator\n    password: $2a$10$notarealhashnotarealhashnotarealhashnotarealhash\n"
)


def login_names(env):
    """The user names posted to /control/login, in order (the fake records only the path, so spy on the body)."""
    seen = []
    real = env.adguard.handle

    def spy(method, path, headers, body):
        if path.endswith("/control/login") and body:
            seen.append(json.loads(body).get("name"))
        return real(method, path, headers, body)

    env.adguard.handle = spy
    return seen


def test_an_adopted_admin_with_another_name_logs_in_when_the_wizard_is_closed(infra):
    env = infra("adguard")
    put_conf(env, OWN_ADMIN_CONF)
    env.adguard.claim("operator", env.key("adguard", "admin_password"))
    names = login_names(env)
    res = phase(env, "post_install", mode="install")
    assert res.ok, res.message
    assert names == ["operator"] and not env.adguard.configures


def test_a_rewrite_sync_logs_in_as_the_configs_own_admin(infra):
    env = infra("adguard")
    put_conf(env, OWN_ADMIN_CONF)
    env.adguard.claim("operator", env.key("adguard", "admin_password"))
    names = login_names(env)
    res = phase(env, "dns_rewrites", "list", [])
    assert res.ok and names == ["operator"]
    assert ("GET", "/control/rewrite/list") in env.adguard.requests  # past the login: the next request was made


MULTI_USER_CONF = (
    "http:\n  address: 0.0.0.0:3000\n"
    "users:\n  - name: alice\n  - name: bob\n  - name: carol\n"
)


def test_several_users_without_admin_skip_the_rewrite_sync_without_guessing(infra):
    """The stored password's owner cannot be told apart: assuming the first user would break every hook login."""
    env = infra("adguard")
    put_conf(env, MULTI_USER_CONF)
    env.adguard.claim("alice", env.key("adguard", "admin_password"))
    names = login_names(env)
    jctx = LinkCtx(env.rt)
    res = hookctx.run_phase(jctx, "adguard", "dns_rewrites", "list", [])
    assert res.ok and res.value == {"reason": "admin user ambiguous"}
    assert names == []  # none of the three is tried as the stored password's owner
    assert ("GET", "/control/rewrite/list") not in env.adguard.requests
    assert any("3 users" in line and "rewrite sync is skipped" in line for line in jctx.lines)


def test_post_install_with_several_users_without_admin_does_not_guess_or_fail(infra):
    env = infra("adguard")
    put_conf(env, MULTI_USER_CONF)
    env.adguard.claim("alice", env.key("adguard", "admin_password"))
    names = login_names(env)
    assert phase(env, "post_install", mode="install").ok
    assert names == [] and ("POST", "/control/login") not in env.adguard.requests


@pytest.mark.parametrize(
    "conf",
    [
        "http:\n  address: 0.0.0.0:3000\n",  # no users block
        "users:\n  - name: admin\n  - name: other\n",  # admin is listed, so it is used
        "users: []\n",
        "users: nope\n",
        "users: [unclosed\n",  # not YAML: the default name, never a failure
        "- name: other\n",  # a list, not a mapping: no users block
        "just text\n",  # a scalar
    ],
)
def test_the_default_admin_name_is_kept_when_the_config_lists_it_or_names_no_user(infra, conf):
    env = infra("adguard")
    put_conf(env, conf)
    env.adguard.claim("admin", env.key("adguard", "admin_password"))
    names = login_names(env)
    assert phase(env, "post_install", mode="install").ok
    assert names == ["admin"]
