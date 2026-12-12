"""The better-ccflare bundled app (manifest, edge bypass) and its ``apps.ccflare_api_keys`` doctor check."""

from __future__ import annotations

import sqlite3
from types import SimpleNamespace

import pytest
import yaml
from _render_helpers import ctx, settings as make_settings

from stackhull.apps import ccflare_keys_check as cc
from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.lifecycle import records
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates
from stackhull.render.traefik import AppEdge, render_edge


def test_the_manifest_is_in_the_registry_with_its_settings():
    m = Registry.load().get("better-ccflare")
    assert m.containers.main.tag == "3.6.23" and m.http_port == 8080
    assert m.containers.main.command == ("--serve", "--port", "8080")
    # its own login is the default; a first install renders the strict sign-in first and moves once login_check
    # passes. The bypass is a second SSO mode, never the one a fresh install starts on.
    assert m.auth.default == "app" and m.login_policy and m.sso_mode == "sso+strict"
    assert m.install_auth_mode == "sso+strict" and "sso+bypass" in m.auth_allowed
    assert m.auth.bypass_paths == ("/v1", "/health")
    assert m.settings_extra_env.enabled and len(m.settings) == 14


def test_the_rendered_command_is_the_image_default():
    """The pinned entrypoint exits on any flag its parser does not know, so the manifest must not add one."""
    m = Registry.load().get("better-ccflare")
    rendered = render_app(m, ctx(), load_templates("better-ccflare"))
    services = yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]
    assert services["better-ccflare"]["command"] == ["--serve", "--port", "8080"]


# The variables the pinned release (3.6.23, its configuration reference) reads. A setting whose variable is not in
# this set renders an environment value nothing consumes, which the dashboard would still present as a live switch.
READ_BY_THE_PIN = frozenset({
    "LB_STRATEGY", "SESSION_DURATION_MS", "CCFLARE_DISABLE_COMBO_SESSION_FALLBACK", "RETRY_ATTEMPTS", "RETRY_DELAY_MS",
    "RETRY_BACKOFF", "STORE_PAYLOADS", "DATA_RETENTION_DAYS", "REQUEST_RETENTION_DAYS", "LOG_LEVEL", "LOG_FORMAT",
    "NIGHT_WINDOW", "NIGHT_TZ", "HEALTH_DETAIL_ENABLED",
})  # fmt: skip


def test_every_setting_renders_a_variable_the_pinned_release_reads():
    m = Registry.load().get("better-ccflare")
    assert m.containers.main.tag == "3.6.23"  # a pin move re-checks this list against the new reference
    assert {s.env for s in m.settings} <= READ_BY_THE_PIN
    assert "BETTER_CCFLARE_SHOW_COMBOS" not in {s.env for s in m.settings}  # removed upstream: the toggle did nothing
    rendered = render_app(m, ctx(), load_templates("better-ccflare"))
    env = yaml.safe_load(rendered.compose_yaml.decode("utf-8"))["services"]["better-ccflare"]["environment"]
    assert "BETTER_CCFLARE_SHOW_COMBOS" not in env


def test_the_first_start_only_setting_says_so_and_the_strategy_names_its_trade_off():
    by_key = {s.key: s for s in Registry.load().get("better-ccflare").settings}
    legacy = by_key["disable_combo_session_fallback"]
    assert "first start only" in legacy.label and "read once" in legacy.help  # a later toggle does nothing
    lb = by_key["lb_strategy"]
    assert lb.default == "session-affinity"  # the default itself is unchanged
    assert "not upstream's default" in lb.help and "metadata.user_id" in lb.help


def test_the_health_probe_reads_an_answer_that_does_not_need_an_account():
    """/health is 503 until an account exists, so a fresh install would never pass its health gate."""
    m = Registry.load().get("better-ccflare")
    probe = m.health.probe()
    assert probe.path == "/api/accounts" and probe.expect == (200, 401)


def test_a_first_install_renders_the_strict_sign_in_and_no_bypass_router():
    """The opt-in bypass is not what a fresh install gets: every path, /v1 included, starts behind the sign-in."""
    m = Registry.load().get("better-ccflare")
    assert m.install_auth_mode == "sso+strict"
    out = render_edge(make_settings(), [AppEdge(m, "domain", m.install_auth_mode)], ("172.30.0.1", 8800))
    doc = yaml.safe_load(next(v for k, v in out.files.items() if k.endswith("better-ccflare.yml")))
    assert "app-better-ccflare-bypass" not in doc["http"]["routers"]
    assert doc["http"]["routers"]["app-better-ccflare"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]


def test_only_v1_and_health_bypass_sso_and_not_a_longer_path():
    m = Registry.load().get("better-ccflare")
    out = render_edge(make_settings(), [AppEdge(m, "domain", "sso+bypass")], ("172.30.0.1", 8800))
    doc = yaml.safe_load(next(v for k, v in out.files.items() if k.endswith("better-ccflare.yml")))
    rule = doc["http"]["routers"]["app-better-ccflare-bypass"]["rule"]
    assert "Path(`/v1`)" in rule and "PathPrefix(`/v1/`)" in rule and "Path(`/health`)" in rule
    assert "PathPrefix(`/v1`)" not in rule  # /v1x stays behind SSO
    assert doc["http"]["routers"]["app-better-ccflare"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]


def _ctx(tmp_path, *, installed=True, exposure="domain", mode="sso+bypass"):
    db = Database(tmp_path / "cs.db")
    db.migrate()
    if installed:
        records.upsert_app(db, "better-ccflare", options={}, exposure=exposure, auth_mode=mode)
        records.mark_installed(db, "better-ccflare", 1)
    settings = SimpleNamespace(paths=SimpleNamespace(config_root=str(tmp_path / "cfg")))
    return SimpleNamespace(db=db, settings=settings, registry=Registry.load())


def _make_db(tmp_path, rows, *, table=True):
    d = tmp_path / "cfg" / "Better-ccflare"
    d.mkdir(parents=True)
    conn = sqlite3.connect(d / "better-ccflare.db")
    if table:
        conn.execute("CREATE TABLE api_keys (id TEXT, hashed_key TEXT, is_active INTEGER DEFAULT 1)")
        conn.executemany("INSERT INTO api_keys VALUES (?, ?, ?)", rows)
    conn.commit()
    conn.close()


@pytest.mark.parametrize("mode", ["sso+bypass", "app"])
def test_no_active_key_fails_while_the_mode_leaves_v1_open(tmp_path, mode):
    _make_db(tmp_path, [("a", "hash-secret-1", 0)])
    r = cc.check_ccflare_api_keys(_ctx(tmp_path, mode=mode))
    assert r.status == "fail" and "hash-secret-1" not in r.summary + str(r.data)
    assert mode in r.summary and "Require StackHull login" not in r.hint and "cs app login" not in r.hint
    assert "PUT /api/apps/better-ccflare/auth-mode" in r.hint and "sso+strict" in r.hint


def test_no_active_key_is_ok_under_the_strict_sign_in(tmp_path):
    _make_db(tmp_path, [])
    r = cc.check_ccflare_api_keys(_ctx(tmp_path, mode="sso+strict"))
    assert r.status == "ok" and r.data == {"active_keys": 0, "auth_mode": "sso+strict"}


def test_a_plain_sso_row_from_an_earlier_release_counts_as_the_open_bypass(tmp_path):
    """A stored plain ``sso`` renders the bypass, so with no key the check must not call it safe."""
    _make_db(tmp_path, [])
    r = cc.check_ccflare_api_keys(_ctx(tmp_path, mode="sso"))
    assert r.status == "fail" and r.data == {"active_keys": 0, "auth_mode": "sso+bypass"}


def test_an_empty_table_fails_on_the_open_bypass_mode(tmp_path):
    _make_db(tmp_path, [])
    assert cc.check_ccflare_api_keys(_ctx(tmp_path)).status == "fail"


def test_an_active_key_is_ok(tmp_path):
    _make_db(tmp_path, [("a", "h1", 1), ("b", "h2", 0)])
    r = cc.check_ccflare_api_keys(_ctx(tmp_path))
    assert r.status == "ok" and r.data == {"active_keys": 1}


@pytest.mark.parametrize("make", [False, True])
def test_a_missing_database_or_table_is_not_a_failure(tmp_path, make):
    if make:
        _make_db(tmp_path, [], table=False)
    assert cc.check_ccflare_api_keys(_ctx(tmp_path)).status == "ok"


def test_not_installed_or_not_on_the_domain_reports_nothing(tmp_path):
    assert cc.check_ccflare_api_keys(_ctx(tmp_path, installed=False)) is None
    assert cc.check_ccflare_api_keys(_ctx(tmp_path, exposure="lan")) is None


def test_the_image_healthcheck_is_off_so_a_fresh_install_is_not_unhealthy():
    """The image's own HEALTHCHECK curls /health (503 with zero accounts), which Docker reports unhealthy."""
    m = Registry.load().get("better-ccflare")
    assert m.containers.main.image_healthcheck == "disable"
