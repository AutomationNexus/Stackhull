"""Wg-easy's domain requirement and its read-only ``adopt`` notes, and its login check."""

from __future__ import annotations

from pathlib import Path

import pytest
from _links_helpers import LinkCtx

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx, login_guard
from stackhull.lifecycle.hooks import V1App

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "wg-easy", name, *args, **kw)


def test_pre_install_fails_without_an_edge_domain(infra):
    res = phase(infra("wg-easy", domain=""), "pre_install", mode="install")
    assert not res.ok and "wg-easy needs a domain: clients connect to the app's host name" in res.message


def test_pre_install_passes_with_a_domain(infra):
    assert phase(infra("wg-easy"), "pre_install", mode="install").ok


def test_adopt_notes_the_admin_recreation_the_client_import_and_the_unrendered_dns_default(infra):
    env = infra("wg-easy")
    res = phase(env, "adopt", V1App("WG-Easy", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.writes == 0
    text = " ".join(res.value.notes)
    assert "create the admin user admin" in text and "cs credentials reveal wg-easy password" in text
    assert "wg0.json" in text and "Initial setup (INIT_ENABLED) turned off" in text
    assert "WG_DEFAULT_DNS is not rendered" in text


@pytest.mark.parametrize(
    ("status", "want"),
    [
        (401, "on"),  # v15 answers a wrong password with 401
        (200, "off"),  # no password: /api/auth/methods reports passwordDisabled
        (404, "unknown"),
    ],
)
def test_login_check_reads_the_anonymous_api_answer(monkeypatch, status, want):
    m = load_manifest(BUNDLED / "wg-easy" / "app.yml")
    monkeypatch.setattr(login_guard, "http_get", lambda rt, name, port, path, host=None: (status, {}))
    assert login_guard._declared(None, m) == want
