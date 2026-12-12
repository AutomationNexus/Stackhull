"""The ACME HTTP-01 webroot handler (allowlist entry, path containment)."""

from __future__ import annotations

import os

import pytest
from _api_helpers import make_api

from stackhull.api.deps import PUBLIC_ROUTES

CHALLENGE = "/.well-known/acme-challenge/"


@pytest.fixture
def api(cli):
    api = make_api(cli)
    d = api.rt.paths.root / "acme" / "webroot" / ".well-known" / "acme-challenge"
    d.mkdir(parents=True)
    (d / "tok_en-1").write_bytes(b"tok_en-1.thumbprint")
    (api.rt.paths.root / "acme" / "secret.txt").write_bytes(b"outside")
    api.dir = d
    return api


def test_serves_a_token_as_plain_text_without_auth(api):
    r = api.client(token=False).get(CHALLENGE + "tok_en-1")
    assert r.status_code == 200 and r.content == b"tok_en-1.thumbprint"
    assert r.headers["content-type"].startswith("text/plain")
    assert ("GET", CHALLENGE + "{token}") in PUBLIC_ROUTES


@pytest.mark.parametrize("token", ["missing", "a" * 129, "..", "%2e%2e%2fsecret.txt", "..%2fsecret.txt", "a.b", "tok%00"])
def test_everything_else_is_404(api, token):
    r = api.client(token=False).get(CHALLENGE + token)
    assert r.status_code == 404


def test_traversal_never_leaves_the_webroot(api):
    c = api.client(token=False)
    assert c.get("/.well-known/acme-challenge/../../../secret.txt").status_code in (404, 401)
    assert c.get(CHALLENGE + "..%2F..%2F..%2Fsecret.txt").status_code == 404


@pytest.mark.skipif(os.name != "posix", reason="symlinks need privileges on Windows")
def test_a_symlink_out_of_the_webroot_is_404(api):
    (api.dir / "link").symlink_to(api.rt.paths.root / "acme" / "secret.txt")
    assert api.client(token=False).get(CHALLENGE + "link").status_code == 404


def test_only_get_is_routed(api):
    assert api.client(token=False).post(CHALLENGE + "tok_en-1").status_code in (401, 404, 405)
