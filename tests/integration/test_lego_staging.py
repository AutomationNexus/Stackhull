"""A real Let's Encrypt STAGING certificate through ``run_lego`` and the store parser.

Never runs in CI. It needs Linux, Docker, ``CS_TEST_ACME=1`` and an operator-supplied test zone
through env: ``CS_TEST_ACME_DOMAIN`` (a name in a Cloudflare zone you control), ``CS_TEST_ACME_EMAIL``
and ``CS_TEST_CF_TOKEN`` (Zone:DNS:Edit). The binding proof is the gate run.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from stackhull.certs.lego import LegoRequest, clean_certificates, run_lego
from stackhull.certs.preflight import TOKEN_SECRET
from stackhull.certs.store import parse_bundle
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.docker.controller import Docker

pytestmark = [pytest.mark.linux, pytest.mark.docker]
NEEDED = ("CS_TEST_ACME_DOMAIN", "CS_TEST_ACME_EMAIL", "CS_TEST_CF_TOKEN")


def test_lego_issues_a_staging_certificate_by_dns01(state_dir):
    if os.environ.get("CS_TEST_ACME") != "1" or not all(os.environ.get(k) for k in NEEDED):
        pytest.skip("set CS_TEST_ACME=1 and " + ", ".join(NEEDED))
    domain, email = os.environ["CS_TEST_ACME_DOMAIN"], os.environ["CS_TEST_ACME_EMAIL"]
    db = Database(state_dir.db)
    db.migrate()
    secrets = SecretStore(state_dir, db)
    secrets.set(TOKEN_SECRET, os.environ["CS_TEST_CF_TOKEN"], kind="token")
    rt = SimpleNamespace(db=db, paths=state_dir, secrets=secrets, docker=Docker())
    req = LegoRequest((domain,), email, "dns01_cloudflare", True, "bridge", 1)
    try:
        out = run_lego(rt, req)
        info = parse_bundle(out.fullchain, out.key, (domain,))
    finally:
        clean_certificates(rt)
    assert info.serial and domain in info.sans
    assert not list((state_dir.root / "acme" / "lego").glob("certificates/default.*"))
