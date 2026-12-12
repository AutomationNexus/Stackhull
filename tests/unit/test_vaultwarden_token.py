"""Vaultwarden's ``ADMIN_TOKEN`` is an argon2id PHC string derived from the stored admin token."""

from __future__ import annotations

from pathlib import Path

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core import auth
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.render.stack import ensure_derived

M = load_manifest(Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "vaultwarden" / "app.yml")


@pytest.fixture
def store(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SecretStore(state_dir, db)
    db.close()


def test_the_manifest_derives_the_env_from_the_token():
    by = {s.name: s for s in M.secrets}
    assert by["admin_token"].kind == "password" and by["admin_token"].harvest == "preseed"
    h = by["admin_token_hash"]
    assert (h.kind, h.from_, h.algo, h.env) == ("derived", "admin_token", "argon2id", "ADMIN_TOKEN")


def test_the_hash_is_a_phc_string_that_verifies_and_follows_a_rotation(store):
    store.set("vaultwarden.admin_token", "first-token-0123", kind="password", owner_app="vaultwarden")
    ensure_derived(M, store)
    h1 = store.get("vaultwarden.admin_token_hash").reveal()
    assert h1.startswith("$argon2id$") and "m=19456,t=2,p=1" in h1
    assert auth.argon2id_verify(h1, "first-token-0123") and not auth.argon2id_verify(h1, "other")
    ensure_derived(M, store)
    assert store.get("vaultwarden.admin_token_hash").reveal() == h1  # a matching hash keeps its salt
    store.set("vaultwarden.admin_token", "second-token-0123", kind="password", owner_app="vaultwarden")
    ensure_derived(M, store)
    h2 = store.get("vaultwarden.admin_token_hash").reveal()
    assert h2 != h1 and auth.argon2id_verify(h2, "second-token-0123")
