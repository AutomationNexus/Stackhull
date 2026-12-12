"""``derived`` secrets, their hash helpers and ``ensure_derived``."""

from __future__ import annotations

import pytest
from test_manifest import bad, make, ok

from stackhull.core import auth
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.render.stack import ensure_derived

PW = {"name": "password", "kind": "password", "harvest": "preseed"}
HASH = {"name": "password_hash", "kind": "derived", "from": "password", "algo": "bcrypt", "env": "PASSWORD_HASH"}


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def store(state_dir, db):
    return SecretStore(state_dir, db)


@pytest.fixture
def manifest():
    return ok(make(secrets=[PW, HASH]))


def test_a_derived_secret_needs_from_and_algo_and_no_harvest():
    d = ok(make(secrets=[PW, HASH])).secrets[1]
    assert d.kind == "derived" and d.from_ == "password" and d.algo == "bcrypt" and d.harvest == "none"
    bad(make(secrets=[PW, {"name": "h", "kind": "derived", "algo": "bcrypt"}]), "from")
    bad(make(secrets=[PW, {"name": "h", "kind": "derived", "from": "password"}]), "algo")
    bad(make(secrets=[PW, {**HASH, "harvest": "preseed"}]), "harvest")
    bad(make(secrets=[{**PW, "from": "x", "algo": "bcrypt"}]), "derived")
    bad(make(secrets=[PW, {**HASH, "algo": "md5"}]), "algo")


def test_the_source_must_be_a_plain_secret_of_the_same_app():
    bad(make(secrets=[PW, {**HASH, "from": "missing"}]), "non-derived secret")
    bad(make(secrets=[PW, HASH, {**HASH, "name": "second", "from": "password_hash", "env": "X"}]), "non-derived secret")


def test_bcrypt_helpers():
    h = auth.bcrypt_hash("pw")
    assert h.startswith("$2a$12$") and auth.bcrypt_verify(h, "pw") and not auth.bcrypt_verify(h, "other")
    assert not auth.bcrypt_verify("not-a-hash", "pw")
    with pytest.raises(ValueError, match="72"):
        auth.bcrypt_hash("x" * 73)


def test_argon2id_helpers():
    h = auth.argon2id_hash("pw")
    assert h.startswith("$argon2id$") and "m=19456,t=2,p=1" in h
    assert auth.argon2id_verify(h, "pw") and not auth.argon2id_verify(h, "other")


def test_ensure_derived_creates_keeps_and_remakes(store, manifest):
    store.set("demo.password", "first-pass", kind="password", owner_app="demo")
    ensure_derived(manifest, store)
    h1 = store.get("demo.password_hash").reveal()
    assert auth.bcrypt_verify(h1, "first-pass")
    ensure_derived(manifest, store)  # a matching hash is kept: a new salt would change the render hash
    assert store.get("demo.password_hash").reveal() == h1
    store.set("demo.password", "second-pass", kind="password", owner_app="demo")
    ensure_derived(manifest, store)
    h2 = store.get("demo.password_hash").reveal()
    assert h2 != h1 and auth.bcrypt_verify(h2, "second-pass")


def test_the_derived_row_is_indexed_as_derived(store, manifest, db):
    store.set("demo.password", "pw-0123456", kind="password", owner_app="demo")
    ensure_derived(manifest, store)
    row = db.connection().execute(
        "SELECT kind, owner_app FROM secrets_index WHERE name = 'demo.password_hash'").fetchone()
    assert tuple(row) == ("derived", "demo")


def test_the_hash_keeps_its_dollar_signs_and_has_no_quote(store, manifest):
    store.set("demo.password", "pw-0123456", kind="password", owner_app="demo")
    ensure_derived(manifest, store)
    value = store.get("demo.password_hash").reveal()
    assert "$" in value and "'" not in value  # the .env writer single-quotes values, so `$` stays literal
