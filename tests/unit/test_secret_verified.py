"""The store's ``verified_at`` column and ``SecretStore.verified`` (authoritative both ways).

All values are fakes.
"""

from __future__ import annotations

import pytest

from stackhull.core.db import Database, load_migrations
from stackhull.core.secrets import SecretStore

FAKE = "synthetic-value-0123456789"


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def store(state_dir, db):
    return SecretStore(state_dir, db)


def test_migration_1920_adds_a_nullable_column():
    ids = [m[0] for m in load_migrations()]
    assert 1920 in ids and ids.index(1920) == ids.index(1900) + 1


def test_a_new_secret_was_never_verified(store):
    store.generate("demo.pw", kind="password", owner_app="demo")
    assert store.meta("demo.pw").verified_at is None
    assert all(m.verified_at is None for m in store.list())


def test_verified_is_authoritative_both_ways(store):
    store.set("demo.pw", FAKE, kind="password", owner_app="demo", source="adopted", in_use=True)
    assert store.verified("demo.pw", False)  # the running app refused it: an adopted value goes down too
    m = store.meta("demo.pw")
    assert m.in_use is False and m.verified_at
    assert store.verified("demo.pw", True)
    assert store.meta("demo.pw").in_use is True
    assert not store.verified("demo.nope", True)


def test_a_new_value_clears_verified_at(store):
    store.set("demo.pw", FAKE, kind="password", owner_app="demo")
    store.verified("demo.pw", True)
    store.set("demo.pw", FAKE + "-new", kind="password", owner_app="demo")
    assert store.meta("demo.pw").verified_at is None
