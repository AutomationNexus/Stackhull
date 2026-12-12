"""argon2id hashing, rehash-on-login, the unknown-username path and the policy."""

from __future__ import annotations

import pytest
from _auth_helpers import PASSWORD, USER, setup_admin
from _api_helpers import make_api
from argon2 import PasswordHasher

from stackhull.core import auth

pytestmark = pytest.mark.usefixtures("cheap_hash")


def test_hash_is_argon2id_and_verifies():
    stored = auth.hash_password(PASSWORD)
    assert stored.startswith("$argon2id$")
    assert auth.verify_password(stored, PASSWORD)
    assert not auth.verify_password(stored, PASSWORD + "x")
    assert not auth.verify_password("not-a-hash", PASSWORD)


def test_parameter_change_rehashes_on_next_login(cli, monkeypatch):
    api = make_api(cli)
    setup_admin(api)
    old = api.rt.db.connection().execute("SELECT argon2id_hash FROM admin").fetchone()[0]
    monkeypatch.setattr(auth, "_HASHER", PasswordHasher(time_cost=2, memory_cost=8, parallelism=1))
    assert auth.needs_rehash(old)
    assert auth.verify_login(api.rt.db, USER, PASSWORD)
    new = api.rt.db.connection().execute("SELECT argon2id_hash FROM admin").fetchone()[0]
    assert new != old and "t=2" in new and not auth.needs_rehash(new)


def test_unknown_username_still_runs_one_verify(cli, monkeypatch):
    api = make_api(cli)
    setup_admin(api)
    calls = []

    class Spy:
        def __getattr__(self, name):
            return getattr(real, name)

        def verify(self, stored, password):
            calls.append(stored)
            return real.verify(stored, password)

    real = auth._HASHER
    monkeypatch.setattr(auth, "_HASHER", Spy())
    assert not auth.verify_login(api.rt.db, "nobody", PASSWORD)
    assert len(calls) == 1
    assert not auth.verify_login(api.rt.db, USER, "wrong-password-123")
    assert len(calls) == 2


@pytest.mark.parametrize("password,ok", [("x" * 11, False), ("x" * 12, True), ("x" * 1024, True),
                                         ("x" * 1025, False), (USER * 3, True)])
def test_password_length_bounds(password, ok):
    if ok:
        auth.check_policy(USER, password)
    else:
        with pytest.raises(ValueError):
            auth.check_policy(USER, password)


def test_password_must_differ_from_username():
    with pytest.raises(ValueError):
        auth.check_policy("a-long-username", "a-long-username")


@pytest.mark.parametrize("name,ok", [("admin", True), ("a.b_c-9", True), ("a" * 64, True),
                                     ("a" * 65, False), ("", False), ("bad name", False),
                                     ("x/y", False), ("é", False)])
def test_username_regex(name, ok):
    assert bool(auth.USERNAME_RE.match(name)) is ok
