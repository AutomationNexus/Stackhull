"""``options.effective`` is a pure value merge, and no credential ever reaches ``apps.options``.

The install risk gate merges the stored options with the request's to see where a body publishes a port. That merge
must have no side effect: it takes no runtime, writes no secret and mutates neither input. The pcd token and a secret
``extra_env`` value live in the SecretStore only; ``store`` writes them there and takes every stored value from
``effective``, so the two cannot disagree.
"""

from __future__ import annotations

import copy
import inspect
import json

import pytest
from _move_helpers import make_world

from stackhull.lifecycle import app_env, options, records

TOKEN, EXTRA = "pat-synthetic-value", "extra-synthetic-value"  # noqa: S105 - synthetic test values
BIND = {"network": {"binds": [{"container": "main", "container_port": 9000, "proto": "tcp", "host_port": 39001}]}}
PCD = {"repo_url": "https://git.example.com/org/profiles.git", "branch": "main"}
BODY = {
    "pcd": {**PCD, "token": TOKEN},
    "extra_env": [{"name": "API_TOKEN", "secret": True, "value": EXTRA}, {"name": "MODE", "secret": False, "value": "fast"}],
    "settings": {"theme": "dark"},
    "gpu": "none",
}


def test_it_takes_two_values_and_no_runtime():
    assert list(inspect.signature(options.effective).parameters) == ["old", "incoming"]


def test_it_mutates_neither_input_and_returns_a_new_value():
    old = {"pcd": {"repo_url": "a"}, "settings": {"a": 1, "b": 2}, **BIND}
    incoming = {"pcd": {"token": TOKEN, "branch": "main"}, "settings": {"b": None, "c": 3}, "gpu": "nvidia"}
    before = copy.deepcopy((old, incoming))
    out = options.effective(old, incoming)
    assert (old, incoming) == before and out is not old
    assert out == {"pcd": {"repo_url": "a", "branch": "main"}, "settings": {"a": 1, "c": 3}, "gpu": "nvidia", **BIND}
    assert options.effective(old, incoming) == out  # the same inputs, the same answer


def test_nothing_stored_and_nothing_sent_are_both_accepted():
    assert options.effective(None, BIND) == BIND
    assert options.effective(BIND, None) == BIND and options.effective(None, None) == {}
    assert options.effective(BIND, {}) is not BIND


def test_a_credential_and_the_keys_with_routes_of_their_own_never_enter_the_result():
    out = options.effective({}, {**BODY, "auth_mode": "app", "exposure": "lan"})
    assert out == {"pcd": PCD, "settings": {"theme": "dark"}, "gpu": "none"}
    assert TOKEN not in json.dumps(out) and EXTRA not in json.dumps(out)
    kept = [{"name": "API_TOKEN", "secret": True}]  # what ``store`` left: the name, never the value
    assert options.effective({"extra_env": kept}, BODY)["extra_env"] == kept


def test_the_request_replaces_the_stored_bind():
    other = {"network": {"binds": [{**BIND["network"]["binds"][0], "host_port": 39002}]}}
    assert options.effective(BIND, other) == other
    assert options.effective(BIND, {"gpu": "none"}) == {**BIND, "gpu": "none"}


def test_a_body_validation_would_refuse_does_not_crash_the_merge():
    assert options.effective({"gpu": "none"}, {"pcd": "x", "vpn": 3, "settings": [1]}) == {"gpu": "none"}


def test_the_vpn_group_is_merged_by_the_vpn_module():
    out = options.effective({}, {"vpn": {"enabled": True}})
    assert out == {"vpn": options.vpn.merge_app(None, {"enabled": True})}


# -- the SecretStore guard --------------------------------------------------------------------------------


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    return make_world(life, tmp_path, monkeypatch)


@pytest.fixture
def writes(world, monkeypatch):
    """The names written to the SecretStore, in order."""
    seen: list[str] = []
    real = world.secrets.set

    def record(name, value, **kw):
        seen.append(name)
        return real(name, value, **kw)

    monkeypatch.setattr(world.secrets, "set", record)
    return seen


def test_the_merge_writes_no_secret_and_the_store_writes_them_only_to_the_secret_store(world, writes):
    m = world.registry.get("profilarr")
    merged = options.effective({}, BODY)
    assert writes == []  # the merge the risk gate runs: nothing written
    options.store(world, m, BODY)
    names = {options.secret_name("profilarr", "pcd", "token"), app_env.secret_name("profilarr", "API_TOKEN")}
    assert set(writes) == names
    assert world.secrets.get(options.secret_name("profilarr", "pcd", "token")).reveal() == TOKEN
    assert world.secrets.get(app_env.secret_name("profilarr", "API_TOKEN")).reveal() == EXTRA
    raw = world.db.connection().execute("SELECT options_json FROM apps WHERE id = 'profilarr'").fetchone()[0]
    assert TOKEN not in raw and EXTRA not in raw
    stored = records.get_app(world.db, "profilarr").options
    assert "token" not in stored["pcd"]
    assert stored["extra_env"] == [{"name": "API_TOKEN", "secret": True}, {"name": "MODE", "secret": False, "value": "fast"}]
    assert {k: v for k, v in stored.items() if k != "extra_env"} == merged  # the store took its values from the merge


def test_a_later_edit_keeps_the_token_out_and_the_stored_keys_in(world, writes):
    m = world.registry.get("profilarr")
    options.store(world, m, BODY)
    writes.clear()
    options.store(world, m, {"pcd": {"branch": "dev"}})
    assert writes == []  # no token in the body: nothing rewritten
    stored = records.get_app(world.db, "profilarr").options
    assert stored["pcd"] == {**PCD, "branch": "dev"} and TOKEN not in json.dumps(stored)
    assert world.secrets.get(options.secret_name("profilarr", "pcd", "token")).reveal() == TOKEN
