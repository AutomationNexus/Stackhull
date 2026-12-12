"""The ``one_shot`` secret flag and the ``checklist`` field of the manifest."""

from __future__ import annotations

import pytest
from test_manifest import bad, make, ok

ONE = {"name": "claim", "kind": "token", "harvest": "none", "env": "PLEX_CLAIM", "one_shot": True}


def test_one_shot_defaults_to_false_and_parses():
    assert ok(make(secrets=[{"name": "k", "kind": "api_key", "harvest": "preseed"}])).secrets[0].one_shot is False
    assert ok(make(secrets=[ONE])).secrets[0].one_shot is True


@pytest.mark.parametrize("change", [{"harvest": "preseed"}, {"harvest": "readback"}, {"env": None}])
def test_one_shot_needs_harvest_none_and_an_env(change):
    bad(make(secrets=[{**ONE, **change}]), "one_shot")


def test_checklist_items_parse_with_an_optional_unless_secret():
    items = [{"id": "claim", "title": "Claim it", "unless_secret": "token"}, {"id": "other", "title": "Other"}]
    secrets = [{"name": "token", "kind": "token", "harvest": "readback"}]
    m = ok(make(secrets=secrets, checklist=items))
    assert [(c.id, c.unless_secret) for c in m.checklist] == [("claim", "token"), ("other", None)]


def test_checklist_ids_are_unique_and_unless_secret_must_exist():
    bad(make(checklist=[{"id": "a", "title": "A"}, {"id": "a", "title": "B"}]), "duplicate")
    bad(make(checklist=[{"id": "a", "title": "A", "unless_secret": "nope"}]), "unknown secret")
    bad(make(checklist=[{"id": "a", "title": ""}]), "title")


def test_one_shot_unless_secret_parses_and_names_another_secret_of_the_app():
    token = {"name": "token", "kind": "token", "harvest": "readback"}
    m = ok(make(secrets=[{**ONE, "unless_secret": "token"}, token]))
    assert m.secrets[0].unless_secret == "token" and m.secrets[1].unless_secret is None


@pytest.mark.parametrize("secrets", [
    [{"name": "token", "kind": "token", "unless_secret": "claim"}, ONE],  # not a one_shot secret
    [{**ONE, "unless_secret": "nope"}],  # unknown secret
    [{**ONE, "unless_secret": "claim"}],  # itself
])  # fmt: skip
def test_one_shot_unless_secret_is_refused_off_a_one_shot_or_on_an_unknown_name(secrets):
    bad(make(secrets=secrets), "unless_secret")
