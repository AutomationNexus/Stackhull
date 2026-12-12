"""The ``switch:`` manifest contract and the groups table."""

from __future__ import annotations

import pytest

from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import Registry
from stackhull.apps.switch import GROUPS, members, recipe
from tests.unit.test_manifest import bad, make, ok

RECIPE = {
    "carries": ["server key pair", "registered-device database"],
    "drops": ["console users and password", "forward 21122"],
    "files": [
        {"src": "server/id_ed25519", "dst": "data/rustdesk/id_ed25519", "required": True},
        {"src": "server/db_v2.sqlite3", "dst": "data/rustdesk/db_v2.sqlite3", "required": False},
    ],
    "hook": False,
}


def sw(**over):
    block = {"group": "remote-desktop", "exclusive": True, "from": {"betterdesk": RECIPE}}
    block.update(over)
    return block


def app(app_id="cortendesk", subpath="data", **switch):
    d = make(id=app_id, switch=sw(**switch))
    d["containers"]["main"]["mounts"][0]["subpath"] = subpath
    return d


def manifest(app_id, **switch) -> AppManifest:
    return ok(app(app_id, **switch))


def test_valid_recipe_round_trip():
    m = manifest("cortendesk")
    assert m.switch is not None and m.switch.exclusive
    r = m.switch.from_["betterdesk"]
    assert r.files[0].kind == "file" and r.files[0].required and not r.hook
    assert r.files[1].required is False
    assert r.carries[0] == "server key pair"


def test_repoint_only_pair():
    m = manifest("byparr", group="cf-solver", exclusive=False, **{"from": {"flaresolverr": {}}})
    assert m.switch is not None and m.switch.from_["flaresolverr"].files == ()


def test_config_mount_without_subpath_accepts_any_dst():
    d = app()
    del d["containers"]["main"]["mounts"][0]["subpath"]
    ok(d)


@pytest.mark.parametrize("path", ["/abs", "../x", "a/../b", "a//b", "a" + chr(92) + "b", "./a"])
@pytest.mark.parametrize("side", ["src", "dst"])
def test_paths_must_be_relative(side, path):
    r = {**RECIPE, "files": [{"src": "a", "dst": "data/a", side: path}]}
    bad(app(**{"from": {"betterdesk": r}}), "normalized relative POSIX path")


def test_dst_must_be_under_a_config_mount():
    r = {**RECIPE, "files": [{"src": "a", "dst": "other/a"}]}
    bad(app(**{"from": {"betterdesk": r}}), "not under a config mount subpath")
    r = {**RECIPE, "files": [{"src": "a", "dst": "database/a"}]}
    bad(app(**{"from": {"betterdesk": r}}), "not under a config mount subpath")  # prefix is not a path parent


def test_cannot_switch_from_itself():
    bad(app("cortendesk", **{"from": {"cortendesk": {}}}), "from itself")


@pytest.mark.parametrize("key", ["carries", "drops"])
@pytest.mark.parametrize("label", ["", " lead", "trail ", "tab\there", "x" * 61])
def test_labels_follow_the_label_rule(key, label):
    bad(app(**{"from": {"betterdesk": {key: [label]}}}), "label must be")


def test_hook_is_reserved():
    bad(app(**{"from": {"betterdesk": {"hook": True}}}), "reserved")


def test_unknown_keys_refused():
    bad(app(bogus=1), "bogus")
    bad(app(**{"from": {"betterdesk": {"mode": "0600"}}}), "mode")
    r = {**RECIPE, "files": [{"src": "a", "dst": "data/a", "owner": 0}]}
    bad(app(**{"from": {"betterdesk": r}}), "owner")


def _registry(*manifests: AppManifest) -> Registry:
    return Registry(manifests)


def test_groups_table():
    assert GROUPS["remote-desktop"].exclusive and GROUPS["remote-desktop"].name == "desk"
    assert GROUPS["remote-desktop"].title == "Remote desktop server"
    assert not GROUPS["cf-solver"].exclusive and GROUPS["cf-solver"].name is None


def test_members_and_recipe():
    reg = _registry(manifest("betterdesk", **{"from": {}}), manifest("cortendesk"), ok(make()))
    assert members(reg, "remote-desktop") == ("betterdesk", "cortendesk")
    assert members(reg, "cf-solver") == ()
    assert recipe(reg, "betterdesk", "cortendesk") is not None
    assert recipe(reg, "cortendesk", "betterdesk") is None
    assert recipe(reg, "betterdesk", "demo") is None


def _problems(*manifests: AppManifest) -> list[str]:
    return list(Registry._cross_references({m.id: m for m in manifests}))


def test_registry_accepts_a_consistent_group():
    assert _problems(manifest("betterdesk", **{"from": {}}), manifest("cortendesk")) == []
    _registry(manifest("betterdesk", **{"from": {}}))  # one member is valid


def test_registry_refuses_unknown_group():
    probs = _problems(manifest("cortendesk", group="nope", **{"from": {}}))
    assert any("not a known group" in p for p in probs)


def test_registry_refuses_exclusive_mismatch():
    probs = _problems(manifest("betterdesk", exclusive=False, **{"from": {}}))
    assert any("exclusive must be true" in p for p in probs)


def test_registry_refuses_source_outside_the_group():
    probs = _problems(manifest("cortendesk"))  # betterdesk is not registered
    assert any("not a member" in p for p in probs)
    other = ok(make(id="betterdesk"))  # registered but not in the group
    assert any("not a member" in p for p in _problems(manifest("cortendesk"), other))


@pytest.mark.parametrize("field", ["host", "additional_hosts"])
def test_registry_refuses_group_name_as_a_host(field):
    d = make(id="other")
    d["routes"] = {"http": {field: "desk" if field == "host" else ["desk"]}}
    probs = _problems(manifest("betterdesk", **{"from": {}}), ok(d))
    assert any("'desk' collides" in p for p in probs)


def test_registry_refuses_group_name_as_the_panel_host(monkeypatch):
    from stackhull.apps import registry

    monkeypatch.setattr(registry, "PANEL_HOST", "desk")
    assert any("collides" in p for p in _problems(manifest("betterdesk", **{"from": {}})))
