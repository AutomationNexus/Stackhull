"""The group name (``desk``) and the temporary aliases of a switch group."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx

from stackhull.lifecycle import external_routes, install, records, switch_names, switch_state
from stackhull.lifecycle.external_routes import ExternalRouteError
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.render.traefik import AppEdge, render_edge

EXCL = {"group": "remote-desktop", "exclusive": True}
LOOSE = {"group": "cf-solver", "exclusive": False}


@pytest.fixture
def rt(life):
    return life.build(deska={"switch": EXCL}, deskb={"switch": EXCL}, solver={"switch": LOOSE}, plain={})


def put(rt, *ids):
    for app_id in ids:
        records.upsert_app(rt.db, app_id, options={}, exposure="domain", auth_mode="sso")
        records.mark_installed(rt.db, app_id, 1)


def alias(rt, label, from_app="deska"):
    switch_state.add_alias(rt.db, "remote-desktop", label, from_app)


def test_group_hosts_of_an_installed_member(rt):
    put(rt, "deska")
    assert switch_names.group_hosts(rt, "deska") == ["desk"]


def test_group_hosts_empty_when_not_installed_unnamed_or_ungrouped(rt):
    put(rt, "solver", "plain")
    assert switch_names.group_hosts(rt, "deskb") == []  # not installed
    assert switch_names.group_hosts(rt, "solver") == []  # the group has no name
    assert switch_names.group_hosts(rt, "plain") == []  # in no group


def test_alias_is_listed_after_the_name(rt):
    put(rt, "deskb")
    alias(rt, "olddesk")
    assert switch_names.group_hosts(rt, "deskb") == ["desk", "olddesk"]


def test_an_alias_equal_to_the_members_own_label_is_not_doubled(rt):
    put(rt, "deska")
    alias(rt, "deska")
    assert switch_names.group_hosts(rt, "deska") == ["desk"]


def test_release_alias_on_install(rt):
    alias(rt, "deskb", from_app="deskb")
    alias(rt, "other")
    assert switch_names.release_alias_for(rt, "deskb") == ["deskb"]
    assert [a.host_label for a in switch_state.aliases(rt.db, "remote-desktop")] == ["other"]
    row = rt.db.connection().execute("SELECT * FROM activity WHERE action = 'switch.alias_released'").fetchone()
    assert row["target"] == "deskb"
    assert switch_names.release_alias_for(rt, "deskb") == []


def test_host_conflict_on_the_group_name_and_on_an_alias(rt):
    alias(rt, "olddesk")
    owners = switch_names.held_hosts(rt)
    assert owners["desk"] == owners["olddesk"] == "the group remote-desktop"


def test_alias_label_is_free_for_its_own_app_only(life):
    rt = life.build(deska={"switch": EXCL}, plain={})
    alias(rt, "plain", from_app="deska")
    install._host_conflicts(StubCtx(rt), "plain")  # the alias label is the app's own: install releases it
    assert switch_names.release_alias_for(rt, "plain") == ["plain"]
    assert switch_state.aliases(rt.db, "remote-desktop") == []
    alias(rt, "elsewhere")
    assert switch_names.held_hosts(rt, ["plain"])["elsewhere"] == "the group remote-desktop"


def test_install_refuses_the_group_name_as_an_app_host(life):
    rt = life.build(desk={})
    with pytest.raises(LifecycleError, match="the group remote-desktop"):
        install._host_conflicts(StubCtx(rt), "desk")


def test_external_route_refuses_a_group_name_and_an_alias(rt):
    alias(rt, "olddesk")
    for host in ("desk", "olddesk"):
        with pytest.raises(ExternalRouteError) as exc:
            external_routes.create_route(rt, host, "http://192.0.2.9:80", trigger=False)
        assert exc.value.field == "host"
    external_routes.create_route(rt, "router", "http://192.0.2.9:80", trigger=False)


def test_edge_rule_carries_the_group_hosts(rt):
    put(rt, "deska")
    alias(rt, "olddesk")
    from stackhull.lifecycle.edge import edge_apps

    apps = [a for a in edge_apps(rt) if a.manifest.id == "deska"]
    assert apps and apps[0].extra_hosts == ("desk", "olddesk")
    settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"domain": "example.com"})})
    out = render_edge(settings, [AppEdge(apps[0].manifest, "domain", "sso", extra_hosts=apps[0].extra_hosts)],
                      ("172.30.0.1", 8800))  # fmt: skip
    text = out.files["dynamic/deska.yml"].decode()
    assert "Host(`deska.example.com`) || Host(`desk.example.com`) || Host(`olddesk.example.com`)" in text
