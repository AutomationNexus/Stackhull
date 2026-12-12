"""The guardrails, the confirmation contract (custom.unconfirmed), the install 409 and the _prepare re-check."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _api_helpers import make_api
from _custom_helpers import add_row, definition

from stackhull.apps import custom, guardrails
from stackhull.core.settings import Settings
from stackhull.lifecycle import redeploy
from stackhull.lifecycle.redeploy import LifecycleError

SETTINGS = Settings()  # config /srv/stackhull/config, data /srv/stackhull/data


class Fake:
    """A resolver with a fixed symlink table."""

    def __init__(self, links=None):
        self.links = links or {}

    def resolve(self, path):
        return self.links.get(path, path)


def host(*sources):
    return [{"kind": "host", "source": s, "target": f"/h{i}"} for i, s in enumerate(sources)]


def ids(d, resolver=None):
    return [g.id for g in guardrails.evaluate(d, SETTINGS, resolver or Fake())]


def test_a_plain_definition_triggers_nothing():
    assert ids(definition()) == []


def test_every_guardrail_in_its_fixed_order():
    d = definition(privileged=True, network_mode="host", cap_add=["NET_ADMIN"],
                   mounts=host("/var/run/docker.sock", "/etc"))  # fmt: skip
    got = guardrails.evaluate(d, SETTINGS, Fake())
    assert [g.id for g in got] == ["privileged", "host_network", "docker_sock", "cap_add", "host_path_outside_roots"]
    assert all(g.risk and g.detail for g in got)


def test_paths_inside_the_roots_are_fine_and_a_sibling_prefix_is_not():
    assert ids(definition(mounts=host("/srv/stackhull/data/media", "/srv/stackhull/config"))) == []
    assert ids(definition(mounts=host("/srv/stackhull/data-other"))) == ["host_path_outside_roots"]
    assert ids(definition(mounts=host("/srv/stackhull/data/../../etc"))) == ["host_path_outside_roots"]


@pytest.mark.parametrize("src", [
    "/var/run", "/run", "/var", "/", "/var/run/docker.sock", "/run/docker.sock",
    "/var/run/../run/docker.sock", "//run//docker.sock/",
])  # fmt: skip
def test_the_socket_or_a_directory_holding_it_is_docker_sock(src):
    assert "docker_sock" in ids(definition(mounts=host(src)))


def test_a_symlink_out_of_the_roots_is_judged_by_where_it_points():
    link = "/srv/stackhull/data/escape"
    assert ids(definition(mounts=host(link)), Fake({link: "/etc"})) == ["host_path_outside_roots"]
    assert "docker_sock" in ids(definition(mounts=host(link)), Fake({link: "/var/run/docker.sock"}))
    inward = "/opt/elsewhere"  # lexically outside, really inside: the stricter (outside) answer wins
    assert ids(definition(mounts=host(inward)), Fake({inward: "/srv/stackhull/data/x"})) == [
        "host_path_outside_roots"
    ]


def test_a_host_mount_inside_the_data_root_warns_about_hardlinks():
    d = definition(mounts=host("/srv/stackhull/data/media"))
    assert any("hardlinks" in w for w in guardrails.warnings(d, SETTINGS, Fake()))
    assert guardrails.warnings(definition(mounts=host("/etc")), SETTINGS, Fake()) == []


# --- the confirmation contract ---------------------------------------------------------------------------------


@pytest.fixture
def rt(cli):
    return make_api(cli, apps={"base": {}}).rt


DANGEROUS = {"privileged": True, "cap_add": ["NET_ADMIN"]}


def open_ids(rt, app_id="custom-demo"):
    return [g.id for g in custom.unconfirmed(rt, app_id)]


def test_dangerous_options_need_confirmation(rt):
    assert custom.unconfirmed(rt, "custom-nope") == []  # no row: nothing to confirm
    add_row(rt, definition(**DANGEROUS))
    assert open_ids(rt) == ["privileged", "cap_add"]
    add_row(rt, definition(**DANGEROUS), ack=["privileged"])
    assert open_ids(rt) == ["cap_add"]
    add_row(rt, definition(**DANGEROUS), ack=["privileged", "cap_add"])
    assert open_ids(rt) == []


def test_an_edit_voids_the_acknowledgement(rt):
    add_row(rt, definition(**DANGEROUS), ack=["privileged", "cap_add"])
    row = custom.row_of(rt.db, "custom-demo")
    with rt.db.transaction() as conn:  # the definition changes, the stored acknowledgement does not
        conn.execute("UPDATE custom_apps SET definition_json=? WHERE id=?",
                     (custom.dump(definition(**DANGEROUS, tag="2")), "custom-demo"))  # fmt: skip
    assert row is not None and open_ids(rt) == ["privileged", "cap_add"]


def test_moved_roots_trigger_a_guardrail_that_was_once_fine(rt):
    add_row(rt, definition(mounts=host(f"{rt.settings.paths.data_root}/x")))
    assert open_ids(rt) == []
    moved = rt.settings.model_copy(update={"paths": rt.settings.paths.model_copy(
        update={"data_root": "/mnt/other", "config_root": "/mnt/cfg"})})  # fmt: skip
    after = SimpleNamespace(db=rt.db, settings=moved)  # the roots changed since the operator confirmed
    assert [g.id for g in custom.unconfirmed(after, "custom-demo")] == ["host_path_outside_roots"]


def test_install_answers_409_until_the_guardrails_are_confirmed(cli):
    api = make_api(cli, apps={"base": {}})
    c = api.client()
    add_row(api.rt, definition(**DANGEROUS), ack=["privileged"])
    r = c.post("/api/apps/custom-demo/install")
    assert r.status_code == 409
    body = r.json()
    assert body["code"] == "guardrail_confirmation_required"
    assert [g["id"] for g in body["detail"]["guardrails"]] == ["cap_add"]
    assert set(body["detail"]["guardrails"][0]) == {"id", "detail", "risk"}
    assert api.rt.runner.list() == []  # nothing queued
    add_row(api.rt, definition(**DANGEROUS), ack=["privileged", "cap_add"])
    assert c.post("/api/apps/custom-demo/install").status_code == 202


def test_prepare_refuses_an_unconfirmed_custom_app_before_rendering(rt):
    add_row(rt, definition(**DANGEROUS))
    ctx = SimpleNamespace(runtime=rt)
    with pytest.raises(LifecycleError, match="unconfirmed guardrails .*privileged.*cap_add"):
        redeploy._prepare(ctx, rt.registry.get("custom-demo"), None, None, None)
