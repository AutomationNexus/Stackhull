"""The install risk gate judges the options the install will really run with.

An operator bind can be stored before the install (``PUT options``) or kept from a removed install, so an install
body with no ``options`` can still close a port at ``internal``. The route and the job merge the stored options
with the request's (``options.effective``) before they judge the landing, and they judge the exposure the app
will land on, not the one its row holds.
"""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _lifecycle_helpers import StubCtx, serve
from _ports_helpers import BIND_OPTIONS, BOUND, OPERATOR, compose_ports, port_rows, write_ported

from stackhull.lifecycle import exposure_default as ed
from stackhull.lifecycle import records
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

REFUSED = rf"^Acknowledge the risk first\. .*host ports {BOUND}/tcp on internal"


@pytest.fixture
def api(cli, cheap_hash, tmp_path):
    """``api(default)``: the API over ``web``, whose one port has no default host (only a bind publishes it)."""

    def make(default):
        write_ported(tmp_path / "apps", "web", default=default, host_port=None)
        return make_api(cli, apps={})

    return make


@pytest.fixture
def world(life, tmp_path):
    """``world(default)``: a lifecycle runtime over the same app, with a live health target."""
    server, port = serve()

    def make(default):
        write_ported(tmp_path / "apps", "web", port=port, default=default, host_port=None)
        return life.build()

    yield make
    server.shutdown()


def install(built, **body):
    return built.client().post("/api/apps/web/install", json=body)


def put_bind(built):
    r = built.client().put("/api/apps/web/options", json=BIND_OPTIONS)
    assert r.status_code == 200, r.text


def jobs(built):
    return built.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def stored(rt, exposure, *, removed=False):
    """Leave the row an earlier ``PUT options`` (or, ``removed``, an install that was removed) left: a bind on ``exposure``."""
    records.upsert_app(rt.db, "web", options=BIND_OPTIONS, exposure=exposure, auth_mode="sso")
    if removed:
        records.mark_installed(rt.db, "web", 1)
        records.mark_removed(rt.db, "web")
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure, rec.options) == (False, exposure, BIND_OPTIONS)


def refused(r, built):
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    detail = r.json()["detail"]
    assert detail["apps"] == ["web"] and detail["risks"] == {"web": [ed.INTERNAL_PORTS_CLOSED]}
    assert f"host ports {BOUND}/tcp on internal" in detail["messages"]["web"][ed.INTERNAL_PORTS_CLOSED]
    assert jobs(built) == 0


# -- the route ---------------------------------------------------------------------------------------


def test_a_bind_stored_before_the_install_is_judged_by_an_install_with_no_options(api):
    built = api("internal")
    put_bind(built)  # no install yet: the row is created on the manifest default, ``internal``
    rec = records.get_app(built.rt.db, "web")
    assert (rec.installed, rec.exposure, rec.options) == (False, "internal", BIND_OPTIONS)
    refused(install(built), built)
    refused(install(built, exposure="internal"), built)
    r = install(built, acknowledge=["web"])
    assert r.status_code == 202, r.text


def test_a_reinstall_after_remove_is_judged_by_the_options_the_row_kept(api):
    built = api("internal")
    stored(built.rt, "internal", removed=True)
    refused(install(built), built)
    r = install(built, acknowledge=["web"])
    assert r.status_code == 202, r.text


def test_the_same_flows_on_lan_ask_nothing(api):
    built = api("lan")
    put_bind(built)
    assert records.get_app(built.rt.db, "web").exposure == "lan"
    r = install(built)
    assert r.status_code == 202, r.text
    assert jobs(built) == 1


def test_a_reinstall_after_remove_on_lan_asks_nothing(api):
    built = api("lan")
    stored(built.rt, "lan", removed=True)
    r = install(built)
    assert r.status_code == 202, r.text


def test_a_stored_internal_row_installed_on_lan_is_accepted(api):
    built = api("internal")
    stored(built.rt, "internal")
    r = install(built, exposure="lan")  # the landing is judged, not the row: lan publishes the bind
    assert r.status_code == 202, r.text


def test_a_stored_lan_row_installed_on_internal_is_refused(api):
    built = api("lan")
    stored(built.rt, "lan")
    refused(install(built, exposure="internal"), built)
    r = install(built, exposure="internal", acknowledge=["web"])
    assert r.status_code == 202, r.text


def test_a_request_bind_replaces_the_stored_one_in_the_sentence(api):
    built = api("internal")
    stored(built.rt, "internal")
    other = {"network": {"binds": [{**BIND_OPTIONS["network"]["binds"][0], "host_port": BOUND + 1}]}}
    r = install(built, options=other)
    assert r.status_code == 422, r.text
    sentence = r.json()["detail"]["messages"]["web"][ed.INTERNAL_PORTS_CLOSED]
    assert f"host ports {BOUND + 1}/tcp on internal" in sentence and f"{BOUND}/tcp" not in sentence
    assert records.get_app(built.rt.db, "web").options == BIND_OPTIONS  # a refused request stored nothing


# -- the job (the enforcement point) ------------------------------------------------------------------


def test_the_job_refuses_the_stored_bind_at_internal(world):
    rt = world("internal")
    stored(rt, "internal")
    with pytest.raises(LifecycleError, match=REFUSED):
        install_app(StubCtx(rt), "web")
    assert not records.get_app(rt.db, "web").installed and port_rows(rt, "web") == set()


def test_the_job_refuses_the_reinstall_after_remove(world):
    rt = world("internal")
    stored(rt, "internal", removed=True)
    with pytest.raises(LifecycleError, match=REFUSED):
        install_app(StubCtx(rt), "web")
    assert not records.get_app(rt.db, "web").installed


@pytest.mark.parametrize("removed", [False, True])
def test_the_same_job_on_lan_installs_and_publishes_the_bind(world, removed):
    rt = world("lan")
    stored(rt, "lan", removed=removed)
    install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web").installed
    assert OPERATOR in port_rows(rt, "web") and BOUND in compose_ports(rt, "web")


def test_the_job_installs_a_stored_internal_row_on_lan_and_publishes(world):
    rt = world("internal")
    stored(rt, "internal")
    install_app(StubCtx(rt), "web", choices={"exposure": "lan"})
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure, rec.options) == (True, "lan", BIND_OPTIONS)
    assert OPERATOR in port_rows(rt, "web") and BOUND in compose_ports(rt, "web")


def test_the_job_refuses_a_stored_lan_row_on_internal(world):
    rt = world("lan")
    stored(rt, "lan")
    with pytest.raises(LifecycleError, match=REFUSED):
        install_app(StubCtx(rt), "web", choices={"exposure": "internal"})
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure) == (False, "lan")  # refused before any write


def test_the_acknowledged_job_keeps_the_bind_stored_and_publishes_nothing(world):
    rt = world("lan")
    stored(rt, "lan")
    install_app(StubCtx(rt), "web", choices={"exposure": "internal"}, acknowledged=["web"])
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure, rec.options) == (True, "internal", BIND_OPTIONS)  # kept for a later move
    assert port_rows(rt, "web") == set() and compose_ports(rt, "web") == []
