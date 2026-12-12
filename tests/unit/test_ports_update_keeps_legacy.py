"""An update or a plain redeploy never closes the ports of a grandfathered ``internal`` app.

Migration 2140 sets ``publish_legacy`` on an app that was installed on ``internal`` and published host ports. Every
later redeploy reads the flag from the row, so the ``ports`` rows and the compose binds stay until the operator
closes them (``app.close_ports``). The same app with the flag off has them removed by its next redeploy.
"""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx
from _ports_helpers import BIND_OPTIONS, BOUND, DECLARED, HPORT, OPERATOR, compose_ports, make_ported, port_rows
from _update_helpers import NEW

from stackhull.apps.registry import Registry
from stackhull.lifecycle import alloc, records
from stackhull.lifecycle.redeploy import redeploy_app


@pytest.fixture
def legacy(upd):
    """``legacy(flag, options)``: the installed ``web`` as the release before left it: on ``internal``, publishing."""

    def make(flag, options=None):
        rt = upd.rt
        make_ported(upd.apps / "web" / "app.yml", default="internal")
        rt.registry = Registry.load(upd.apps)
        m = rt.registry.get("web")
        records.upsert_app(rt.db, "web", options=options or {}, exposure="internal", auth_mode="sso")
        records.set_publish_legacy(rt.db, "web", 1)  # what migration 2140 backfilled
        alloc.allocate_app(rt, m, options or {}, "internal")
        assert port_rows(rt, "web") == {OPERATOR if options else DECLARED}
        records.set_publish_legacy(rt.db, "web", flag)
        return rt

    return make


def update(upd):
    upd.reg.answers["example.com/web:1"] = NEW
    rec = upd.run()
    assert rec.status == "succeeded", rec.error
    info = upd.rt.docker.inspect_container("cs-web")
    assert info["Config"]["Image"].endswith(NEW)  # it really was updated


def test_an_update_keeps_the_ports_of_a_grandfathered_app(upd, legacy):
    rt = legacy(1)
    update(upd)
    assert records.get_app(rt.db, "web").publish_legacy is True
    assert port_rows(rt, "web") == {DECLARED} and compose_ports(rt, "web") == [HPORT]


def test_an_update_keeps_a_grandfathered_operator_bind(upd, legacy):
    rt = legacy(1, BIND_OPTIONS)
    update(upd)
    assert port_rows(rt, "web") == {OPERATOR} and compose_ports(rt, "web") == [BOUND]


def test_a_plain_redeploy_keeps_them_too(upd, legacy):
    rt = legacy(1)
    redeploy_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web").publish_legacy is True
    assert port_rows(rt, "web") == {DECLARED} and compose_ports(rt, "web") == [HPORT]


def test_an_update_of_the_same_app_without_the_flag_removes_them(upd, legacy):
    rt = legacy(0)
    update(upd)
    assert port_rows(rt, "web") == set() and compose_ports(rt, "web") == []


def test_a_plain_redeploy_without_the_flag_removes_them(upd, legacy):
    rt = legacy(0, BIND_OPTIONS)
    redeploy_app(StubCtx(rt), "web")
    assert port_rows(rt, "web") == set() and compose_ports(rt, "web") == []
    assert records.get_app(rt.db, "web").options == BIND_OPTIONS  # the bind stays stored for a later move
