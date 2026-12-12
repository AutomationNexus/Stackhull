"""A reinstall is a fresh install, so it never inherits the grandfather flag of the install before it.

``mark_removed`` keeps the app's row, and with it ``publish_legacy``; ``upsert_app`` never writes the flag. The one
seam that clears it is ``install._install_one``, before the redeploy allocates, so a reinstall on ``internal``
publishes nothing (and is the acknowledged ``internal_ports_closed`` risk, like any install that closes a port).
"""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve
from _ports_helpers import DECLARED, HPORT, compose_ports, port_rows, write_ported

from stackhull.lifecycle import alloc, records
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app
from stackhull.lifecycle.remove import remove_app


@pytest.fixture
def rt(life, tmp_path):
    """A grandfathered ``web``: installed on ``internal``, publishing host port 39000 as the release before did."""
    server, port = serve()
    write_ported(tmp_path / "apps", "web", port=port, default="internal")
    rt = life.build()
    install_app(StubCtx(rt), "web", acknowledged=["web"])
    records.set_publish_legacy(rt.db, "web", 1)  # what migration 2140 backfilled
    redeploy_app(StubCtx(rt), "web")
    assert port_rows(rt, "web") == {DECLARED} and compose_ports(rt, "web") == [HPORT]
    yield rt
    server.shutdown()


@pytest.fixture
def flags(rt, monkeypatch):
    """The value of ``publish_legacy`` each time the app's ports are allocated."""
    seen: list[bool] = []
    real = alloc.allocate_app

    def allocate(runtime, m, *a, **kw):
        seen.append(records.get_app(runtime.db, m.id).publish_legacy)
        return real(runtime, m, *a, **kw)

    monkeypatch.setattr(alloc, "allocate_app", allocate)
    return seen


def test_remove_keeps_the_row_and_its_flag(rt):
    remove_app(StubCtx(rt), "web")
    rec = records.get_app(rt.db, "web")
    assert rec is not None and not rec.installed
    assert (rec.exposure, rec.publish_legacy) == ("internal", True)
    assert port_rows(rt, "web") == set()  # the rows were released with the containers


def test_upsert_never_writes_the_flag(rt):
    records.upsert_app(rt.db, "web", options={"gpu": "none"}, exposure="lan", auth_mode="sso")
    assert records.get_app(rt.db, "web").publish_legacy is True
    records.set_publish_legacy(rt.db, "web", 0)
    records.upsert_app(rt.db, "web", options={}, exposure="internal", auth_mode="sso")
    assert records.get_app(rt.db, "web").publish_legacy is False


def test_the_reinstall_clears_the_flag_before_it_allocates_and_publishes_nothing(rt, flags):
    remove_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web", acknowledged=["web"])
    assert flags and not any(flags)  # every allocation of the reinstall saw the flag off
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure, rec.publish_legacy) == (True, "internal", False)
    assert port_rows(rt, "web") == set() and compose_ports(rt, "web") == []


def test_the_reinstall_is_the_acknowledged_risk_like_any_install_that_closes_a_port(rt):
    remove_app(StubCtx(rt), "web")
    with pytest.raises(LifecycleError, match=rf"^Acknowledge the risk first\. .*host ports {HPORT}/tcp on internal"):
        install_app(StubCtx(rt), "web")
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.publish_legacy) == (False, True)  # refused before any write


def test_a_reinstall_on_lan_clears_the_flag_too_and_publishes_by_its_exposure(rt, flags):
    remove_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web", choices={"exposure": "lan"})
    assert flags and not any(flags)
    rec = records.get_app(rt.db, "web")
    assert (rec.exposure, rec.publish_legacy) == ("lan", False)
    assert DECLARED in port_rows(rt, "web") and HPORT in compose_ports(rt, "web")


def test_a_redeploy_of_the_installed_app_keeps_the_flag(rt, flags):
    install_app(StubCtx(rt), "web")  # already installed: a redeploy, never the first-install seam
    assert flags and all(flags)
    assert records.get_app(rt.db, "web").publish_legacy is True
    assert port_rows(rt, "web") == {DECLARED} and compose_ports(rt, "web") == [HPORT]
