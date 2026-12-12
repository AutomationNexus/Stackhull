"""Every bundled app, every exposure move its manifest allows: ports, edge, DNS, certificates and sign-in agree.

The contract runs the real job body (``edge.set_app_edge``) with a redeploy that only allocates the ports, the real
``render_edge`` and the real DNS and certificate name sets. It asserts what the files and tables say after the move,
never what the move meant to write.
"""

from __future__ import annotations

import itertools

import pytest
from _lifecycle_helpers import StubCtx
from _move_helpers import (
    BUNDLED,
    ZONE,
    binds,
    declared,
    dns_names,
    make_world,
    place,
    state,
    tcp_routers,
    web_routers,
)

from stackhull.certs.store import CertStore
from stackhull.lifecycle import edge, login_guard, records
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.render.traefik import app_hosts


def _pairs() -> list[tuple[str, str, str]]:
    return [(m.id, src, dst) for m in sorted(BUNDLED.all(), key=lambda a: a.id)
            for src, dst in itertools.permutations(m.exposure.allowed, 2)]  # fmt: skip


PAIRS = _pairs()


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    world = make_world(life, tmp_path, monkeypatch)
    # a steady-state app: its own login/setup is on, so a move may land on it. What a move writes is the contract
    # here; the probe answers themselves are pinned in test_staged_signin/test_exposure_move.
    monkeypatch.setattr(login_guard, "own_login_ready", lambda ctx, app_id: "on")
    return world


def lan_refused(m, dst):
    return dst == "lan" and bool(m.http_port) and not m.own_login


@pytest.mark.parametrize(("app_id", "src", "dst"), PAIRS, ids=[f"{a}:{s}->{d}" for a, s, d in PAIRS])
def test_a_move_leaves_the_edge_ports_dns_certs_and_sign_in_consistent(world, app_id, src, dst):
    rt = world
    m = place(rt, app_id, src)
    before = state(rt, m)
    ctx = StubCtx(rt)
    if lan_refused(m, dst):  # a LAN port skips StackHull sign-in: nothing would stand in front of an app with no login
        with pytest.raises(LifecycleError, match="no login of its own"):
            edge.set_app_edge(ctx, app_id, exposure=dst, acknowledge=[app_id])
        assert state(rt, m) == before
        return
    edge.set_app_edge(ctx, app_id, exposure=dst, acknowledge=[app_id])
    rec = records.get_app(rt.db, app_id)
    assert rec.exposure == dst and rec.auth_mode in m.auth_allowed
    routers, tcp = web_routers(rt, m), tcp_routers(rt, m)
    hosts = {f"{label}.{ZONE}" for label in app_hosts(m)}
    cert_names = set(CertStore(rt).names())
    if dst == "domain":
        guard = "cs-strip@file" if rec.auth_mode == "app" else "cs-sso@file"
        if m.http_port or not m.routes.tcp:
            main = routers[f"app-{app_id}"]
            assert main["entryPoints"] == ["websecure"] and main["tls"] is not None
            assert guard in main["middlewares"]
            assert f"Host(`{m.http_host}.{ZONE}`)" in main["rule"]
        assert len(tcp) == len(m.routes.tcp)
        assert hosts <= cert_names
        if not m.own_login:  # no route of an app with no login of its own is public without StackHull sign-in
            assert rec.auth_mode == m.sso_mode
            assert all("cs-sso@file" in r["middlewares"] or " && " in r["rule"] for r in routers.values())
        elif m.sso_mode is None:
            assert rec.auth_mode == "app"
    else:
        assert routers == {} and tcp == {}  # no route anywhere but the domain
        assert not hosts & cert_names  # the host is no longer asked of the certificate
    assert dns_names(rt, m) == (set() if dst == "internal" else hosts)
    web = ("main", m.http_port, "tcp")
    if m.http_port:
        # host ports follow the exposure; a move clears the grandfather flag, so internal publishes nothing
        assert (web in binds(rt, m)) == (dst == "lan" or (web in declared(m) and dst != "internal"))
    if dst == "lan" and m.own_login and "app" in m.auth_allowed:
        assert rec.auth_mode == "app"  # a LAN port skips StackHull sign-in: the app's own login is what is there
    if dst == "internal":
        assert rec.auth_mode == m.effective_auth_mode(before[1])  # kept for a later move back
    assert edge.check_app_edge(rt, m, dst, rec.auth_mode, ports=True) == []


def test_every_bundled_app_with_a_choice_is_in_the_contract():
    assert len(PAIRS) >= 100
    covered = {a for a, _, _ in PAIRS}
    assert {"prometheus", "alloy", "sonarr", "seerr", "heimdall", "grafana"} <= covered
