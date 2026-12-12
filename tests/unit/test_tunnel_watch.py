"""The IPv6 drop watch notifies once per drop episode and never fails a job."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from stackhull import notify
from stackhull.apps import vpn
from stackhull.core import activity
from stackhull.docker.images import helper_image
from stackhull.net import tunnel_watch
from test_vpn_ipv6_blackhole import DUAL, V4_ONLY, app, probes, shared

PROBE = helper_image("probe-musl")
TUNNEL = vpn.SHARED_CONTAINER


@pytest.fixture
def rt(life):
    return life.build(a={"port": 1})


@pytest.fixture
def sunk(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def script(rt, v4, v6):
    rt.docker.script_oneshot(PROBE, json.dumps({"v4": v4, "v6": v6}))


def run(rt, only=None):
    lines = []
    raised = tunnel_watch.watch(SimpleNamespace(runtime=rt, log=lines.append), only=only)
    return raised, lines


def actions(rt):
    return [r.action for r in activity.list_recent(rt.db, 20, action="vpn.ipv6.*")]


def test_a_drop_notifies_once_records_activity_and_logs(rt, sunk):
    shared(rt, DUAL)
    script(rt, True, False)
    raised, lines = run(rt)
    assert raised == [TUNNEL]
    assert [e for e, _ in sunk] == ["vpn_ipv6_drop"] and sunk[0][1]["tunnel"] == TUNNEL
    assert actions(rt) == ["vpn.ipv6.drop"]
    assert any("drops IPv6" in line for line in lines)


def test_a_second_run_while_still_dropping_does_not_notify_again(rt, sunk):
    shared(rt, DUAL)
    script(rt, True, False)
    run(rt)
    raised, lines = run(rt)
    assert raised == [] and len(sunk) == 1 and actions(rt) == ["vpn.ipv6.drop"]
    assert any("drops IPv6" in line for line in lines)


def test_recovery_then_a_new_drop_notifies_again(rt, sunk):
    shared(rt, DUAL)
    script(rt, True, False)
    run(rt)
    script(rt, True, True)
    run(rt)
    script(rt, True, False)
    run(rt)
    assert len(sunk) == 2
    assert actions(rt) == ["vpn.ipv6.drop", "vpn.ipv6.recovered", "vpn.ipv6.drop"][::-1]


def test_a_healthy_tunnel_does_nothing(rt, sunk):
    shared(rt, DUAL)
    script(rt, True, True)
    assert run(rt)[0] == [] and sunk == [] and actions(rt) == []


def test_a_tunnel_without_an_ipv6_address_is_not_probed(rt, sunk):
    shared(rt, V4_ONLY)
    assert run(rt)[0] == [] and probes(rt) == [] and sunk == []


def test_only_limits_the_probe_to_one_tunnel(rt, sunk):
    shared(rt, DUAL)
    script(rt, True, False)
    assert run(rt, only="cs-other-gluetun")[0] == [] and probes(rt) == []


def test_a_failure_in_the_watch_never_raises(rt, sunk, monkeypatch):
    shared(rt, DUAL)
    monkeypatch.setattr("stackhull.net.preflight._probe_tunnel", lambda ctx, name: 1 / 0)
    assert run(rt)[0] == [] and sunk == []


def test_an_old_own_vpn_app_adds_no_tunnel_to_the_watch(rt, sunk):  # the shared tunnel is the only one
    app(rt, "a", {**DUAL, "enabled": True})
    rt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun")
    script(rt, True, False)
    run(rt)
    assert sunk == [] and all(p.get("network") != "container:cs-a-gluetun" for p in probes(rt))
