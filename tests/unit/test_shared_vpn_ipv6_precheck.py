"""A shared-tunnel change whose IPv6 does not route is refused before any member moves onto it."""

from __future__ import annotations

import json

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_shared_vpn import TUNNEL, joined, member, on_tunnel, pending_check, tunnel_id
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.docker.controller import DockerError, OneshotResult
from stackhull.lifecycle import records, shared_vpn
from stackhull.lifecycle.health import HealthGateFailed
from stackhull.net import preflight

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn

V4 = "10.64.0.2/32"
DUAL_ADDR = [V4, "2001:db8:64::2/128"]  # documentation range
DUAL = {**TUNNEL, "wireguard_addresses": DUAL_ADDR}


def probes(rt, monkeypatch, results):
    """Answer the ``vpn.ipv6`` probe's oneshot from ``results`` (the last one repeats); return the probed ids.

    The real ``preflight._probe_tunnel`` parses the answer. Each entry of the returned list is the id of the
    ``cs-vpn-gluetun`` whose namespace the probe ran in. An entry that is a string is the probe's raw stdout.
    """
    seen = []

    def run_oneshot(image_ref, argv, *, network=None, labels=None, **kw):
        assert network == f"container:{vpn.SHARED_CONTAINER}" and labels[preflight.PROBE_LABEL] == "vpn-ipv6"
        seen.append(tunnel_id(rt))
        res = results.pop(0) if len(results) > 1 else results[0]
        if isinstance(res, BaseException):
            raise res
        out = res if isinstance(res, str) else json.dumps({"v4": res[0], "v6": res[1]})
        return OneshotResult(0, out, "", False)

    monkeypatch.setattr(rt.docker, "run_oneshot", run_oneshot)
    return seen


@pytest.fixture
def sleeps(monkeypatch):
    got = []
    monkeypatch.setattr(shared_vpn, "_sleep", got.append)  # no real sleep: the retry gap is recorded
    return got


@pytest.fixture
def moved(srt, monkeypatch):
    """Record every member restart with the id of the tunnel it was restarted onto; member gates pass."""
    got, real = [], shared_vpn.restart_onto_namespace

    def restart(ctx, app_id):
        real(ctx, app_id)
        got.append((app_id, tunnel_id(srt)))

    monkeypatch.setattr(shared_vpn, "restart_onto_namespace", restart)
    monkeypatch.setattr(shared_vpn, "health_gate", lambda c, m, **kw: None)
    return got


def on_v4_tunnel(rt):
    """``a`` on a running IPv4-only tunnel, its main on ``container:cs-vpn-gluetun``."""
    member(rt, "a")
    shared_vpn.reconcile(StubCtx(rt), "a")
    on_tunnel(rt, "a")


def stack(rt):
    return (rt.paths.stacks / "vpn" / "compose.yml").read_bytes()


def env(rt):
    return json.dumps(yaml.safe_load(stack(rt))["services"][vpn.SHARED_SERVICE]["environment"])


def test_changed_settings_with_a_dead_ipv6_are_refused_and_the_previous_tunnel_runs(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    before, hash0 = stack(srt), shared_vpn._running_hash(srt)
    assert shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})["pending_redeploy"] is True
    seen = probes(srt, monkeypatch, [(True, False)])
    ctx = StubCtx(srt)
    with pytest.raises(shared_vpn.Ipv6DoesNotRoute) as exc:
        shared_vpn._redeploy(ctx)
    assert isinstance(exc.value, HealthGateFailed)  # rolled back as a failed tunnel gate (unhealthy=True)
    msg = str(exc.value)
    assert "the new tunnel's IPv6 does not route" in msg and "fix its IPv6 address or remove it, then redeploy" in msg
    assert msg.endswith(shared_vpn.V6_KEPT) and "The previous tunnel keeps running" in msg
    assert len(seen) == shared_vpn.V6_TRIES and sleeps == [shared_vpn.V6_GAP_S] * (shared_vpn.V6_TRIES - 1)
    assert len(set(seen)) == 1  # every try probed the new tunnel
    # no member was moved onto the new tunnel: a went back onto the restored one only
    assert moved and all(t not in seen for _, t in moved)
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}" and tunnel_id(srt) not in seen
    assert stack(srt) == before and shared_vpn._running_hash(srt) == hash0
    assert shared_vpn.deployed(srt) == ["a"] and shared_vpn.pending(srt) is True
    assert shared_vpn.group(srt)["wireguard_addresses"] == DUAL_ADDR  # the saved settings stay as saved
    assert ctx.lines.count(shared_vpn.V6_PENDING_LOG) == 1 and shared_vpn.PENDING_LOG not in ctx.lines
    got = pending_check(srt)
    assert (got.id, got.status) == ("vpn.pending", "warn")


def test_changed_settings_with_a_working_ipv6_cascade_as_before(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})
    seen = probes(srt, monkeypatch, [(True, True)])
    ctx = StubCtx(srt)
    shared_vpn._redeploy(ctx)
    assert len(seen) == 1 and sleeps == []
    assert moved == [("a", seen[0])] and joined(srt, "a") == f"container:{seen[0]}"
    assert shared_vpn.pending(srt) is False and "2001:db8:64::2" in env(srt)
    assert any("IPv6 and IPv4 both pass through the new tunnel" in line for line in ctx.lines)


def test_one_failed_try_is_retried_and_a_later_pass_cascades(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})
    seen = probes(srt, monkeypatch, [(True, False), (True, True)])
    shared_vpn._redeploy(StubCtx(srt))
    assert len(seen) == 2 and sleeps == [shared_vpn.V6_GAP_S]
    assert shared_vpn.pending(srt) is False and moved == [("a", seen[0])]


def test_an_ipv4_only_change_is_not_probed(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    shared_vpn.store(srt, {"server_countries": ["Norway"]})
    seen = probes(srt, monkeypatch, [(True, False)])
    shared_vpn._redeploy(StubCtx(srt))
    assert seen == [] and sleeps == [] and shared_vpn.pending(srt) is False and moved


def test_a_member_join_with_nothing_pending_is_not_probed(srt, monkeypatch, sleeps, moved):
    records.upsert_app(srt.db, "vpn", options={"vpn": DUAL}, exposure="internal", auth_mode="none")
    seen = probes(srt, monkeypatch, [(True, True)])
    member(srt, "a")
    shared_vpn.reconcile(StubCtx(srt), "a")  # the first tunnel is probed (see the first-deploy test)
    on_tunnel(srt, "a")
    assert len(seen) == 1
    seen[:] = []
    probes(srt, monkeypatch, [(True, False)])  # a provider IPv6 outage does not block a join
    member(srt, "b")
    change = shared_vpn.reconcile(StubCtx(srt), "b")
    assert change is not None and change.others == ["a"] and shared_vpn.deployed(srt) == ["a", "b"]
    assert [c for c in srt.docker.calls if c.method == "run_oneshot"] == [] and sleeps == []
    shared_vpn.cascade(StubCtx(srt), change)
    assert moved == [("a", tunnel_id(srt))]


def test_a_join_that_applies_pending_settings_with_a_dead_ipv6_is_refused(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    before = stack(srt)
    shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})
    probes(srt, monkeypatch, [(True, False)])
    member(srt, "b")
    with pytest.raises(shared_vpn.Ipv6DoesNotRoute):
        shared_vpn.reconcile(StubCtx(srt), "b")
    assert stack(srt) == before and shared_vpn.deployed(srt) == ["a"] and shared_vpn.pending(srt) is True


@pytest.mark.parametrize("answer", ["not json", DockerError(500, "synthetic"), "raise"],
                         ids=["garbage", "docker-error", "probe-raises"])  # fmt: skip
def test_a_probe_that_cannot_run_warns_and_the_redeploy_goes_on(srt, monkeypatch, sleeps, moved, answer):
    on_v4_tunnel(srt)
    shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})
    if answer == "raise":
        monkeypatch.setattr(preflight, "_probe_tunnel", lambda c, n: (_ for _ in ()).throw(RuntimeError("synthetic")))
    else:
        probes(srt, monkeypatch, [answer])
    ctx = StubCtx(srt)
    shared_vpn._redeploy(ctx)
    assert any(line.startswith("warning: the IPv6 check of cs-vpn-gluetun could not run") for line in ctx.lines)
    assert sleeps == [] and shared_vpn.pending(srt) is False and moved


def test_a_tunnel_where_ipv4_fails_too_is_not_refused_by_the_ipv6_check(srt, monkeypatch, sleeps, moved):
    on_v4_tunnel(srt)
    shared_vpn.store(srt, {"wireguard_addresses": DUAL_ADDR})
    seen = probes(srt, monkeypatch, [(False, False)])
    ctx = StubCtx(srt)
    shared_vpn._redeploy(ctx)
    assert len(seen) == shared_vpn.V6_TRIES and shared_vpn.pending(srt) is False
    assert any("IPv4 does not connect through the new cs-vpn-gluetun either" in line for line in ctx.lines)


@pytest.mark.parametrize("dirty", [True, False], ids=["saved-settings", "no-flag"])
def test_a_first_tunnel_with_a_dead_ipv6_is_refused_and_the_stack_is_down(srt, monkeypatch, sleeps, dirty):
    records.upsert_app(srt.db, "vpn", options={"vpn": DUAL, "dirty": dirty}, exposure="internal", auth_mode="none")
    member(srt, "a")
    probes(srt, monkeypatch, [(True, False)])
    ctx = StubCtx(srt)
    with pytest.raises(shared_vpn.Ipv6DoesNotRoute) as exc:
        shared_vpn.reconcile(ctx, "a")
    assert shared_vpn.V6_REFUSED in str(exc.value) and str(exc.value).endswith(shared_vpn.V6_NONE)
    assert srt.docker.inspect_container(vpn.SHARED_CONTAINER) is None
    assert not (srt.paths.stacks / "vpn").exists() and shared_vpn.deployed(srt) == []
    assert pending_check(srt) is None  # no tunnel runs: vpn.pending stays silent; the job error says why
    assert not any("warning" in line for line in ctx.lines)
