"""Doctor ``vpn.ipv6`` finds a tunnel that has an IPv6 address but drops IPv6."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from stackhull.apps import vpn
from stackhull.core import checks
from stackhull.docker.images import helper_image
from stackhull.lifecycle import records
from stackhull.net import preflight

V4_ONLY = {"provider": "custom", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}
DUAL = {**V4_ONLY, "wireguard_addresses": ["10.64.0.2/32", "2001:db8:64::2/128"]}  # documentation range
PROBE = helper_image("probe-musl")


@pytest.fixture
def rt(life):
    return life.build(a={"port": 1})


def app(rt, app_id, group):
    records.upsert_app(rt.db, app_id, options={"vpn": dict(group)}, exposure="lan", auth_mode="none")
    records.mark_installed(rt.db, app_id, 1)


def shared(rt, tunnel, members=("a",), env=()):
    """Put ``members`` on a running ``cs-vpn-gluetun`` configured with ``tunnel``."""
    for a in members:
        app(rt, a, {"enabled": True, "mode": "shared"})
    records.upsert_app(rt.db, vpn.SHARED_ID, options={"vpn": dict(tunnel), "members": list(members)},
                       exposure="internal", auth_mode="none")  # fmt: skip
    rt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service=vpn.SHARED_SERVICE, env=env)


def script(rt, v4, v6):
    rt.docker.script_oneshot(PROBE, "noise\n" + json.dumps({"v4": v4, "v6": v6}))


def probes(rt):
    return [c.args for c in rt.docker.calls if c.method == "run_oneshot"]


def check(rt):
    return preflight.check_vpn_ipv6(SimpleNamespace(db=rt.db, docker=rt.docker))


def test_a_tunnel_that_drops_ipv6_warns_with_the_hint_and_prints_no_address(rt):
    shared(rt, DUAL)
    script(rt, v4=True, v6=False)
    got = check(rt)
    assert (got.id, got.status) == ("vpn.ipv6", "warn"), got
    assert "drops IPv6" in got.summary and vpn.SHARED_CONTAINER in got.summary
    assert "wireguard_addresses" in got.hint and "::/0" in got.hint and "AllowedIPs" in got.hint
    assert got.data == {"tunnels": 1, "v4_ok": 1, "drop_v6": [vpn.SHARED_CONTAINER]}
    shown = json.dumps([got.summary, got.hint, got.data])
    for addr in ("2001:db8", "10.64.", *preflight.TUNNEL_PROBE_HOSTS):
        assert addr not in shown
    (call,) = probes(rt)  # in the tunnel's namespace, as the locked-down helper (no new privileges)
    assert call["network"] == f"container:{vpn.SHARED_CONTAINER}"
    assert call["user"] == "65534:65534" and call["mounts"] == [] and call["env"] == []
    assert call["image_ref"] == PROBE and call["argv"][-3:] == [*preflight.TUNNEL_PROBE_HOSTS, "443"]


def test_a_healthy_dual_stack_tunnel_is_ok(rt):
    shared(rt, DUAL)
    script(rt, v4=True, v6=True)
    got = check(rt)
    assert (got.status, got.data) == ("ok", {"tunnels": 1, "v4_ok": 1, "drop_v6": []}), got


def test_a_v4_only_tunnel_is_skipped_without_a_probe(rt):
    shared(rt, V4_ONLY)
    got = check(rt)
    assert (got.status, got.data) == ("ok", {"skipped": True}), got
    assert probes(rt) == []


def test_a_tunnel_down_on_both_families_is_left_to_the_tunnel_checks(rt):
    shared(rt, DUAL)
    script(rt, v4=False, v6=False)
    assert check(rt) is None
    rt.docker.script_oneshot(PROBE, "", timed_out=True)  # an inconclusive probe says nothing either
    assert check(rt) is None


def test_an_old_own_gluetun_is_never_probed(rt):  # only the shared tunnel is checked
    app(rt, "a", {**DUAL, "enabled": True})
    rt.docker.add_container("cs-a-gluetun", project="cs-a", service="a-gluetun")
    script(rt, v4=True, v6=False)
    got = check(rt)
    assert got is None or "cs-a-gluetun" not in got.summary
    assert all(p.get("network") != "container:cs-a-gluetun" for p in probes(rt))


def test_no_vpn_app_means_no_check_and_it_runs_in_doctor_only(rt):
    assert check(rt) is None
    assert checks._REGISTRY["vpn.ipv6"].phases == {"doctor"}


# the hint gives a fix the VPN settings accept. An IPv6 endpoint needs an IPv6 tunnel address.
REDEPLOY = "save it under Settings → Shared VPN, then redeploy it there; API: PUT /api/vpn, then POST /api/vpn/redeploy"
V6_IP = {**DUAL, "endpoint_ip": "2001:db8:1::1", "endpoint_port": 51820}
V6_HOST = {**V6_IP, "endpoint_host": "vpn.example.com", "endpoint_family": "ipv6"}


def hint(rt, tunnel):
    shared(rt, tunnel)
    script(rt, v4=True, v6=False)
    got = check(rt)
    assert got.status == "warn", got
    for secret in ("2001:db8", "10.64.", "192.0.2.", "vpn.example.com"):  # setting fields only, never an address or a host
        assert secret not in got.hint
    return got.hint


def test_an_ipv6_endpoint_ip_hint_switches_to_an_ipv4_endpoint_ip_first(rt):
    got = hint(rt, V6_IP)
    assert got.startswith("Switch the tunnel to an IPv4 endpoint (set an IPv4 endpoint_ip), then remove the IPv6 "
                          "address from the tunnel's wireguard_addresses and redeploy it")  # fmt: skip
    assert REDEPLOY in got and "fix its IPv6 routing" in got and "AllowedIPs" not in got


def test_an_ipv6_endpoint_host_hint_switches_the_family_first(rt):
    got = hint(rt, V6_HOST)
    assert got.startswith("Switch the tunnel to an IPv4 endpoint (set endpoint_family: ipv4), then remove")
    assert REDEPLOY in got and "endpoint_ip" not in got


def test_an_ipv4_endpoint_keeps_the_address_fix_unlike_an_ipv6_one(rt):
    v4 = hint(rt, {**V6_IP, "endpoint_ip": "192.0.2.1"})
    assert v4 == (f"Remove the IPv6 address from the tunnel's wireguard_addresses (or ::/0 from the VPN peer's "
                  f"AllowedIPs) and redeploy it ({REDEPLOY}), so its apps use IPv4")  # fmt: skip
    records.upsert_app(rt.db, vpn.SHARED_ID, options={"vpn": V6_IP, "members": ["a"]}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    script(rt, v4=True, v6=False)
    assert check(rt).hint != v4  # the same tunnel with an IPv6 endpoint gets the endpoint switch instead


def test_a_provider_tunnel_hint_has_no_allowedips_aside(rt):
    got = hint(rt, {**DUAL, "provider": "mullvad"})
    assert got == f"Remove the IPv6 address from the tunnel's wireguard_addresses and redeploy it ({REDEPLOY}), " \
                  "so its apps use IPv4"
    assert "AllowedIPs" not in got and "endpoint" not in got


def run_with(rt, tunnel, addresses):
    """A running shared gluetun whose env carries ``addresses`` while ``tunnel`` is the saved (pending) group."""
    env = [] if addresses is None else [f"WIREGUARD_ADDRESSES={addresses}"]
    shared(rt, tunnel, env=env)


def test_pending_ipv6_settings_on_a_running_ipv4_only_tunnel_are_skipped(rt):
    run_with(rt, DUAL, "10.64.0.2/32")
    got = check(rt)
    assert (got.status, got.data) == ("ok", {"skipped": True}), got
    assert probes(rt) == []


def test_a_running_ipv6_tunnel_is_probed_though_the_saved_settings_are_ipv4_only(rt):
    run_with(rt, V4_ONLY, "10.64.0.2/32,2001:db8:64::2/128")
    script(rt, v4=True, v6=False)
    got = check(rt)
    assert (got.status, got.data["drop_v6"]) == ("warn", [vpn.SHARED_CONTAINER]), got


def test_an_unreadable_running_env_falls_back_to_the_saved_settings(rt):
    run_with(rt, DUAL, None)
    script(rt, v4=True, v6=True)
    assert check(rt).data["tunnels"] == 1


def test_an_unreadable_running_env_with_ipv4_only_saved_settings_is_skipped(rt):
    run_with(rt, V4_ONLY, None)
    assert check(rt).data == {"skipped": True}
