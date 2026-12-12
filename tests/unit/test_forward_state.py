"""Which bound ports raise a forward notice, and its activity-row state."""

from __future__ import annotations

import json

import pytest
from _forward_helpers import DOMAIN, Scripted, bind, by_id, sftpgo, widen, with_domain
from _panel_helpers import install

from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.net import forward


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    widen(monkeypatch)
    forward._FAILS.clear()
    yield
    forward._FAILS.clear()


def test_no_notice_without_a_domain(bundled):
    bundled.store.update("edge", {"domain": None}, actor="operator")
    sftpgo(bundled)
    assert forward.targets(bundled) == []


def test_no_notice_when_unbound(bundled):
    with_domain(bundled)
    install(bundled, "sftpgo", exposure="domain")
    assert forward.targets(bundled) == []


def test_no_notice_for_internal_exposure(bundled):
    with_domain(bundled)
    sftpgo(bundled, exposure="internal")
    assert forward.targets(bundled) == []


@pytest.mark.parametrize("host_ip", ["192.168.1.5", "127.0.0.1", "10.0.0.2", "fd00::5"])
def test_no_notice_for_a_non_wildcard_private_bind(bundled, host_ip):
    with_domain(bundled)
    sftpgo(bundled, host_ip=host_ip)
    assert forward.targets(bundled) == []


def test_wildcard_bind_raises_one_required_tcp_notice(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    bind(bundled, "sftpgo", "main", 2222, host_ip="::", family="v6")
    t = by_id(bundled)[tid]
    assert (t.app, t.port, t.proto, t.need, t.probe, t.families) == ("sftpgo", 2222, "tcp", "required", "tcp", ("v4", "v6"))
    assert t.verifiable and t.fqdn.endswith(DOMAIN)


def test_the_host_port_is_the_one_to_forward(bundled):
    with_domain(bundled)
    install(bundled, "plex", exposure="lan")
    bind(bundled, "plex", "main", 32400, host_port=64209)
    t = by_id(bundled)["plex:64209/tcp"]
    assert t.need == "optional"


def test_a_port_without_forward_raises_nothing(bundled):
    with_domain(bundled)
    install(bundled, "adguard", exposure="lan")
    bind(bundled, "adguard", "main", 53)
    bind(bundled, "adguard", "main", 53, "udp")
    assert forward.targets(bundled) == []


def test_stalwart_routes_bind_on_traefik_only_with_domain_exposure(bundled):
    with_domain(bundled)
    install(bundled, "stalwart", exposure="lan")
    eps = bundled.settings.edge.tcp_entrypoints
    for name in ("smtp", "smtps", "imaps", "submission"):
        bind(bundled, "traefik", "main", eps[name])
    assert forward.targets(bundled) == []
    install(bundled, "stalwart", exposure="domain")
    ids = {t.id for t in forward.targets(bundled) if t.app == "stalwart"}
    assert ids == {f"stalwart:{eps[n]}/tcp" for n in ("smtp", "smtps", "imaps")}  # submission needs no forward


def test_udp_other_than_quic_is_unverifiable(bundled):
    with_domain(bundled)
    install(bundled, "wg-easy", exposure="lan")
    bind(bundled, "wg-easy", "main", 5369, "udp")
    install(bundled, "adguard", exposure="lan")
    bind(bundled, "adguard", "main", 853, "udp")
    bind(bundled, "adguard", "main", 853)
    got = by_id(bundled)
    assert got["wg-easy:5369/udp"].probe == "none" and not got["wg-easy:5369/udp"].verifiable
    assert got["adguard:853/udp"].probe == "quic" and got["adguard:853/udp"].verifiable
    assert got["adguard:853/tcp"].probe == "tls"


def test_betterdesk_ports_live_on_the_server_sidecar(bundled):
    with_domain(bundled)
    install(bundled, "betterdesk", exposure="lan")
    bind(bundled, "betterdesk", "server", 21116, "udp")
    bind(bundled, "betterdesk", "main", 21115)  # wrong container: not a forward target
    assert set(by_id(bundled)) == {"betterdesk:21116/udp"}
    assert not by_id(bundled)["betterdesk:21116/udp"].verifiable


def test_state_starts_open_and_hand_tick_is_done(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    t = by_id(bundled)[tid]
    assert forward.state(bundled, t)[0] == "open"
    forward.tick(bundled, t, True)
    assert forward.state(bundled, t)[0] == "done"
    forward.tick(bundled, t, False)
    assert forward.state(bundled, t)[0] == "open"


def test_a_hand_tick_is_never_reopened_or_probed(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    t = by_id(bundled)[tid]
    forward.tick(bundled, t, True)
    p = Scripted(bundled, tunnel=[False] * 5)
    for _ in range(5):
        forward.check(bundled, p)
    assert p.tunnel_calls == [] and forward.state(bundled, t)[0] == "done"


def test_a_reinstall_starts_a_new_notice(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    t = by_id(bundled)[tid]
    forward.tick(bundled, t, True)
    activity.record(bundled.db, actor="operator", action="app.removed", target="sftpgo")
    assert forward.state(bundled, t)[0] == "open"


def test_doctor_warns_with_ids_and_counts_only(bundled):
    with_domain(bundled)
    sftpgo(bundled)
    res = forward.check_forwards(bundled.check_context)
    assert isinstance(bundled.check_context, CheckContext)
    assert res.id == "net.forwards" and res.status == "warn"
    assert res.data["open"] == ["sftpgo:2222/tcp"]
    blob = json.dumps(res.data) + res.summary + (res.hint or "")
    assert DOMAIN not in blob and "0.0.0.0" not in blob


def test_doctor_is_ok_once_ticked_and_silent_with_no_targets(bundled):
    assert forward.check_forwards(bundled.check_context) is None
    with_domain(bundled)
    tid = sftpgo(bundled)
    t = by_id(bundled)[tid]
    forward.tick(bundled, t, True)
    assert forward.check_forwards(bundled.check_context).status == "ok"


# -- honest state when StackHull cannot test from outside ----------------------------------------------------


def _seen(tunnel, **outcomes):
    return {"tunnel": tunnel, "outcomes": outcomes}


def test_reason_is_none_unless_open():
    t = forward.Target("a", 1, "tcp", "required", "tls", ("v4",), "x")
    assert [forward.reason(t, s, _seen(False)) for s in ("verified", "broken", "done")] == [None, None, None]


def test_reason_untested_before_any_check_run(bundled):
    with_domain(bundled)
    sftpgo(bundled)
    assert forward.last_check(bundled) == {}
    assert forward.notices(bundled)[0]["reason"] == "untested"


def test_reason_no_vantage_without_tunnel(bundled, monkeypatch):
    with_domain(bundled)
    widen(monkeypatch)
    tid = sftpgo(bundled)
    assert by_id(bundled)[tid].probe == "tcp"  # hairpin-probeable: no_vantage once its inside probe says nothing
    forward.check(bundled, Scripted(bundled))
    assert forward.notices(bundled)[0]["reason"] == "no_vantage"
    assert forward.notices(bundled)[0]["state"] == "open"


def test_reason_hairpin_probeable_is_no_vantage_once_inconclusive():
    t = forward.Target("a", 443, "tcp", "required", "tls", ("v4",), "x")
    assert forward.reason(t, "open", _seen(False)) == "untested"
    assert forward.reason(t, "open", _seen(False, **{t.id: "inconclusive"})) == "no_vantage"


def test_reason_tcp_is_hairpin_probeable_and_quic_is_not():
    tcp = forward.Target("a", 22, "tcp", "required", "tcp", ("v4",), "x")
    quic = forward.Target("a", 443, "udp", "required", "quic", ("v4",), "x")
    assert forward.reason(tcp, "open", _seen(False)) == "untested"
    assert forward.reason(tcp, "open", _seen(False, **{tcp.id: "inconclusive"})) == "no_vantage"
    assert forward.reason(quic, "open", _seen(False)) == "no_vantage"


def test_reason_unreachable_when_a_tunnel_probe_failed():
    t = forward.Target("a", 443, "tcp", "required", "quic", ("v4",), "x")
    assert forward.reason(t, "open", _seen(True, **{t.id: "failed"})) == "unreachable"
    assert forward.reason(t, "open", _seen(True)) == "untested"


def test_the_outcome_lives_in_the_db_for_another_process(bundled, monkeypatch):
    """The job writes it; the CLI doctor (a fresh context, no module state) reads it from the DB."""
    with_domain(bundled)
    widen(monkeypatch)
    sftpgo(bundled)
    forward.check(bundled, Scripted(bundled))
    row = bundled.db.connection().execute("SELECT detail_json FROM activity WHERE action = ?",
                                          (forward.CHECKED,)).fetchone()
    assert json.loads(row["detail_json"]) == {"tunnel": False, "outcomes": {"sftpgo:2222/tcp": "inconclusive"},
                                                "arrival": False}  # no capture could open
    assert DOMAIN not in row["detail_json"]
    forward._FAILS.clear()  # nothing else is carried in memory
    ctx = CheckContext(settings=bundled.settings, docker=None, paths=None, listen_port=0, host=None,
                       db=bundled.db, registry=bundled.registry)
    res = forward.check_forwards(ctx)
    assert res.status == "warn" and "not confirmed" in res.summary and "need a router forward" not in res.summary
    assert res.data["not_confirmed"] == ["sftpgo:2222/tcp"]


def test_doctor_no_vantage_says_not_confirmed(bundled, monkeypatch):
    with_domain(bundled)
    widen(monkeypatch)
    sftpgo(bundled)
    forward.check(bundled, Scripted(bundled))
    res = forward.check_forwards(bundled.check_context)
    assert res.status == "warn" and "not confirmed" in res.summary and "need a router forward" not in res.summary
    assert "no VPN tunnel, no router hairpin" in res.summary and "sftpgo:2222/tcp" in res.summary
    assert "cs forwards confirm --all" in res.hint
    assert res.data["not_confirmed"] == ["sftpgo:2222/tcp"]


def test_doctor_broken_keeps_the_router_forward_wording(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    from stackhull.core import activity

    activity.record(bundled.db, actor="system", action=forward.BROKEN, target=tid)
    res = forward.check_forwards(bundled.check_context)
    assert res.status == "warn" and "need a router forward" in res.summary and "not confirmed" not in res.summary


def test_a_raw_tcp_route_is_forwarded_from_traefik_rows(bundled):
    """A raw route is served on its own entrypoint, bound on Traefik: the router forward follows that port."""
    with_domain(bundled)
    bundled.store.update("edge", {"raw_tcp": True}, actor="operator")
    install(bundled, "plex", exposure="domain")
    bind(bundled, "traefik", "main", 32400)
    t = by_id(bundled)["plex:32400/tcp"]
    assert (t.need, t.probe) == ("required", "tcp")
    assert t.fqdn.endswith(DOMAIN)


def test_a_raw_route_is_not_forwarded_while_the_setting_is_off(bundled):
    with_domain(bundled)
    install(bundled, "plex", exposure="domain")
    bind(bundled, "traefik", "main", 32400)
    assert forward.targets(bundled) == []
