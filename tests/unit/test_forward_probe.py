"""The probes, the two vantages and the state transitions they may cause."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest
from _forward_helpers import A4, A6, DOMAIN, EXIT, Host, Scripted, bind, by_id, sftpgo, widen, with_domain
from _panel_helpers import install

from stackhull import notify
from stackhull.certs.verify import Leaf
from stackhull.core import activity
from stackhull.net import forward, vpn_verify
from stackhull.notify import events


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    widen(monkeypatch)
    monkeypatch.setattr(forward, "expected_leaves", lambda rt: {"good"})
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: 4242)
    hours = iter(range(0, 10**9, forward.FAIL_GAP_S))  # each failure an hour after the last (a scheduled run)
    monkeypatch.setattr(forward, "_clock", lambda: next(hours))
    forward._FAILS.clear()
    yield
    forward._FAILS.clear()


@pytest.fixture
def sunk(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def _rows(rt, tid):
    return [(r.action, r.actor, r.detail) for r in activity.list_recent(rt.db, 50, action="forward.*", target=tid)][::-1]


def _verified(rt):
    with_domain(rt)
    tid = sftpgo(rt)
    forward.check(rt, Scripted(rt, tunnel=[True]))
    assert forward.state(rt, by_id(rt)[tid])[0] == "verified"
    return tid


def test_a_tunnel_success_verifies_from_outside(bundled, sunk):
    tid = _verified(bundled)
    st, detail, _ = forward.state(bundled, by_id(bundled)[tid])
    assert detail == {"vantage": "tunnel", "families": ["v4"]}
    assert forward.notices(bundled)[0]["label"] == "verified from outside"
    assert not any(e == "forward_needed" for e, _ in sunk[1:])


def test_three_failures_in_a_row_turn_it_broken(bundled, sunk):
    tid = _verified(bundled)
    for _ in range(2):
        forward.check(bundled, Scripted(bundled, tunnel=[False]))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "verified"
    forward.check(bundled, Scripted(bundled, tunnel=[False]))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "broken"
    broke = [d for e, d in sunk if e == "forward_broken"]
    assert len(broke) == 1 and broke[0] | {"break_id": 0} == {"app": "sftpgo", "port": 2222, "proto": "tcp", "break_id": 0}
    assert [a for a, _, _ in _rows(bundled, tid)] == ["forward.verified", "forward.broken"]


def test_a_success_resets_the_streak(bundled):
    tid = _verified(bundled)
    for answer in (False, False, True, False, False):
        forward.check(bundled, Scripted(bundled, tunnel=[answer]))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "verified"


def test_inconclusive_never_changes_state(bundled, monkeypatch):
    tid = _verified(bundled)
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    for _ in range(5):
        forward.check(bundled, Scripted(bundled, tunnel=[False] * 5))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "verified"


def test_a_failure_on_an_open_target_writes_nothing(bundled, sunk):
    with_domain(bundled)
    tid = sftpgo(bundled)
    for _ in range(4):
        forward.check(bundled, Scripted(bundled, tunnel=[False]))
    assert _rows(bundled, tid) == []
    assert [e for e, _ in sunk] == ["forward_needed"] * 4  # the dispatcher dedups it per day
    assert sunk[0][1] == {"app": "sftpgo", "port": 2222, "proto": "tcp", "need": "required"}


def test_a_hand_tick_survives_failures(bundled):
    tid = _verified(bundled)
    forward.tick(bundled, by_id(bundled)[tid], True)
    for _ in range(4):
        forward.check(bundled, Scripted(bundled, tunnel=[False]))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "done"


def test_the_hairpin_verifies_from_inside_only_when_the_tunnel_says_nothing(bundled, monkeypatch):
    with_domain(bundled)
    install(bundled, "traefik", exposure="lan")
    bind(bundled, "traefik", "main", 443)
    tid = "traefik:443/tcp"
    forward.check(bundled, Scripted(bundled, tunnel=[False], inside=[True]))
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "open"  # a real failure is not overruled
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    forward.check(bundled, Scripted(bundled, inside=[True]))
    st, detail, _ = forward.state(bundled, by_id(bundled)[tid])
    assert (st, detail["vantage"]) == ("verified", "inside")
    assert forward.notices(bundled)[0]["label"] == "verified from inside"


def test_a_tcp_target_is_verified_from_inside(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    with_domain(bundled)
    tid = sftpgo(bundled)
    p = Scripted(bundled, inside=[True])
    forward.check(bundled, p)
    assert p.inside_calls == [tid]
    st, detail, _ = forward.state(bundled, by_id(bundled)[tid])
    assert (st, detail["vantage"]) == ("verified", "inside")
    assert forward.notices(bundled)[0]["label"] == "verified from inside"


def test_quic_has_no_hairpin_vantage(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    with_domain(bundled)
    install(bundled, "traefik", exposure="lan")
    bind(bundled, "traefik", "main", 443, "udp")
    p = Scripted(bundled, inside=[True])
    forward.check(bundled, p)
    assert p.inside_calls == []


def test_unverifiable_udp_is_never_probed(bundled):
    with_domain(bundled)
    install(bundled, "wg-easy", exposure="lan")
    bind(bundled, "wg-easy", "main", 5369, "udp")
    p = Scripted(bundled, tunnel=[True])
    counts = forward.check(bundled, p)
    assert p.tunnel_calls == [] and counts["open"] == 1


# -- the hairpin --------------------------------------------------------------------------------------------


def _tls_target(rt):
    with_domain(rt)
    install(rt, "traefik", exposure="lan")
    bind(rt, "traefik", "main", 443)
    return by_id(rt)["traefik:443/tcp"]


def test_a_host_interface_address_is_never_evidence(bundled):
    t = _tls_target(bundled)
    seen = []

    def leaf(addr, port, *, sni, timeout):
        seen.append(addr)
        return Leaf("1", "good", "2099-01-01")

    p = forward.Prober(bundled, Host(), leaf=leaf)
    assert p.inside(t, [A4], {A4}, {"good"}) is None and seen == []
    assert p.inside(t, ["192.0.2.20"], {A4}, {"good"}) is True and seen == ["192.0.2.20"]


def test_the_hairpin_is_ipv4_and_needs_our_leaf(bundled):
    t = _tls_target(bundled)
    p = forward.Prober(bundled, Host(), leaf=lambda a, port, *, sni, timeout: Leaf("1", "other", "2099-01-01"))
    assert p.inside(t, [A6, A4], set(), {"good"}) is None


def test_the_hairpin_never_fails(bundled):
    t = _tls_target(bundled)

    def leaf(*a, **k):
        raise OSError("refused")

    assert forward.Prober(bundled, Host(), leaf=leaf).inside(t, [A4], set(), {"good"}) is None


def _tcp_target(rt):
    with_domain(rt)
    tid = sftpgo(rt)
    return by_id(rt)[tid]


def test_the_tcp_hairpin_needs_a_connect_and_a_local_listener(bundled):
    t = _tcp_target(bundled)
    calls = []

    def connect(a, port):
        calls.append((a, port))
        return True

    p = forward.Prober(bundled, Host(), connect=connect, listening=lambda port, mine: True)
    assert p.inside(t, ["192.0.2.20"], {A4}, set()) is True and calls == [("192.0.2.20", t.port)]
    p.listening = lambda port, mine: False  # the connect may have landed on another machine
    assert p.inside(t, ["192.0.2.20"], {A4}, set()) is None


def test_a_failed_tcp_connect_is_inconclusive_never_broken(bundled, monkeypatch):
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    t = _tcp_target(bundled)
    p = forward.Prober(bundled, Host(), connect=lambda a, port: False, listening=lambda port, mine: True)
    assert p.inside(t, ["192.0.2.20"], set(), set()) is None
    forward.check(bundled, Scripted(bundled))
    assert forward.state(bundled, t)[0] == "open"
    assert forward.notices(bundled)[0]["reason"] == "no_vantage"


def test_the_tcp_hairpin_is_ipv4_and_never_a_host_address(bundled):
    t = _tcp_target(bundled)
    seen = []
    p = forward.Prober(bundled, Host(), connect=lambda a, port: seen.append(a) or True, listening=lambda port, mine: True)
    assert p.inside(t, [A6], set(), set()) is None and p.inside(t, [A4], {A4}, set()) is None and seen == []


def test_the_local_listener_check_connects_to_loopback():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert forward._listening_here(port, set()) is True
    finally:
        srv.close()
    assert forward._listening_here(port, set()) is False


# -- the tunnel ---------------------------------------------------------------------------------------------


def test_the_tunnel_probe_enters_the_netns_and_checks_the_leaf(bundled):
    t = _tls_target(bundled)
    host = Host(run=lambda argv: (0, json.dumps({"0": [True, "good"]}) + "\n"))
    p = forward.Prober(bundled, host)
    assert p.tunnel(4242, t, [A4], {"good"}) is True
    argv = host.calls[0]
    assert argv[:6] == ["nsenter", "-t", "4242", "-n", sys.executable, "-I"]
    assert not any("sysctl" in a for a in argv)
    assert p.tunnel(4242, t, [A4], {"another"}) is False


def test_a_tunnel_that_cannot_run_is_inconclusive(bundled):
    t = _tls_target(bundled)
    assert forward.Prober(bundled, Host(run=lambda argv: None)).tunnel(4242, t, [A4], set()) is None
    assert forward.Prober(bundled, Host(run=lambda argv: (1, ""))).tunnel(4242, t, [A4], set()) is None


class _Docker:
    def __init__(self, state):
        self.state = state

    def inspect_container(self, name):
        assert name == "cs-vpn-gluetun"
        return {"State": self.state}


HEALTHY = {"Running": True, "Health": {"Status": "healthy"}}


@pytest.mark.parametrize(("state", "exit_ip", "mine", "want"), [
    (HEALTHY, EXIT, {A4}, 77),
    (HEALTHY, A4, {A4}, None),  # the tunnel leaves at home: no outside view
    (HEALTHY, None, set(), None),
    ({"Running": True, "Health": {"Status": "starting"}}, EXIT, set(), None),
    ({"Running": False}, EXIT, set(), None),
])  # fmt: skip
def test_the_tunnel_vantage_needs_a_healthy_tunnel_with_a_foreign_exit(monkeypatch, state, exit_ip, mine, want):
    monkeypatch.undo()
    monkeypatch.setattr(vpn_verify, "exit_address", lambda rt, name: exit_ip)
    monkeypatch.setattr(vpn_verify, "running_pid", lambda rt, name: 77)
    assert forward.tunnel_pid(SimpleNamespace(docker=_Docker(state)), mine) == want


def test_the_exit_address_is_compared_against_the_domain_addresses(bundled, monkeypatch):
    seen = []
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: seen.append(set(mine)))
    with_domain(bundled)
    sftpgo(bundled)
    forward.check(bundled, Scripted(bundled, addrs=(A4, A6)))
    assert {A4, A6} <= seen[0]


# -- the probe script, for real on loopback -----------------------------------------------------------------


def _script(items):
    out = subprocess.run([sys.executable, "-I", "-c", forward._PROBE_SCRIPT, json.dumps(items), "2"],
                         capture_output=True, text=True, timeout=30, check=True).stdout  # fmt: skip
    return json.loads(out.strip().splitlines()[-1])


def test_the_probe_script_tcp_connect():
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    try:
        got = _script([[0, "tcp", 2, "127.0.0.1", port, "x", ""]])
    finally:
        srv.close()
    assert got == {"0": [True, None]}
    closed = socket.create_server(("127.0.0.1", 0))
    dead = closed.getsockname()[1]
    closed.close()
    assert _script([[0, "tcp", 2, "127.0.0.1", dead, "x", ""]]) == {"0": [False, None]}


def test_the_probe_script_http_token():
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        req = conn.recv(4096).decode()
        token = req.split(" ")[1].rsplit("/", 1)[-1]
        assert "Host: name.example.com" in req
        conn.sendall(f"HTTP/1.0 200 OK\r\n\r\n{token}".encode())
        conn.close()

    th = threading.Thread(target=serve)
    th.start()
    try:
        got = _script([[0, "http", 2, "127.0.0.1", port, "name.example.com", "tok123"]])
    finally:
        th.join(5)
        srv.close()
    assert got == {"0": [True, None]}


def test_the_probe_script_quic_version_negotiation():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        data, peer = srv.recvfrom(2048)
        assert len(data) == 1200 and data[1:5] == bytes.fromhex("0a0a0a0a")
        srv.sendto(bytes([0x80]) + bytes(4) + bytes([8]) + data[15:23] + bytes([8]) + data[6:14] + bytes.fromhex("00000001"), peer)

    th = threading.Thread(target=serve)
    th.start()
    try:
        got = _script([[0, "quic", 2, "127.0.0.1", port, "x", ""]])
    finally:
        th.join(5)
        srv.close()
    assert got == {"0": [True, None]}


# -- secrets ------------------------------------------------------------------------------------------------


def test_no_address_or_domain_in_any_detail(bundled, sunk, monkeypatch):
    lines = []
    with_domain(bundled)
    tid = sftpgo(bundled)
    install(bundled, "traefik", exposure="lan")
    bind(bundled, "traefik", "main", 443)
    forward.check(bundled, Scripted(bundled, tunnel=[True, True], addrs=(A4, A6)), log_line=lines.append)
    for _ in range(3):
        forward.check(bundled, Scripted(bundled, tunnel=[False, False], addrs=(A4, A6)), log_line=lines.append)
    forward.tick(bundled, by_id(bundled)[tid], True)
    rows = activity.list_recent(bundled.db, 100, action="forward.*")
    blob = json.dumps([(r.action, r.target, r.detail) for r in rows])
    blob += json.dumps(sunk) + "\n".join(lines) + json.dumps(forward.notices(bundled))
    blob += json.dumps(forward.check_forwards(bundled.check_context).data)
    assert rows and lines
    for secret in (DOMAIN, A4, A6, EXIT, "0.0.0.0"):
        assert secret not in blob


# -- follow-ups -------------------------------------------------------------------------------------------------


def _refused(rt, runs, **kw):
    for _ in range(runs):
        forward.check(rt, Scripted(rt, tunnel=[False]), **kw)


def test_trigger_runs_may_verify_but_never_break(bundled):
    tid = _verified(bundled)
    _refused(bundled, 3, may_break=False)  # install / redeploy / edge.apply, back to back, connection refused
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "verified"
    assert tid not in forward._FAILS


def test_back_to_back_scheduled_failures_count_once_per_hour(bundled, monkeypatch):
    tid = _verified(bundled)
    now = [5000.0]
    monkeypatch.setattr(forward, "_clock", lambda: now[0])
    _refused(bundled, 5)  # five quick manual runs: one counted failure
    assert forward._FAILS[tid][1] == 1
    now[0] += forward.FAIL_GAP_S
    _refused(bundled, 2)
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "verified"
    now[0] += forward.FAIL_GAP_S
    _refused(bundled, 1)
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "broken"


def test_a_trigger_job_runs_without_breaking(bundled, monkeypatch):
    seen = []
    monkeypatch.setattr(forward, "check", lambda rt, log_line, may_break: seen.append(may_break))
    ctx = SimpleNamespace(runtime=bundled, log=lambda m: None)
    forward._job(ctx, {"source": "trigger"})
    forward._job(ctx, {})
    assert seen == [False, True]


def test_each_break_is_sent_and_a_break_run_sends_no_needed(bundled, sunk):
    tid = _verified(bundled)
    _refused(bundled, 3)
    first = list(sunk)
    forward.check(bundled, Scripted(bundled, tunnel=[True]))
    _refused(bundled, 3)
    broke = [d for e, d in sunk if e == "forward_broken"]
    assert len(broke) == 2 and broke[0]["break_id"] != broke[1]["break_id"]
    assert first[-1][0] == "forward_broken"  # the break run itself sent no forward_needed
    spec = events.EVENTS["forward_broken"]
    assert "break_id" in spec.key and spec.window is None
    assert forward.state(bundled, by_id(bundled)[tid])[0] == "broken"


def test_tunnel_tls_without_our_leaf_is_inconclusive(bundled):
    t = _tls_target(bundled)
    host = Host(run=lambda argv: (0, json.dumps({"0": [True, "any"]})))
    assert forward.Prober(bundled, host).tunnel(4242, t, [A4], set()) is None
    assert host.calls == []


def test_the_probe_script_quic_rejects_a_reply_without_our_ids():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        data, peer = srv.recvfrom(2048)
        srv.sendto(bytes([0x80]) + bytes(4) + bytes([8]) + bytes(8) + bytes([8]) + bytes(8) + bytes.fromhex("00000001"), peer)

    th = threading.Thread(target=serve)
    th.start()
    try:
        got = _script([[0, "quic", 2, "127.0.0.1", port, "x", ""]])
    finally:
        th.join(5)
        srv.close()
    assert got == {"0": [False, None]}


def test_the_tunnel_never_probes_a_host_interface_address(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    bind(bundled, "sftpgo", "main", 2222, host_ip="::", family="v6")
    p = Scripted(bundled, tunnel=[True], addrs=(A4, A6), host=Host(v4=[A4]))
    forward.check(bundled, p)
    assert p.tunnel_addrs == [[A6]]
    forward._FAILS.clear()
    p = Scripted(bundled, tunnel=[True], addrs=(A4,), host=Host(v4=[A4]))
    forward.check(bundled, p)
    assert p.tunnel_calls == []
    assert tid in by_id(bundled)


def test_a_tick_during_the_probe_wins(bundled):
    with_domain(bundled)
    tid = sftpgo(bundled)
    t = by_id(bundled)[tid]
    forward.check(bundled, Scripted(bundled, tunnel=[True], during=lambda x: forward.tick(bundled, t, True)))
    assert forward.state(bundled, t)[0] == "done"
    assert [a for a, _, _ in _rows(bundled, tid)] == ["forward.done"]


def test_a_tick_during_a_breaking_run_wins(bundled, sunk):
    tid = _verified(bundled)
    t = by_id(bundled)[tid]
    _refused(bundled, 2)
    forward.check(bundled, Scripted(bundled, tunnel=[False], during=lambda x: forward.tick(bundled, t, True)))
    assert forward.state(bundled, t)[0] == "done"
    assert not any(e == "forward_broken" for e, _ in sunk)


def test_one_target_error_is_inconclusive_for_that_target_only(bundled):
    with_domain(bundled)
    sftpgo(bundled)
    install(bundled, "traefik", exposure="lan")
    bind(bundled, "traefik", "main", 443)
    counts = forward.check(bundled, Scripted(bundled, tunnel=[RuntimeError("boom"), True]))
    states = {r["id"]: r["state"] for r in forward.notices(bundled)}
    assert counts["inconclusive"] == 1 and counts["verified"] == 1
    assert sorted(states.values()) == ["open", "verified"]


def test_a_hairpin_error_is_skipped(bundled):
    t = _tls_target(bundled)

    def leaf(*a, **k):
        raise RuntimeError("odd")

    assert forward.Prober(bundled, Host(), leaf=leaf).inside(t, [A4], set(), {"good"}) is None


def test_tunnel_pid_errors_mean_no_vantage(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(vpn_verify, "exit_address", lambda rt, name: EXIT)

    def boom(rt, name):
        raise RuntimeError("inspect failed")

    monkeypatch.setattr(vpn_verify, "running_pid", boom)
    assert forward.tunnel_pid(SimpleNamespace(docker=_Docker(HEALTHY)), set()) is None


def test_a_reinstall_discards_the_old_count(bundled):
    tid = _verified(bundled)
    _refused(bundled, 2)
    assert forward._FAILS[tid][1] == 2
    activity.record(bundled.db, actor="operator", action="app.removed", target="sftpgo")
    forward.check(bundled, Scripted(bundled))  # inconclusive: the count of the old notice is gone anyway
    assert tid not in forward._FAILS


def test_an_inconclusive_run_keeps_the_count(bundled, monkeypatch):
    tid = _verified(bundled)
    _refused(bundled, 2)
    monkeypatch.setattr(forward, "tunnel_pid", lambda rt, mine: None)
    forward.check(bundled, Scripted(bundled))
    assert forward._FAILS[tid][1] == 2
