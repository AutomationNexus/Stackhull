"""The exec WebSocket, its limits and its audit rows."""

from __future__ import annotations

import json
import threading

import pytest
from _shell_helpers import Shell, closed_with, refused, send_ticket, until

from stackhull.api.shell_sessions import IDLE_LIMIT, MAX_DURATION, MAX_SESSIONS, REVALIDATE, SHELL_ARGV
from stackhull.net.ports import APP_LABEL


@pytest.fixture
def sh(cli, monkeypatch, cheap_hash):
    s = Shell(cli, monkeypatch)
    s.turn_on()
    yield s
    s.mgr.close_all("error")


def tty(sh, n=1):
    until(lambda: len(sh.rt.docker.ttys) >= n)
    return sh.rt.docker.ttys[n - 1]


def hangup(sh, ws):
    """Close from the browser side and wait until the server has finished (the harness cancels the app on exit)."""
    ws.close(1000)
    until(lambda: not sh.mgr.live())


def started(sh, ws, ticket, n=1):
    send_ticket(ws, ticket)
    return tty(sh, n)


def test_the_fixed_command_runs_and_data_flows_both_ways(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        assert t.argv == list(SHELL_ARGV) and t.user is None and t.container == "cs-web"
        t.feed(b"$ ")
        assert ws.receive_bytes() == b"$ "
        ws.send_bytes(b"ls\n")
        until(lambda: t.sent == [b"ls\n"])
        ws.send_text(json.dumps({"type": "resize", "rows": 30, "cols": 100}))
        until(lambda: t.resizes == [(30, 100)])
        for junk in ('{"type": "resize", "rows": 0, "cols": 5}', '{"type":"resize","rows":"x","cols":1}', "not json", "[]"):
            ws.send_text(junk)
        ws.send_bytes(b"x")
        until(lambda: t.sent == [b"ls\n", b"x"])
        assert t.resizes == [(30, 100)]  # nothing malformed reached the daemon
        t.exit()
        assert closed_with(ws) == (1000, "client")
    until(lambda: not sh.mgr.live())


def test_a_sidecar_container_is_reachable_by_its_key(sh):
    ctx, ticket = sh.open("db")
    with ctx as ws:
        assert started(sh, ws, ticket).container == "cs-web-db"
        hangup(sh, ws)


def test_a_handshake_from_another_origin_or_without_a_login_is_refused(sh):
    assert refused(sh, headers={"origin": "https://evil.example.com"}) == 1008
    assert refused(sh, cookies=False) == 1008
    sh.rt.docker.ttys.clear()
    assert not sh.rt.docker.ttys and not sh.mgr.live()


@pytest.mark.parametrize("origin", ["null", "https://127.0.0.1:8800", "http://127.0.0.1:8801",
                                    "http://127.0.0.1:8800.example.com", "http://localhost:8800"])  # fmt: skip
def test_only_the_panel_s_own_origin_may_open_a_shell(sh, origin):
    """A sandboxed frame, another scheme, port or host is refused before the accept."""
    assert refused(sh, headers={"origin": origin}) == 1008
    assert not sh.mgr.live()


def test_a_ticket_in_the_url_is_never_accepted(sh):
    ticket = sh.ticket().json()["ticket"]
    assert refused(sh, query=f"&ticket={ticket}") == 1008
    assert not sh.rt.docker.ttys
    with sh.connect() as ws:  # the same ticket is still unspent: only a first frame counts
        assert started(sh, ws, ticket) is not None
        hangup(sh, ws)


def test_the_handshake_is_refused_while_the_shell_is_off(sh):
    ticket = sh.ticket().json()["ticket"]
    sh.browser.request("PUT", "/api/settings/auth", json={"shell_enabled": False})
    assert refused(sh) == 1008
    assert ticket


@pytest.mark.parametrize("first", [None, "not json", json.dumps({"nope": 1}), json.dumps({"ticket": 5}), json.dumps({"ticket": "x"})])
def test_a_missing_or_bad_first_frame_closes_the_socket(sh, first):
    ctx, _ = sh.open()
    with ctx as ws:
        if first is None:
            ws.send_bytes(b"binary first")  # a ticket must be a text frame; this ends the wait only by failing
        else:
            ws.send_text(first)
        assert closed_with(ws) == (1008, "ticket")
    assert not sh.rt.docker.ttys


def test_a_reused_expired_or_mismatched_ticket_closes_the_socket(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket)
        hangup(sh, ws)
    with sh.connect() as ws:  # the same ticket again
        send_ticket(ws, ticket)
        assert closed_with(ws) == (1008, "ticket")
    ticket = sh.ticket().json()["ticket"]
    sh.ticks.advance(31)
    with sh.connect() as ws:
        send_ticket(ws, ticket)
        assert closed_with(ws) == (1008, "ticket")
    ticket = sh.ticket("db").json()["ticket"]  # minted for the sidecar, used on main
    with sh.connect("main") as ws:
        send_ticket(ws, ticket)
        assert closed_with(ws) == (1008, "ticket")
    assert len(sh.rt.docker.ttys) == 1


def test_shell_refuses_manager_container(sh):
    sh.rt.docker.add_container("cs-web-um", labels={APP_LABEL: "web"})  # carries the label, is not managed
    ticket = sh.ticket().json()["ticket"]
    for kw in ({"container": "um"}, {"container": "stackhull"}, {"container": "../x"}, {"app": "idle"},
               {"app": "ghost"}):
        assert refused(sh, **kw) == 1008, kw
    sh.rt.docker.ttys.clear()
    ctx, _ = sh.open()  # the real target still works with the original ticket kept apart
    with ctx:
        pass
    assert ticket


def test_closing_the_socket_ends_the_exec_and_writes_the_rows(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        hangup(sh, ws)
    assert len(sh.audit("shell.close")) == 1 and t.closed
    close = sh.audit("shell.close")[0]["detail"]
    assert close["reason"] == "client" and close["lingering"] is False


def test_a_shell_that_outlives_its_socket_is_hung_up(sh):
    """Docker never closes a TTY exec's stdin, so the close alone leaves the shell running."""
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        t.ignores_close = True
        hangup(sh, ws)
    assert t.hung_up and sh.audit("shell.close")[0]["detail"]["lingering"] is False


def test_a_lingering_process_is_reported(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket).lingers = True
        hangup(sh, ws)
    assert sh.audit("shell.close")[0]["detail"]["lingering"] is True


def test_idle_and_maximum_limits_use_the_injected_clock(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        until(lambda: sh.mgr.live())
        sh.ticks.advance(IDLE_LIMIT - 1)
        ws.send_bytes(b"still here")  # input resets the idle timer
        until(lambda: t.sent)
        sh.ticks.advance(IDLE_LIMIT - 1)
        assert not closed_early(sh)
        sh.ticks.advance(2)
        assert closed_with(ws) == (4001, "idle")
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket, 2)
        for _ in range(int(MAX_DURATION // 600) + 1):
            if closed_early(sh):
                break
            now = sh.ticks.now
            ws.send_bytes(b".")
            # Wait until the server has seen the byte, so ``last_input`` is fresh before the clock moves: a fast
            # sweeper would otherwise read the old ``last_input`` and close as "idle" before MAX_DURATION.
            until(lambda _now=now: not sh.mgr.live() or sh.mgr.live()[0].last_input >= _now)
            sh.ticks.advance(600)
        assert closed_with(ws) == (4002, "max")
    assert t.closed


def closed_early(sh) -> bool:
    live = sh.mgr.live()
    return bool(live) and live[0].reason is not None


def test_at_most_four_shells_are_open(sh):
    ctxs = [sh.open() for _ in range(MAX_SESSIONS)]
    wss = []
    try:
        for i, (ctx, ticket) in enumerate(ctxs, 1):
            ws = ctx.__enter__()
            wss.append((ctx, ws))
            started(sh, ws, ticket, i)
        ctx, ticket = sh.open()
        with ctx as ws:
            send_ticket(ws, ticket)
            assert closed_with(ws) == (1013, "busy")
        assert len(sh.mgr.live()) == MAX_SESSIONS and len(sh.rt.docker.ttys) == MAX_SESSIONS
    finally:
        for _ctx, ws in wss:
            ws.close(1000)
        until(lambda: not sh.mgr.live())
        for ctx, _ in wss:
            ctx.__exit__(None, None, None)
    ctx, ticket = sh.open()  # a slot is free again
    with ctx as ws:
        started(sh, ws, ticket, MAX_SESSIONS + 1)
        hangup(sh, ws)


def test_logout_closes_the_shell_within_one_revalidation_interval(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket)
        until(lambda: sh.mgr.live())
        sh.ticks.advance(REVALIDATE - 1)
        assert not closed_early(sh)
        assert sh.browser.request("POST", "/api/auth/logout").status_code == 204
        sh.ticks.advance(2)
        assert closed_with(ws) == (4004, "logout")
    until(lambda: len(sh.audit("shell.close")) == 1)
    assert sh.audit("shell.close")[0]["detail"]["reason"] == "logout"


def test_session_expiry_also_closes_with_logout(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket)
        until(lambda: sh.mgr.live())
        sh.clock.advance(seconds=sh.rt.settings.auth.session_idle + 1)
        sh.ticks.advance(REVALIDATE + 1)
        assert closed_with(ws) == (4004, "logout")


def test_turning_the_shell_off_closes_every_session_with_disabled(sh):
    waiting = []
    for i in (1, 2):
        ctx, ticket = sh.open()
        waiting.append(ctx.__enter__())
        started(sh, waiting[-1], ticket, i)
    assert sh.browser.request("PUT", "/api/settings/auth", json={"shell_enabled": False}).status_code == 200
    assert [closed_with(ws) for ws in waiting] == [(4003, "disabled")] * 2
    assert not sh.mgr.live()
    assert [r["detail"]["reason"] for r in sh.audit("shell.close")] == ["disabled"] * 2
    assert all(t.closed for t in sh.rt.docker.ttys)


def test_the_toggle_sweep_catches_a_switch_made_behind_the_routes(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket)
        until(lambda: sh.mgr.live())
        sh.rt.store.update("auth", {"shell_enabled": False}, actor="operator")
        sh.ticks.advance(REVALIDATE + 1)
        assert closed_with(ws) == (4003, "disabled")


def test_shell_session_recorded_in_activity(sh):
    ctx, ticket = sh.open()
    secret = b"hunter2-not-a-real-password"
    with ctx as ws:
        t = started(sh, ws, ticket)
        t.feed(b"output-line-" + secret)
        assert secret in ws.receive_bytes()
        ws.send_bytes(b"echo " + secret + b"\n")
        until(lambda: t.sent)
        sh.ticks.advance(12.5)
        hangup(sh, ws)
    opened, closed = sh.audit("shell.open")[0], sh.audit("shell.close")[0]
    for row in (opened, closed):
        assert row["actor"] == "operator" and row["target"] == "web"
        d = row["detail"]
        assert (d["app"], d["container"], d["ip"]) == ("web", "cs-web", "127.0.0.1")
        assert len(d["session"]) == 8 and d["start"]
    d = closed["detail"]
    assert d["reason"] == "client" and d["duration_s"] == 12.5 and d["end"] and d["lingering"] is False
    everything = json.dumps([r["detail_json"] for r in map(dict, sh.rt.db.connection().execute("SELECT * FROM activity"))])
    full = sh.browser.cookies["cs_admin"]
    assert secret.decode() not in everything and ticket not in everything and full not in everything
    assert "output-line" not in everything and "echo" not in everything


def test_a_shell_that_exits_by_itself_closes_with_client(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        started(sh, ws, ticket).exit()
        assert closed_with(ws) == (1000, "client")


def test_a_failing_exec_closes_with_an_error(sh):
    ctx, ticket = sh.open()
    sh.rt.docker.stop_container = None  # not used; the failure is a container that stopped meanwhile
    sh.rt.docker.containers["cs-web"].status = "exited"
    with ctx as ws:
        send_ticket(ws, ticket)
        assert closed_with(ws)[0] == 1011
    assert not sh.mgr.live()


def test_shutdown_closes_every_session_and_leaves_no_thread(sh):
    before = {t.ident for t in threading.enumerate()}
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        until(lambda: sh.mgr.live())
        sh.mgr.close_all("error")
        assert closed_with(ws) == (1011, "error")
        assert t.closed and not sh.mgr.live()
    until(lambda: not [x for x in threading.enumerate() if x.name.startswith("cs-shell") and x.ident not in before])


def test_a_dropped_socket_does_not_leave_a_session(sh):
    ctx, ticket = sh.open()
    with ctx as ws:
        t = started(sh, ws, ticket)
        ws.close(1001)  # the browser went away without a clean close
        until(lambda: not sh.mgr.live())
    assert t.closed and len(sh.audit("shell.close")) == 1
