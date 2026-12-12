"""Provider port forwarding for qBittorrent: the UP script, the stateless reconcile, configure, the doctor."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _hook_helpers import make_ctx
from test_shared_vpn import TUNNEL, member
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.apps.qbittorrent import hooks as qbit_hooks
from stackhull.docker.controller import ExecResult
from stackhull.lifecycle import records, shared_vpn
from stackhull.net import preflight

sys.path.insert(0, str(Path(__file__).parents[1] / "contract"))  # the qBittorrent WebUI fake
from fakes.qbittorrent import FakeQbit  # noqa: E402

srt = _srt
SH = shutil.which("sh")
USER, PASS = "operator-name", "s3cret pass&=%"
PORT = 51820


# --- the UP script -------------------------------------------------------------------------------------------------


FAKE_WGET = r"""#!/bin/sh
echo "$*" >> "$WGET_LOG"
case "$*" in -q*-T\ 5*--tries=1*) ;; *) echo "missing -T 5 --tries=1" >> "$WGET_LOG.bad" ;; esac
case "$*" in
  *auth/login*)
    for a in "$@"; do case "$a" in --save-cookies) next=1; continue ;; esac
      if [ -n "$next" ]; then jar=$a; next=; fi; done
    case "$LOGIN" in
      down) exit 1 ;;
      http401) echo "  HTTP/1.1 401 Unauthorized" >&2; exit 8 ;;
      http403) echo "  HTTP/1.1 403 Forbidden" >&2; exit 8 ;;
      http500) echo "  HTTP/1.1 500 Internal Server Error" >&2; exit 8 ;;
      exit6) exit 6 ;;
      fails) printf 'Fails.'; exit 0 ;;
      ok) printf 'Ok.' ;;
    esac
    printf '127.0.0.1\tFALSE\t/\tTRUE\t0\tQBT_SID_8080\tcookieval\n' > "$jar" ;;
  *setPreferences*)
    for a in "$@"; do case "$a" in --config=*) cat "${a#--config=}" >> "$WGET_LOG.rc" ;; esac; done ;;
esac
exit 0
"""


def _run_script(tmp_path, login="204", arg=str(PORT)):
    """Run the real script with a fake ``wget`` (login: 204 empty body | ok | fails | down) and ``sleep``."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    log = tmp_path / "wget.log"
    (bin_ / "sleep").write_text("#!/bin/sh\nexit 0\n", newline="\n")
    (bin_ / "wget").write_text(FAKE_WGET, newline="\n")
    for f in bin_.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    script = tmp_path / "pf-up.sh"
    script.write_text(vpn.PF_UP_SCRIPT, newline="\n")
    env = {**os.environ, "PATH": f"{bin_.as_posix()}{os.pathsep}{os.environ['PATH']}", "CS_PF_USER": USER,
           "CS_PF_PASS": PASS, "WGET_LOG": log.as_posix(), "LOGIN": login, "TMPDIR": tmp.as_posix()}
    proc = subprocess.run([SH, script.as_posix(), arg], env=env, capture_output=True, text=True, timeout=60)  # noqa: S603
    read = lambda p: p.read_text() if p.exists() else ""  # noqa: E731
    return SimpleNamespace(proc=proc, log=read(log), rc=read(Path(log.as_posix() + ".rc")),
                           bad=read(Path(log.as_posix() + ".bad")), leftovers=list(tmp.iterdir()))


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
def test_a_failing_up_command_retries_a_bounded_number_of_times_then_exits_non_zero(tmp_path):
    r = _run_script(tmp_path, login="down")
    assert r.proc.returncode != 0
    assert r.log.count("auth/login") == 6 and "setPreferences" not in r.log  # bounded, and no setPreferences
    assert "after 6 attempts" in r.proc.stderr


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
def test_a_refused_login_stops_the_up_command_after_one_attempt(tmp_path):
    r = _run_script(tmp_path, login="fails")  # stale credentials in the tunnel .env: one failed login, not six
    assert r.proc.returncode != 0 and r.log.count("auth/login") == 1 and "setPreferences" not in r.log
    assert "refused" in r.proc.stderr


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("login", ["204", "ok"])  # qBittorrent 5.3 answers 204 with no body; older, 200 "Ok."
def test_the_up_command_sets_the_listen_port_and_no_secret_reaches_argv_or_output(tmp_path, login):
    r = _run_script(tmp_path, login=login)
    assert r.proc.returncode == 0, r.proc.stderr
    assert "setPreferences" in r.log and "listen_port%22%3A51820" in r.log
    assert "cookieval" in r.rc and "QBT_SID_8080=cookieval" in r.rc  # the cookie travels in the private wgetrc
    for text in (r.log, r.proc.stdout, r.proc.stderr):
        assert PASS not in text and USER not in text and "cookieval" not in text  # never on argv or in output
    assert not r.bad  # every wget carries -T 5 --tries=1
    assert r.leftovers == []  # the body, jar and wgetrc temp files are gone
    assert "s3cret" not in vpn.PF_UP_COMMAND and "CS_PF_PASS" not in vpn.PF_UP_COMMAND


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("arg", ["", "abc", "0", "70000", "12;rm"])
def test_the_up_command_refuses_a_bad_port_without_calling_wget(tmp_path, arg):
    r = _run_script(tmp_path, arg=arg)
    assert r.proc.returncode != 0 and r.log == ""


# --- configure -----------------------------------------------------------------------------------------------------


def _ctx(prefs, port):
    qb = FakeQbit(("u", "p"))
    qb.prefs.update({"auto_tmm_enabled": True, **prefs})
    ctx, _ = make_ctx()
    ctx.settings = SimpleNamespace(categories=(), subnets=(), forwarded_port=port)
    ctx.secrets = SimpleNamespace(get=lambda n: SimpleNamespace(reveal=lambda: "u" if "user" in n else "p"))

    def resp(t):
        import json

        status, _, body = t
        return SimpleNamespace(status=status, text=body.decode(), json=lambda: json.loads(body or b"null"))

    ctx.http = SimpleNamespace(
        request=lambda m, p, **kw: resp(qb.handle(m, p, {}, kw.get("data", "").encode())),
        get=lambda p: resp(qb.handle("GET", p, {"Cookie": "SID=sid1"}, b"")),
        post=lambda p, **kw: resp(qb.handle("POST", p, {"Cookie": "SID=sid1"}, kw.get("data", "").encode())),
    )
    return ctx, qb


def _configure(prefs, port):
    ctx, qb = _ctx(prefs, port)
    qbit_hooks.configure(ctx)
    return qb


def test_configure_sets_listen_port_to_the_forwarded_port_when_it_differs():
    qb = _configure({"listen_port": 42069}, PORT)
    assert qb.prefs["listen_port"] == PORT


def test_configure_leaves_listen_port_alone_when_equal_or_unknown():
    assert _configure({"listen_port": PORT}, PORT).writes == 0
    qb = _configure({"listen_port": 42069}, None)
    assert qb.writes == 0 and qb.prefs["listen_port"] == 42069


# --- the reconcile --------------------------------------------------------------------------------------------------


@pytest.fixture
def fwd(srt, monkeypatch):
    """A forwarding tunnel with qBittorrent as a member; ``configure`` and ``listen_port`` are faked, locks are real."""
    records.upsert_app(srt.db, "vpn", options={"vpn": {**TUNNEL, "port_forwarding": True}, "members": ["qbittorrent"]},
                       exposure="internal", auth_mode="none")
    member(srt, "qbittorrent")
    srt.calls, srt.actual, srt.ok, srt.locks = [], 42069, True, []
    srt.msg, srt.read_msg, srt.reads = "boom", None, 0
    shared_vpn._fwd.clear()
    shared_vpn._fwd.update(shared_vpn._FWD0)
    srt.qkey = ("id", (1, 0))  # qBittorrent's container id and start time, as ``_qbit_key`` reports them
    monkeypatch.setattr(shared_vpn, "_qbit_key", lambda rt: srt.qkey)

    def fake_run_phase(jctx, app_id, phase, *a, mode="install", limit=None, **kw):
        if phase == "listen_port":
            srt.reads += 1
            if srt.read_msg:
                return SimpleNamespace(ok=False, status="failed", message=srt.read_msg, value=None)
            return SimpleNamespace(ok=True, status="ok", message="", value=srt.actual)
        srt.calls.append((app_id, phase, mode, jctx.forwarded_port, limit))
        srt.locks.append(tuple(shared_vpn.locks.held()))  # the real lock machinery
        return SimpleNamespace(ok=srt.ok, status="ok" if srt.ok else "failed", message="" if srt.ok else srt.msg)

    monkeypatch.setattr(shared_vpn, "run_phase", fake_run_phase)
    srt.docker.add_container(vpn.SHARED_CONTAINER, project="cs-vpn", service="gluetun",
                             labels={"io.stackhull.managed": "true"})
    srt.docker.set_health(vpn.SHARED_CONTAINER, "healthy")
    return srt


def _file(rt, text, code=0):
    rt.docker._execs[:] = [e for e in rt.docker._execs if e[1] != ("cat", vpn.PORT_FILE)]
    rt.docker.script_exec(vpn.SHARED_CONTAINER, ("cat", vpn.PORT_FILE), ExecResult(code, text, ""))


def test_no_port_file_means_nothing_to_do(fwd):
    _file(fwd, "", code=1)
    assert shared_vpn.reconcile_forwarding(fwd) is None and fwd.calls == []


def test_every_reconcile_runs_configure_with_the_current_port_and_stores_nothing(fwd):
    before = records.get_app(fwd.db, "vpn").options
    _file(fwd, f"{PORT}\n")
    out = shared_vpn.reconcile_forwarding(fwd)
    assert "51820" in out
    assert fwd.calls == [("qbittorrent", "configure", "redeploy", PORT, shared_vpn.FORWARD_EXEC_S)]  # bounded
    shared_vpn.reconcile_forwarding(fwd)  # idempotent in the hook (its listen_port compare), not in stored state
    _file(fwd, "51999")
    shared_vpn.reconcile_forwarding(fwd)
    assert [c[3] for c in fwd.calls] == [PORT, PORT, 51999]
    assert records.get_app(fwd.db, "vpn").options == before  # no stored marker to drift or to race a PUT
    assert not hasattr(shared_vpn, "FORWARD_KEY") and not hasattr(shared_vpn, "applied_port")


def test_the_reconcile_takes_the_real_app_lock_and_a_redeploy_holding_it_does_not_retake_it(fwd, monkeypatch):
    _file(fwd, str(PORT))
    shared_vpn.reconcile_forwarding(fwd)
    assert fwd.locks[-1] == ("app:qbittorrent",)  # acquired for real, the one name, nothing else held
    monkeypatch.setattr(shared_vpn.locks, "held", lambda: ("app:qbittorrent",))
    monkeypatch.setattr(shared_vpn.locks, "acquire", lambda *a, **k: pytest.fail("held already"))
    shared_vpn.reconcile_forwarding(fwd, SimpleNamespace(log=lambda m: None))
    assert fwd.calls[-1][4] is None  # a redeploy is not time-limited


def test_a_stored_previous_port_does_not_hide_a_different_actual_port(fwd):
    """The old marker says P, qBittorrent really listens on 42069: the doctor warns, the reconcile applies P."""
    records.upsert_app(fwd.db, "vpn", options={**records.get_app(fwd.db, "vpn").options, "forwarded_port": PORT},
                       exposure="internal", auth_mode="none")
    _file(fwd, str(PORT))
    fwd.actual = 42069
    r = preflight.check_vpn_port_forward(fwd)
    assert r.status == "warn" and "42069" in r.summary and "51820" in r.summary
    shared_vpn.reconcile_forwarding(fwd)
    assert fwd.calls and fwd.calls[-1][3] == PORT  # applied although a marker claimed it was done


def test_a_failing_hook_backs_the_tick_off_after_three_failures_and_logs_it_once(fwd, monkeypatch, caplog):
    fwd.ok = False
    _file(fwd, str(PORT))
    monkeypatch.setattr(shared_vpn, "_busy", lambda rt, ids: set())
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: ([], ("id", "t")))
    assert "not applied" in shared_vpn.reconcile_forwarding(fwd)
    with caplog.at_level("INFO"):
        for _ in range(shared_vpn.FORWARD_BACKOFF + 2):
            shared_vpn._forward_step(fwd)
    assert len(fwd.calls) == shared_vpn.FORWARD_FAILS  # two ticks failed after the first run, then it paused
    assert len([r for r in caplog.records if "pauses for" in r.getMessage()]) == 1
    fwd.ok = True
    shared_vpn._fwd["skip"] = 0
    shared_vpn._forward_step(fwd)
    assert shared_vpn._fwd["fails"] == 0


def test_garbage_in_the_port_file_is_ignored(fwd):
    for text in ("abc", "0", "99999", "1;2"):
        _file(fwd, text)
        assert shared_vpn.reconcile_forwarding(fwd) is None
    assert fwd.calls == []


def test_the_tick_touches_nothing_while_forwarding_is_off(srt, monkeypatch):
    records.upsert_app(srt.db, "vpn", options={"vpn": TUNNEL, "members": ["qbittorrent"]}, exposure="internal", auth_mode="none")
    monkeypatch.setattr(srt.docker, "exec", lambda *a, **k: pytest.fail("no Docker call while forwarding is off"))
    shared_vpn._forward_step(srt)


def test_the_tick_submits_no_job_and_holds_while_the_tunnel_is_unhealthy(fwd, monkeypatch):
    _file(fwd, str(PORT))
    monkeypatch.setattr(shared_vpn, "_busy", lambda rt, ids: set())
    fwd.runner = SimpleNamespace(submit=lambda *a, **k: pytest.fail("no job kind for forwarding"))
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: None)  # gluetun down or unhealthy
    shared_vpn._forward_step(fwd)
    assert fwd.calls == []
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: ([], ("id", "t")))
    shared_vpn._forward_step(fwd)
    assert len(fwd.calls) == 1


# --- the doctor ----------------------------------------------------------------------------------------------------


def test_doctor_warns_when_no_port_appeared(fwd):
    _file(fwd, "", code=1)
    r = preflight.check_vpn_port_forward(fwd)
    assert r.id == "vpn.port_forward" and r.status == "warn" and "no forwarded port" in r.summary


def test_doctor_compares_the_actual_listen_port_with_the_forwarded_port(fwd):
    _file(fwd, str(PORT))
    fwd.actual = PORT
    assert preflight.check_vpn_port_forward(fwd).status == "ok"
    fwd.actual = 42069
    r = preflight.check_vpn_port_forward(fwd)
    assert r.status == "warn" and r.data == {"forwarded": PORT, "actual": 42069}
    fwd.actual = None  # qBittorrent could not be asked
    r = preflight.check_vpn_port_forward(fwd)
    assert r.status == "warn" and "could not be read" in r.summary


def test_doctor_check_is_registered_at_order_42():
    from stackhull.core import checks

    assert checks._REGISTRY["vpn.port_forward"].order == 42


def test_the_listen_port_hook_reads_the_real_preference():
    ctx, _ = _ctx({"listen_port": 42069}, None)
    assert qbit_hooks.listen_port(ctx) == 42069


def test_the_reconcile_stands_alone_when_the_up_command_did_nothing(fwd, monkeypatch):
    """The UP command never ran (or failed): qBittorrent still has its stale port; the reconcile alone repairs it."""
    seen = {}

    def real_configure(jctx, app_id, phase, *a, **kw):
        seen["qb"] = _configure({"listen_port": 42069}, jctx.forwarded_port)  # the real hook, a stale listen_port
        return SimpleNamespace(ok=True, status="ok", message="")

    monkeypatch.setattr(shared_vpn, "run_phase", real_configure)
    _file(fwd, str(PORT))
    shared_vpn.reconcile_forwarding(fwd)
    assert seen["qb"].prefs["listen_port"] == PORT


# --- provider validation and the per-app PUT (nit) --------------------------------------------------------------


def _problems(**kw):
    o = vpn.VpnOptions.model_validate({**TUNNEL, "port_forwarding": True, "enabled": True, **kw})
    return [p for p in vpn.tunnel_problems(o, lambda f: True) if p[0] == "vpn.port_forwarding"]


@pytest.mark.parametrize("provider", list(vpn.FORWARDING_PROVIDERS))
def test_a_forwarding_provider_is_accepted(provider):
    assert not _problems(provider=provider)


@pytest.mark.parametrize("provider", ["mullvad", "nordvpn"])
def test_a_provider_gluetun_cannot_forward_for_is_refused_naming_the_supported_ones(provider):
    ((_, msg),) = _problems(provider=provider)
    assert all(name in msg for name in vpn.FORWARDING_PROVIDERS)


def test_a_custom_provider_cannot_turn_forwarding_on():
    custom = {"provider": "custom", "endpoint_ip": "192.0.2.1", "endpoint_port": 51820, "server_public_key": "A" * 43 + "="}
    assert _problems(**custom)
    assert not _problems(**custom, port_forwarding=False)


def test_a_per_app_put_may_carry_port_forwarding_false_but_not_true():
    assert not vpn.own_problems({"enabled": True, "port_forwarding": False})
    assert [p for p, _ in vpn.own_problems({"enabled": True, "port_forwarding": True})] == ["vpn.port_forwarding"]


# --- upgrade: stale p2p rows (F4b) ---------------------------------------------------------------------------------


def test_stale_p2p_port_rows_do_not_make_a_member_pending(srt, monkeypatch):
    from stackhull.apps.registry import Registry
    from stackhull.lifecycle import alloc

    qbt = Registry.load().get("qbittorrent")
    real = srt.registry.get
    monkeypatch.setattr(srt.registry, "get", lambda a: qbt if a == "qbittorrent" else real(a))
    member(srt, "qbittorrent")
    alloc.allocate_app(srt, qbt, {"vpn": {"enabled": True, "mode": "shared"}}, "lan")
    conn = srt.db.connection()
    for proto in ("tcp", "udp"):  # what an older install left behind
        conn.execute("INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at) "
                     "VALUES ('qbittorrent', 'main', 42069, ?, 'v4', '0.0.0.0', 42069, 0)", (proto,))
    conn.commit()
    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: ["qbittorrent"])
    monkeypatch.setattr(shared_vpn, "is_member", lambda rt, a: True)
    assert shared_vpn.member_pending(srt, "qbittorrent") is False  # so updates/apply.py:490 does not refuse the update


# --- the tick: quiet when nothing changed, one login on a change, paused on a refusal (round 2) ---------------------


@pytest.fixture
def real(fwd, monkeypatch):
    """The REAL ``run_phase`` and the real qBittorrent hooks over the WebUI fake; the loader and context are stubbed."""
    from stackhull.lifecycle import hookctx

    st = SimpleNamespace(logins=0, qb=None, listen=PORT, refuse=0, audits=[])  # refuse: 0, or the HTTP status

    def build(jctx, app_id, mode="install", provider=None, **opts):
        ctx, qb = _ctx({"listen_port": st.listen}, getattr(jctx, "forwarded_port", None))
        inner = ctx.http.request

        def request(method, path, **kw):
            if path.endswith("auth/login"):
                st.logins += 1
                if st.refuse:
                    return SimpleNamespace(status=st.refuse, text="", json=lambda: None)
            return inner(method, path, **kw)

        ctx.http.request, ctx.http.cap, ctx.http.writes = request, 30.0, 0
        audit = ctx.audit
        ctx.audit = lambda action, detail=None: (st.audits.append(action), audit(action, detail))
        if st.qb is not None:
            qb.prefs = st.qb.prefs  # one qBittorrent across the ticks
            qb.writes = st.qb.writes
        st.qb = qb
        return ctx

    loader = SimpleNamespace(function=lambda a, ph: getattr(qbit_hooks, ph, None), timeout=lambda a, ph: 30.0)
    monkeypatch.setattr(hookctx, "loader_for", lambda reg: loader)
    monkeypatch.setattr(hookctx, "build_context", build)
    monkeypatch.setattr(hookctx, "_v1_skipped", lambda *a, **k: None)
    monkeypatch.setattr(shared_vpn, "run_phase", hookctx.run_phase)
    monkeypatch.setattr(shared_vpn, "_busy", lambda rt, ids: set())
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: ([], ("id", "t")))
    fwd.st = st
    return fwd


def _ticks(rt, n):
    for _ in range(n):
        shared_vpn._forward_step(rt)


def test_an_unchanged_tick_sends_no_login_no_configure_and_no_info_line(real, caplog):
    _file(real, str(PORT))
    shared_vpn._forward_step(real)  # the first tick learns the state: one login, read-only
    assert real.st.logins == 1 and real.st.qb.writes == 0
    with caplog.at_level("INFO"):
        _ticks(real, shared_vpn.FORWARD_RECHECK - 1)
    assert real.st.logins == 1 and real.st.qb.writes == 0  # nothing but gluetun's port file was read
    assert [r for r in caplog.records if r.levelno >= 20] == []  # silent: debug at most


def test_a_changed_port_a_restart_and_the_slow_recheck_each_ask_qbittorrent_once(real):
    _file(real, str(PORT))
    shared_vpn._forward_step(real)
    _file(real, "51999")  # the provider moved the port: one login to read it, then configure applies it
    shared_vpn._forward_step(real)
    assert real.st.logins >= 2 and real.st.qb.prefs["listen_port"] == 51999
    seen = real.st.logins
    _ticks(real, 3)
    assert real.st.logins == seen
    real.qkey = ("other-container", (2, 0))  # qBittorrent restarted
    shared_vpn._forward_step(real)
    assert real.st.logins == seen + 1
    seen = real.st.logins
    _ticks(real, shared_vpn.FORWARD_RECHECK + 1)  # the slow re-check: FORWARD_RECHECK quiet ticks, then one login
    assert real.st.logins == seen + 1


def _creds(rt, pw):
    rt.secrets.set("qbittorrent.webui_username", "u", kind="password", owner_app="qbittorrent")
    rt.secrets.set("qbittorrent.webui_password", pw, kind="password", owner_app="qbittorrent")


def test_a_refused_login_is_one_login_then_none_until_the_stored_secret_changes(real, caplog):
    _creds(real, "old-pass")
    real.st.refuse, real.st.listen = 401, 42069
    _file(real, str(PORT))
    with caplog.at_level("WARNING"):
        _ticks(real, 6)
    assert real.st.logins == 1  # not 6, and no ban for StackHull's own address
    assert real.st.audits.count("hook.failed") == 1  # one activity row
    assert len([r for r in caplog.records if "refused the stored WebUI credentials" in r.getMessage()]) == 1
    assert real.st.qb.prefs["listen_port"] == 42069
    _creds(real, "new-pass")  # the operator entered the current password under Credentials
    real.st.refuse = 0
    _ticks(real, 2)
    assert real.st.qb.prefs["listen_port"] == PORT  # the tick resumed and applied the port
    assert real.st.logins >= 2


def test_the_same_credentials_working_again_get_one_probe_after_the_pause_and_the_port_is_corrected(real):
    _creds(real, "same-pass")
    real.st.refuse, real.st.listen = 401, 42069
    _file(real, str(PORT))
    shared_vpn._forward_step(real)
    assert real.st.logins == 1
    real.st.refuse = 0  # the ban lifted, or the operator set qBittorrent's password back
    _ticks(real, shared_vpn.REFUSED_PAUSE_TICKS - 1)
    assert real.st.logins == 1 and real.st.qb.prefs["listen_port"] == 42069  # still paused: no login at all
    shared_vpn._forward_step(real)  # the probe: one read login, then configure (one more) applies the port
    assert real.st.qb.prefs["listen_port"] == PORT and real.st.logins == 3
    assert shared_vpn._fwd["pause"] is None
    seen = real.st.logins
    _ticks(real, 5)
    assert real.st.logins == seen  # quiet again


def test_a_failed_probe_rearms_the_pause_without_another_warning(real, caplog):
    _creds(real, "same-pass")
    real.st.refuse, real.st.listen = 401, 42069
    _file(real, str(PORT))
    with caplog.at_level("WARNING"):
        _ticks(real, 1 + shared_vpn.REFUSED_PAUSE_TICKS)  # the refusal, the pause, the probe (refused again)
    assert real.st.logins == 2 and shared_vpn._fwd["pause"]["until_tick"] > shared_vpn._fwd["tick"]
    assert len([r for r in caplog.records if r.levelno >= 30 and "refused the stored" in r.getMessage()]) == 1
    _ticks(real, shared_vpn.REFUSED_PAUSE_TICKS - 1)
    assert real.st.logins == 2


def test_a_ban_pauses_logins_for_its_own_length_and_a_credentials_change_does_not_lift_it(real):
    _creds(real, "old-pass")
    real.st.refuse, real.st.listen = 403, 42069
    _file(real, str(PORT))
    shared_vpn._forward_step(real)
    assert real.st.logins == 1 and shared_vpn._fwd["pause"]["why"] == "banned"
    _creds(real, "new-pass")  # the ban is per address: a new password does not help, a login would extend the ban
    _ticks(real, shared_vpn.BAN_PAUSE_TICKS - 1)
    assert real.st.logins == 1
    shared_vpn._forward_step(real)  # one probe once the ban should be over
    assert real.st.logins == 2


def test_a_refused_pause_is_lifted_at_once_by_a_credentials_change(real):
    _creds(real, "old-pass")
    real.st.refuse, real.st.listen = 401, 42069
    _file(real, str(PORT))
    shared_vpn._forward_step(real)
    _ticks(real, 3)
    assert real.st.logins == 1
    _creds(real, "new-pass")
    real.st.refuse = 0
    shared_vpn._forward_step(real)
    assert real.st.qb.prefs["listen_port"] == PORT and shared_vpn._fwd["pause"] is None


def test_a_doctor_success_clears_the_pause_and_a_held_pause_is_reported_without_a_login(real):
    _file(real, str(PORT))
    _creds(real, "old-pass")
    shared_vpn.note_login_failure(real, "refused")
    r = preflight.check_vpn_port_forward(real)
    assert real.st.logins == 0 and r.status == "warn" and "hourly retry" in r.hint and "Apps" in r.hint
    shared_vpn.note_login_failure(real, "banned")
    r = preflight.check_vpn_port_forward(real)
    assert real.st.logins == 0 and "banned" in r.hint and "1 h" in r.hint
    shared_vpn._fwd["tick"] += shared_vpn.BAN_PAUSE_TICKS  # the ban pause is due: the doctor may look
    r = preflight.check_vpn_port_forward(real)
    assert real.st.logins == 1 and r.status == "ok" and shared_vpn._fwd["pause"] is None


def test_a_doctor_refusal_records_the_pause_the_tick_then_honours(real):
    _file(real, str(PORT))
    _creds(real, "old-pass")
    real.st.refuse = 401
    r = preflight.check_vpn_port_forward(real)
    assert r.status == "warn" and "refused" in r.summary and "Apps" in r.hint and "two minutes" not in r.hint
    assert shared_vpn._fwd["pause"]["why"] == "refused"
    shared_vpn._forward_step(real)
    assert real.st.logins == 1  # the tick sent no second login


def test_clearing_a_pause_never_overwrites_a_newer_one(real):
    _creds(real, "pw")
    shared_vpn.note_login_failure(real, "refused")
    old = shared_vpn.current_pause()
    shared_vpn.note_login_failure(real, "banned")  # a newer pause lands meanwhile
    shared_vpn.clear_pause(old)
    assert shared_vpn._fwd["pause"]["why"] == "banned"
    shared_vpn.clear_pause(shared_vpn.current_pause())
    assert shared_vpn._fwd["pause"] is None


def test_a_qbittorrent_stopped_on_purpose_is_left_alone_for_36_ticks(real):
    _file(real, str(PORT))
    records.set_desired_state(real.db, "qbittorrent", "stopped")
    real.st.listen = 42069
    _ticks(real, 36)
    assert real.st.logins == 0 and real.st.audits == []  # no hook, no row
    real.qkey = None  # and one that is wanted but not running (yet) is not asked either
    records.set_desired_state(real.db, "qbittorrent", "running")
    _ticks(real, 4)
    assert real.st.logins == 0 and real.st.audits == []


def test_a_refusal_in_the_configure_hook_pauses_the_tick_too(fwd, monkeypatch):
    monkeypatch.setattr(shared_vpn, "_busy", lambda rt, ids: set())
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: ([], ("id", "t")))
    _file(fwd, str(PORT))
    fwd.ok, fwd.msg = False, "RuntimeError: qBittorrent login refused (HTTP 401); not retrying: set the password"
    _ticks(fwd, 1 + 6)  # the read differs (42069), configure is refused once, the rest are paused
    assert [c[1] for c in fwd.calls] == ["configure"] and fwd.reads == 1
    assert shared_vpn._fwd["pause"]["why"] == "refused" and shared_vpn._fwd["fails"] == 0 and shared_vpn._fwd["skip"] == 0
    fwd.msg = "RuntimeError: qBittorrent login banned (HTTP 403): this address is banned for a while"
    shared_vpn._fwd["tick"] += shared_vpn.REFUSED_PAUSE_TICKS
    shared_vpn._forward_step(fwd)
    assert shared_vpn._fwd["pause"]["why"] == "banned"


def test_an_unreadable_listen_port_backs_the_tick_off_without_a_pause(fwd, monkeypatch, caplog):
    monkeypatch.setattr(shared_vpn, "_busy", lambda rt, ids: set())
    monkeypatch.setattr(shared_vpn, "_stuck", lambda rt, ids: ([], ("id", "t")))
    _file(fwd, str(PORT))
    fwd.read_msg = "RuntimeError: connection reset"
    with caplog.at_level("INFO"):
        _ticks(fwd, shared_vpn.FORWARD_FAILS + shared_vpn.FORWARD_BACKOFF)
    assert fwd.reads == shared_vpn.FORWARD_FAILS and shared_vpn._fwd["pause"] is None  # then it paused, no more reads
    assert len([r for r in caplog.records if "pauses for" in r.getMessage()]) == 1


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("login", ["http401", "http403", "exit6"])
def test_the_up_command_stops_on_a_refusal_whatever_exit_code_wget_uses(tmp_path, login):
    r = _run_script(tmp_path, login=login)  # GNU wget most likely exits 8 on an HTTP error; the status line decides
    assert r.proc.returncode != 0 and r.log.count("auth/login") == 1 and "refused" in r.proc.stderr
    assert r.leftovers == []


@pytest.mark.skipif(SH is None, reason="needs a POSIX sh")
def test_the_up_command_keeps_retrying_on_a_server_error(tmp_path):
    r = _run_script(tmp_path, login="http500")
    assert r.proc.returncode != 0 and r.log.count("auth/login") == 6


def test_the_doctor_skips_a_stopped_qbittorrent(real):
    _file(real, str(PORT))
    real.qkey = None
    assert preflight.check_vpn_port_forward(real) is None
    assert real.st.logins == 0
