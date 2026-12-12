"""The unit's ``ExecStart``: pointed at the current entry point once at ``serve`` start, and ``install.unit_exec``."""

from __future__ import annotations

import os
import subprocess
from types import SimpleNamespace

import pytest

import stackhull.api.listeners as listeners
import stackhull.cli as cli
from stackhull.core import unit, unit_exec_check
from stackhull.core.checks import CheckContext
from stackhull.core.systemd import Systemd, SystemdError

OLD = "/opt/stackhull/current/bin/cs"
NEW = "/opt/stackhull/current/bin/stackhull"


class Recorder:
    """A systemd that records every call; only ``daemon_reload`` is expected.

    ``show`` answers from ``loaded`` (what systemd has loaded); ``None`` stands for a host where systemd cannot be
    asked. It is a read, so it is not recorded.
    """

    calls: list[str] = []
    loaded: dict[str, str] | None = None

    def __init__(self, *a, **k) -> None:
        pass

    def daemon_reload(self) -> None:
        Recorder.calls.append("daemon-reload")

    def show(self, unit_name, *props):
        if Recorder.loaded is None:
            raise SystemdError("systemctl show failed (1): no systemd")
        return dict(Recorder.loaded)

    def __getattr__(self, name):
        def record(*a, **k):
            Recorder.calls.append(name)

        return record


@pytest.fixture
def host(tmp_path, monkeypatch):
    """An /opt/stackhull install root holding the unit an earlier install wrote."""
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path))
    monkeypatch.setattr(unit_exec_check, "is_opt_install", lambda: True)
    Recorder.calls = []
    Recorder.loaded = None
    monkeypatch.setattr(unit, "Systemd", Recorder)
    path = tmp_path / "etc/systemd/system/stackhull.service"
    path.parent.mkdir(parents=True)
    path.write_bytes(unit.render_unit(OLD).encode())
    return SimpleNamespace(root=tmp_path, unit=path)


def started(monkeypatch):
    runs = []
    monkeypatch.setattr(listeners, "serve", lambda port: runs.append(port) or 0)
    monkeypatch.setattr(cli, "raise_fd_limit", lambda: None)
    return lambda: cli._serve(SimpleNamespace(port=8800))


def ctx():
    return CheckContext(None, None, None, 8800, None)


def test_exec_path_follows_the_install_target():
    assert unit.EXEC_PATH == NEW
    assert f"ExecStart={NEW} serve\n" in unit.render_unit()


def test_unit_exec_is_rewritten_once_at_start(host, monkeypatch):
    serve = started(monkeypatch)
    assert serve() == 0
    assert host.unit.read_bytes().decode() == unit.render_unit()  # only the executable changed
    assert Recorder.calls == ["daemon-reload"]
    before = host.unit.stat().st_mtime_ns
    assert serve() == 0
    assert Recorder.calls == ["daemon-reload"] and host.unit.stat().st_mtime_ns == before  # nothing the second time


def test_unit_rewrite_keeps_a_custom_config(host):
    text = unit.render_unit(OLD).replace(f"ExecStart={OLD} serve", f"ExecStart=-{OLD} serve --port 8810 --config /etc/x")
    text = text.replace("RestartSec=5", "RestartSec=9\nEnvironment=LANG=C.UTF-8")
    host.unit.write_bytes(text.encode())
    assert unit.ensure_unit_exec(host.unit)
    assert host.unit.read_bytes().decode() == text.replace(f"-{OLD} ", f"-{NEW} ")
    assert unit.unit_exec(host.unit) == ("ok", NEW)


@pytest.mark.parametrize("exec_start", [
    "/usr/local/bin/cs serve",                  # outside current/bin/
    "/opt/stackhull/venv-1.0.2/bin/cs serve",   # a pinned venv
    "/opt/stackhull/current/bin/python -m stackhull serve",  # another file in current/bin/
    "/usr/bin/env cs serve",
])  # fmt: skip
def test_a_custom_exec_start_is_left_alone(host, exec_start):
    text = unit.render_unit(OLD).replace(f"{OLD} serve", exec_start)
    host.unit.write_bytes(text.encode())
    assert unit.unit_exec(host.unit)[0] == "custom"
    assert not unit.ensure_unit_exec(host.unit)
    assert host.unit.read_bytes().decode() == text and Recorder.calls == []


def test_two_exec_start_lines_are_left_alone(host):
    text = unit.render_unit(OLD).replace(f"ExecStart={OLD} serve", f"ExecStart=\nExecStart={OLD} serve")
    host.unit.write_bytes(text.encode())
    assert unit.unit_exec(host.unit) == ("custom", None)
    assert not unit.ensure_unit_exec(host.unit) and host.unit.read_bytes().decode() == text


def test_the_unit_rewrite_never_restarts_anything(host, monkeypatch):
    started(monkeypatch)()
    assert Recorder.calls == ["daemon-reload"]  # no stop, start, restart or enable


def test_no_unit_and_a_dev_install_change_nothing(host, monkeypatch):
    host.unit.unlink()
    assert unit.unit_exec(host.unit) == ("missing", None)
    assert not unit_exec_check.ensure_at_start() and Recorder.calls == []
    host.unit.write_bytes(unit.render_unit(OLD).encode())
    monkeypatch.setattr(unit_exec_check, "is_opt_install", lambda: False)
    assert not unit_exec_check.ensure_at_start()
    assert unit.unit_exec(host.unit)[0] == "old" and unit_exec_check.check_unit_exec(ctx()) is None


def test_a_failed_rewrite_does_not_stop_the_start(host, monkeypatch):
    def deny(*a, **k):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(unit, "atomic_write", deny)
    assert started(monkeypatch)() == 0
    assert unit.unit_exec(host.unit)[0] == "old" and Recorder.calls == []


def test_a_unit_that_is_not_utf8_is_left_alone_and_the_start_goes_on(host, monkeypatch):
    raw = unit.render_unit(OLD).replace("Stackhull manager", "Stackhull \xe9").encode("latin-1")
    host.unit.write_bytes(raw)
    assert started(monkeypatch)() == 0  # nothing escapes into serve
    assert host.unit.read_bytes() == raw and Recorder.calls == []
    assert unit.unit_exec(host.unit) == ("custom", None)


def test_a_reload_that_times_out_does_not_stop_the_start(host, monkeypatch):
    def slow(self):
        raise subprocess.TimeoutExpired(["systemctl", "daemon-reload"], 120)

    monkeypatch.setattr(Recorder, "daemon_reload", slow)
    assert started(monkeypatch)() == 0
    assert unit.unit_exec(host.unit)[0] == "ok"  # the file was written before the reload ran past its time


def test_an_unexpected_error_in_the_link_step_does_not_stop_the_start(host, monkeypatch):
    def boom():
        raise ValueError("unexpected")

    monkeypatch.setattr(unit_exec_check, "repoint_links", boom)
    assert started(monkeypatch)() == 0
    assert unit.unit_exec(host.unit)[0] == "ok" and Recorder.calls == ["daemon-reload"]


def test_the_rewrite_keeps_crlf_line_endings(host):
    raw = unit.render_unit(OLD).replace("\n", "\r\n").encode()
    host.unit.write_bytes(raw)
    assert unit.unit_exec(host.unit) == ("old", OLD)
    assert unit.ensure_unit_exec(host.unit)
    assert host.unit.read_bytes() == raw.replace(OLD.encode(), NEW.encode())
    assert unit.unit_exec(host.unit) == ("ok", NEW)


def test_a_symlinked_unit_is_left_alone(host, monkeypatch):
    real = host.unit.with_name("real.service")
    host.unit.rename(real)
    try:
        host.unit.symlink_to(real)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert unit.unit_exec(host.unit) == ("custom", OLD)
    assert started(monkeypatch)() == 0
    assert host.unit.is_symlink() and real.read_bytes().decode() == unit.render_unit(OLD) and Recorder.calls == []
    assert "symlink" in unit_exec_check.check_unit_exec(ctx()).summary


def test_doctor_reports_the_unit_exec(host):
    res = unit_exec_check.check_unit_exec(ctx())
    assert (res.id, res.status) == ("install.unit_exec", "warn") and OLD in res.summary
    assert res.hint == "cs doctor --fix install.unit_exec"
    unit.ensure_unit_exec(host.unit)
    assert unit_exec_check.check_unit_exec(ctx()).status == "ok"
    host.unit.write_bytes(unit.render_unit("/usr/local/bin/mine").encode())
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "ok" and "left alone" in res.summary
    host.unit.unlink()
    assert unit_exec_check.check_unit_exec(ctx()) is None


def shown(exe, *, reload="no", dropins="", fragment="/etc/systemd/system/stackhull.service"):
    """What ``systemctl show`` prints for the unit, parsed."""
    return {"LoadState": "loaded", "NeedDaemonReload": reload, "DropInPaths": dropins, "FragmentPath": fragment,
            "ExecStart": f"{{ path={exe} ; argv[]={exe} serve ; ignore_errors=no ; start_time=[n/a] ; "
                         "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"}  # fmt: skip


def test_a_failed_reload_is_retried_at_the_next_start(host, monkeypatch):
    def fail(self):
        raise SystemdError("systemctl daemon-reload failed (1): busy")

    serve = started(monkeypatch)
    with monkeypatch.context() as m:
        m.setattr(Recorder, "daemon_reload", fail)
        assert serve() == 0
    assert unit.unit_exec(host.unit)[0] == "ok" and Recorder.calls == []  # rewritten, never reloaded
    Recorder.loaded = shown(OLD, reload="yes")
    assert serve() == 0
    assert Recorder.calls == ["daemon-reload"]  # the next start reloads, and restarts nothing
    Recorder.loaded = shown(OLD)  # no reload flag: a drop-in names the earlier entry point, and a reload would not change it
    assert serve() == 0 and Recorder.calls == ["daemon-reload"]  # so the start reloads nothing
    Recorder.loaded = shown(NEW)
    assert serve() == 0 and Recorder.calls == ["daemon-reload"]  # loaded: nothing more to do


def test_doctor_judges_what_systemd_loaded(host):
    unit.ensure_unit_exec(host.unit)  # the file is current from here on
    Recorder.loaded = shown(OLD, reload="yes")
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "warn" and "systemd's loaded unit still starts" in res.summary and OLD in res.summary
    assert "has not reloaded" in res.summary and res.data["need_daemon_reload"] is True
    Recorder.loaded = shown(NEW)
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "ok" and res.summary == f"systemd's loaded unit starts {NEW}"
    Recorder.loaded = shown("/srv/mine", reload="no")
    assert "customised (/srv/mine)" in unit_exec_check.check_unit_exec(ctx()).summary


def test_doctor_reports_a_drop_in_that_names_the_earlier_entry_point(host):
    unit.ensure_unit_exec(host.unit)
    dropin = "/etc/systemd/system/stackhull.service.d/exec.conf"
    Recorder.loaded = shown(OLD, dropins=dropin)
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "warn" and dropin in res.summary and "edit the ExecStart= line" in res.hint


def test_doctor_reads_a_unit_outside_etc(host):
    host.unit.unlink()
    Recorder.loaded = shown(OLD, fragment="/usr/lib/systemd/system/stackhull.service")
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "warn" and "/usr/lib/systemd/system/stackhull.service" in res.summary


def test_doctor_tells_a_symlinked_unit_operator_to_edit_it(host):
    real = host.unit.with_name("real.service")
    host.unit.rename(real)
    try:
        host.unit.symlink_to(real)
    except OSError:
        pytest.skip("symlinks unavailable")
    Recorder.loaded = shown(OLD, fragment=str(host.unit))
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "warn" and "is a symlink" in res.summary and "regular unit file" in res.summary
    assert "point its ExecStart=" in res.hint


def test_doctor_falls_back_to_the_unit_file_and_says_so(host):
    Recorder.loaded = None
    res = unit_exec_check.check_unit_exec(ctx())
    assert res.status == "warn" and "judged from the unit file" in res.summary
    Recorder.loaded = {"LoadState": "not-found"}  # systemd has not loaded it yet: the file is the only source
    assert "judged from the unit file" in unit_exec_check.check_unit_exec(ctx()).summary


def test_doctor_fix_rewrites_and_reloads_without_restarting(cli, host, capsys):
    cli.build()
    assert cli.run("doctor", "--fix", "install.unit_exec") == 0
    out = capsys.readouterr().out
    assert "reloaded systemd" in out and "next service restart" in out
    assert host.unit.read_bytes().decode() == unit.render_unit() and Recorder.calls == ["daemon-reload"]
    assert cli.run("doctor", "--fix", "install.unit_exec") == 0
    assert "nothing to fix" in capsys.readouterr().out and Recorder.calls == ["daemon-reload"]


def test_doctor_fix_reloads_a_current_file_systemd_has_not_loaded(cli, host, capsys):
    unit.ensure_unit_exec(host.unit)
    Recorder.calls = []
    Recorder.loaded = shown(OLD, reload="yes")
    cli.build()
    real = Recorder.daemon_reload

    def reload(self):
        real(self)
        Recorder.loaded = shown(NEW)

    Recorder.daemon_reload = reload
    try:
        assert cli.run("doctor", "--fix", "install.unit_exec") == 0
    finally:
        Recorder.daemon_reload = real
    assert Recorder.calls == ["daemon-reload"] and "reloaded systemd, which had not loaded" in capsys.readouterr().out


def test_doctor_fix_unit_exec_needs_root(host):
    with pytest.raises(PermissionError):
        unit_exec_check.fix_unit_exec(euid=1000)
    assert unit.unit_exec(host.unit)[0] == "old" and Recorder.calls == []


def test_systemd_show_parses_properties():
    out = "LoadState=loaded\nExecStart={ path=/a ; argv[]=/a x }\nExecStart={ path=/b ; argv[]=/b }\nDropInPaths=\n"
    argvs = []

    def run(argv):
        argvs.append(argv)
        return subprocess.CompletedProcess(argv, 0, out, "")

    got = Systemd(run).show("stackhull.service", "LoadState", "ExecStart", "DropInPaths")
    assert argvs == [["/usr/bin/systemctl", "show", "stackhull.service", "-p", "LoadState", "-p", "ExecStart",
                      "-p", "DropInPaths"]]  # fmt: skip
    assert got["LoadState"] == "loaded" and got["DropInPaths"] == ""
    assert unit.shown_execs(got["ExecStart"]) == ["/a", "/b"]
    with pytest.raises(ValueError):
        Systemd(run).show("stackhull.service", "Exec;Start")


def test_the_start_also_repoints_the_command_links(host, monkeypatch):
    bin_dir = host.root / "usr/local/bin"
    bin_dir.mkdir(parents=True)
    try:
        (bin_dir / "cs").symlink_to(OLD)
    except OSError:
        pytest.skip("symlinks unavailable")
    (bin_dir / "stackhull").symlink_to("/somewhere/else")
    started(monkeypatch)()
    assert os.readlink(bin_dir / "cs") == NEW and os.readlink(bin_dir / "stackhull") == "/somewhere/else"
    assert Recorder.calls == ["daemon-reload"]


def _dropin(host, name, text):
    d = host.unit.with_name(host.unit.name + ".d")
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text)


def test_doctor_lists_variables_a_drop_in_sets(host):
    _dropin(host, "state.conf", '[Service]\nEnvironment="CS_STATE_DIR=/srv/state" OTHER=1\n')
    _dropin(host, "log.conf", "[Service]\nEnvironment=CS_LOG_LEVEL=debug\nEnvironment=HULL_STATE_DIR=/srv/s\n")
    res = unit_exec_check.check_legacy_env(ctx())
    assert res.status == "ok"
    assert res.data["variables"] == {"CS_LOG_LEVEL": ["log.conf"], "CS_STATE_DIR": ["state.conf"],
                                     "HULL_STATE_DIR": ["log.conf"]}  # fmt: skip


def test_doctor_reads_the_environment_systemd_loaded(host):
    env_file = host.root / "stackhull.env"
    env_file.write_text("# comment\nexport CS_LOG_LEVEL=debug\nSECRET_TOKEN=x\n")
    _dropin(host, "state.conf", "[Service]\nEnvironment=OTHER=1\n")  # not what systemd loaded: ignored
    Recorder.loaded = {"LoadState": "loaded", "Environment": '"HULL_STATE_DIR=/srv/s" OTHER=1',
                       "EnvironmentFiles": f"{env_file} (ignore_errors=no)\n/missing.env (ignore_errors=yes)"}
    res = unit_exec_check.check_legacy_env(ctx())
    assert res.data["variables"] == {"CS_LOG_LEVEL": [str(env_file)], "HULL_STATE_DIR": ["Environment="]}
    assert "x" not in str(res.data) and "SECRET_TOKEN" not in res.summary


def test_no_drop_in_variables_means_no_report(host):
    _dropin(host, "limits.conf", "[Service]\nLimitNOFILE=65536\nEnvironment=OTHER=1\n")
    assert unit_exec_check.check_legacy_env(ctx()) is None
