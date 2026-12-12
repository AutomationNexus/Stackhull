"""Parser, exit codes, runtime wiring, output hygiene, Ctrl-C."""

from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

import pytest
from _cli_helpers import CliHost

from stackhull import __version__
from stackhull import cli as cli_pkg
from stackhull.cli import commands, output
from stackhull.core import jobs, redaction
from stackhull.core.runtime import (
    BootstrapConfig,
    BootstrapError,
    Runtime,
    load_bootstrap_config,
    open_runtime,
)
from stackhull.docker.controller import DockerUnavailable

KINDS = {
    "app.install", "app.remove", "app.redeploy", "app.restart", "app.start", "app.stop",
    "storage.ownership",
}  # fmt: skip


def test_version_and_usage_errors(capsys):
    assert cli_pkg.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == __version__
    assert cli_pkg.main([]) == 2
    assert cli_pkg.main(["bogus"]) == 2
    assert cli_pkg.main(["install"]) == 2
    assert cli_pkg.main(["logs", "x", "--tail", "5001"]) == 2
    assert cli_pkg.main(["doctor", "--fix", "other"]) == 2


def test_help_needs_no_root(monkeypatch, capsys):
    monkeypatch.setattr(commands._common, "is_root", lambda: False)
    assert cli_pkg.main(["--help"]) == 0
    assert cli_pkg.main(["setup", "--help"]) == 0
    capsys.readouterr()


def test_non_root_is_refused_before_the_runtime_opens(monkeypatch, capsys):
    monkeypatch.setattr(commands._common, "is_root", lambda: False)
    called = []
    assert cli_pkg.main(["settings", "show"], runtime_factory=lambda: called.append(1)) == 1
    assert called == []
    assert "Run as root (sudo)." in capsys.readouterr().err


def test_docker_unavailable_has_no_traceback(monkeypatch, capsys):
    monkeypatch.setattr(commands._common, "is_root", lambda: True)

    def factory():
        raise DockerUnavailable("sdk text must not appear")

    assert cli_pkg.main(["settings", "show"], runtime_factory=factory) == 1
    err = capsys.readouterr().err
    assert err.strip() == "Docker is not reachable; is the docker service running?"


def test_unexpected_error_shows_only_the_type(monkeypatch, capsys):
    monkeypatch.setattr(commands._common, "is_root", lambda: True)

    def factory():
        raise RuntimeError("hunter2 detail")

    assert cli_pkg.main(["settings", "show"], runtime_factory=factory) == 1
    err = capsys.readouterr().err
    assert "internal error: RuntimeError" in err and "hunter2" not in err
    assert "Traceback" not in err


def test_bootstrap_error_is_exit_1(monkeypatch, capsys):
    monkeypatch.setattr(commands._common, "is_root", lambda: True)

    def factory():
        raise BootstrapError("cannot read /etc/x.toml: TOMLDecodeError")

    assert cli_pkg.main(["settings", "show"], runtime_factory=factory) == 1
    assert "/etc/x.toml" in capsys.readouterr().err


@pytest.mark.linux
def test_main_restores_the_umask(monkeypatch):
    monkeypatch.setattr(commands._common, "is_root", lambda: False)
    before = os.umask(0o022)
    try:
        cli_pkg.main(["list"])
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(before)


def test_bootstrap_defaults_and_values(tmp_path):
    cfg = load_bootstrap_config(tmp_path / "missing.toml", {})
    assert cfg.port == 8800 and cfg.raw == {}
    f = tmp_path / "cs.toml"
    f.write_text(f'port = 9001\nstate_dir = "{tmp_path.as_posix()}/st"\nextra = 1\n')
    cfg = load_bootstrap_config(f, {})
    assert cfg.port == 9001 and cfg.raw["extra"] == 1 and cfg.state_dir.name == "st"


@pytest.mark.parametrize("text", ["port = [", 'port = "x"', "port = 0", "port = 70000", "port = true"])
def test_bootstrap_rejects_bad_files(tmp_path, text):
    f = tmp_path / "cs.toml"
    f.write_text(text)
    with pytest.raises(BootstrapError, match="cs.toml"):
        load_bootstrap_config(f, {})


def test_open_runtime_wires_everything(cli):
    rt = cli.build(apps={"alpha": {}})
    assert isinstance(rt, Runtime)
    for name in ("db", "paths", "settings", "secrets", "docker", "registry", "images",
                 "check_context"):  # fmt: skip
        assert getattr(rt, name) is not None
    assert KINDS <= set(jobs._KINDS)
    assert rt.check_context.listen_port == 8800
    rt.store.update("edge", {"domain": "example.org"}, actor="operator")
    assert rt.settings.edge.domain == "example.org"  # stays current
    assert rt.check_context.settings.edge.domain == "example.org"


def test_open_runtime_registers_providers_and_sweeps(cli, monkeypatch):
    from stackhull.lifecycle import records

    seen = []
    monkeypatch.setattr(records, "register_providers", lambda db, reg: seen.append(reg))
    swept = []
    monkeypatch.setattr(jobs.JobRunner, "sweep", lambda self: swept.append(1) or [])
    rt = cli.build(apps={"alpha": {}})
    assert seen == [rt.registry] and swept == [1]


def test_default_registry_is_the_bundled_one(state_dir):
    rt = open_runtime(
        bootstrap=BootstrapConfig(state_dir=state_dir.root), docker=object(), images=object(),
        host=CliHost(),
    )  # fmt: skip
    try:
        assert rt.paths.root == state_dir.root and len(rt.registry.all()) > 0
    finally:
        rt.db.close()


def test_output_is_redacted_and_ascii(capsys):
    redaction.register_secret_value("s3cretvalue-12345")
    output.say("token s3cretvalue-12345 café")
    output.warn("again s3cretvalue-12345")
    io = capsys.readouterr()
    assert "s3cretvalue" not in io.out + io.err
    assert io.out.isascii() and "caf?" in io.out


def test_job_output_format_and_redaction(cli, monkeypatch, capsys):
    from stackhull.lifecycle import install

    rt = cli.build(apps={"alpha": {}})
    redaction.register_secret_value("topsecret-value-99")

    def fake(ctx, app, **kw):
        ctx.log("step one")
        ctx.log("leaked topsecret-value-99")

    monkeypatch.setattr(install, "install_app", fake)
    assert cli.run("install", "alpha") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "job 1: app.install alpha"
    assert lines[1] == "step one"  # no timestamp prefix
    assert "topsecret" not in "\n".join(lines)
    assert lines[-2].endswith("succeeded") and lines[-1].startswith("log: ")
    assert rt.runner.get(1).status == "succeeded"


def _fake_runtime(release):
    """A runtime whose job blocks until ``release`` is set; ``cancel`` sets it."""
    cancelled = []

    class Runner:
        def run_inline(self, kind, params, *, app_id, actor, on_event):
            on_event(jobs.JobEvent(7, "log", {"line": "working", "offset": 1}))
            release.wait(5)
            return SimpleNamespace(id=7, status="cancelled", error=None)

        def cancel(self, job_id):
            cancelled.append(job_id)
            release.set()
            return True

        def log_path(self, job_id):
            return f"/x/{job_id}.log"

    return SimpleNamespace(runner=Runner()), cancelled


def _interrupting_thread(monkeypatch, times):
    real = threading.Thread

    class T(real):
        left = times

        def join(self, timeout=None):
            if T.left:
                T.left -= 1
                time.sleep(0.1)  # let the job emit its first event
                raise KeyboardInterrupt
            super().join(timeout)

    monkeypatch.setattr(commands._common.threading, "Thread", T)


def test_ctrl_c_cancels_the_job_and_exits_1(monkeypatch, capsys):
    release = threading.Event()
    rt, cancelled = _fake_runtime(release)
    _interrupting_thread(monkeypatch, 1)
    assert commands.run_job(rt, "app.install", {"app": "a"}, "a") == 1
    io = capsys.readouterr()
    assert cancelled == [7] and "job 7 cancelled" in io.out and "working" in io.out
    assert "cancelling" in io.err


def test_second_ctrl_c_leaves_at_once(monkeypatch, capsys):
    release = threading.Event()
    rt, _ = _fake_runtime(threading.Event())
    cancelled = []
    rt.runner.cancel = lambda job_id: cancelled.append(job_id) or True  # never releases the job
    _interrupting_thread(monkeypatch, 5)
    try:
        assert commands.run_job(rt, "app.install", {"app": "a"}, "a") == 1
    finally:
        release.set()
    assert cancelled == [7] and "interrupted" in capsys.readouterr().err
    assert rt.abandoned is True


def test_main_closes_the_runtime_after_every_verb(cli):
    cli.build()
    assert cli.run("settings", "show") == 0
    assert cli.run("logs", "nope") == 2  # a usage failure closes it as well
    assert cli.closed == 2


def test_main_does_not_close_a_runtime_with_a_running_job_thread(cli, monkeypatch):
    cli.build()
    monkeypatch.setitem(commands.HANDLERS, "settings", lambda rt, a: setattr(rt, "abandoned", True) or 1)
    assert cli.run("settings", "show") == 1
    assert cli.closed == 0


def test_main_closes_even_when_the_handler_crashes(cli, monkeypatch, capsys):
    cli.build()

    def boom(rt, a):
        raise RuntimeError("x")

    monkeypatch.setitem(commands.HANDLERS, "settings", boom)
    assert cli.run("settings", "show") == 1
    assert cli.closed == 1
