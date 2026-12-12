"""Install, remove and restart through ``cs`` with the real job runner."""

from __future__ import annotations

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import serve

from stackhull.cli import commands
from stackhull.core.checks import CheckResult
from stackhull.lifecycle import install, records, redeploy


@pytest.fixture
def world(cli, monkeypatch):
    srv, port = serve()
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    checks = []
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: checks)
    rt = cli.build(apps={"base": {"port": port}, "web": {"port": port, "requires": ["base"]}})
    configure(rt)
    cli.checks = checks
    yield cli
    srv.shutdown()


def installed(rt):
    return set(records.installed_apps(rt.db))


def test_install_streams_the_job_and_exits_0(world, capsys):
    assert world.run("install", "base") == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("job 1: app.install base")
    assert any("health gate passed" in line for line in out)
    assert out[-2] == "job 1 succeeded" and out[-1].startswith("log: ")
    assert installed(world.rt) == {"base"}


def test_install_with_requires_missing_fails_without_yes(world, capsys):
    assert world.run("install", "web") == 1
    err = capsys.readouterr().err  # the API refuses with 409 before any job exists
    assert "web requires: base" in err
    assert world.rt.runner.list() == [] and installed(world.rt) == set()


def test_yes_installs_the_requires_too(world, capsys):
    assert world.run("install", "web", "--yes") == 0
    assert installed(world.rt) == {"base", "web"}
    assert "installing required app base" in capsys.readouterr().out


@pytest.mark.parametrize(("answer", "code", "apps"), [("y", 0, {"base", "web"}), ("n", 2, set())])
def test_interactive_prompt_for_requires(world, monkeypatch, capsys, answer, code, apps):
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or answer)
    assert world.run("install", "web") == code
    assert "web requires: base. Install them too? [y/N]" in capsys.readouterr().out
    assert installed(world.rt) == apps


def test_failed_preflight_is_exit_1_with_the_reason(world, capsys):
    world.checks.append(CheckResult("storage.roots", "fail", "roots are not writable"))
    assert world.run("install", "base") == 1
    out = capsys.readouterr().out
    assert "preflight failed: roots are not writable" in out and "job 1 failed" in out


def test_unknown_app_is_a_usage_error(world, capsys):
    for verb in ("install", "remove", "restart"):
        assert world.run(verb, "nope") == 2
    assert "unknown app 'nope'" in capsys.readouterr().err
    assert world.rt.runner.list() == []  # no job row for a usage error


def test_remove_and_restart(world, capsys):
    assert world.run("install", "base") == 0
    assert world.run("restart", "base") == 0
    assert world.run("remove", "base", "--yes") == 0
    out = capsys.readouterr().out
    assert "app.restart base" in out and "app.remove base" in out
    assert installed(world.rt) == set()


def test_remove_is_blocked_by_a_dependent(world, capsys):
    assert world.run("install", "web", "--yes") == 0
    capsys.readouterr()
    assert world.run("remove", "base") == 1
    assert "required by: web" in capsys.readouterr().err
    assert installed(world.rt) == {"base", "web"}


def test_second_remove_still_exits_0(world):
    assert world.run("install", "base") == 0
    assert world.run("remove", "base", "--yes") == 0
    assert world.run("remove", "base", "--yes") == 0


def test_restart_with_a_frozen_container_fails(world, capsys):
    assert world.run("install", "base") == 0
    world.rt.docker.freeze_restart("cs-base")
    capsys.readouterr()
    assert world.run("restart", "base") == 1


def test_restart_of_a_missing_app_fails_the_job(world, capsys):
    assert world.run("restart", "base") == 1
    assert "base is not installed" in capsys.readouterr().out
