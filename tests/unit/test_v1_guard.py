"""The v1 guard refuses everything but the read-only verbs when v1's interpreter runs the redesign."""

from __future__ import annotations

import sys

import pytest

from stackhull import cli as cli_pkg
from stackhull.cli import commands

V1 = object()


@pytest.fixture
def v1(monkeypatch):
    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    monkeypatch.setattr(commands._common, "detect_v1", lambda *a, **k: V1)
    monkeypatch.setattr(commands._common, "make_docker", lambda: object())
    monkeypatch.setattr(commands._common, "make_host_env", lambda: object())
    monkeypatch.setattr(commands._common, "ReadOnlyDocker", lambda d: d)
    monkeypatch.setattr(commands._common, "retired_v1", lambda *a, **k: None)


@pytest.mark.parametrize("argv", [["list"], ["setup"], ["install", "sonarr"], ["uninstall", "--yes"]])
def test_blocked_verbs_exit_nonzero_with_the_recovery_hint(v1, capsys, argv):
    assert cli_pkg.main(argv) == 1
    assert "Reinstall v1" in capsys.readouterr().err


def test_migrate_apply_is_blocked(v1):
    assert commands.v1_guard(["migrate", "--apply"]) == 1


@pytest.mark.parametrize("argv", [["--version"], ["doctor"], ["migrate", "--dry-run"]])
def test_allowed_verbs_pass_the_guard(v1, argv):
    assert commands.v1_guard(argv) is None


def test_no_v1_runs_everything(monkeypatch):
    monkeypatch.setattr(commands._common, "detect_v1", lambda *a, **k: None)
    monkeypatch.setattr(commands._common, "make_docker", lambda: object())
    monkeypatch.setattr(commands._common, "make_host_env", lambda: object())
    monkeypatch.setattr(commands._common, "ReadOnlyDocker", lambda d: d)
    assert commands.v1_guard(["list"]) is None


def test_under_the_redesign_install_every_verb_runs(v1, tmp_path, monkeypatch):
    prefix = tmp_path / "opt/stackhull/venv-1.0.0"
    prefix.mkdir(parents=True)
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path))
    monkeypatch.setattr(sys, "prefix", str(prefix))
    assert commands.v1_guard(["list"]) is None


def test_outside_opt_with_the_root_set_still_guards(v1, tmp_path, monkeypatch):
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path))
    assert commands.v1_guard(["list"]) == 1


def test_a_retired_v1_runs_everything(v1, monkeypatch):
    monkeypatch.setattr(commands._common, "retired_v1", lambda *a, **k: object())
    assert commands.v1_guard(["list"]) is None
