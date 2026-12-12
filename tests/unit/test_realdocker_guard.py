"""The real-Docker suite's guard skips cleanly when ``DOCKER_REAL`` is not set.

The suite itself lives in ``tests/realdocker/`` and needs a daemon; the normal gate must keep collecting it but
never run it. This test loads the guard by path (it must stay importable without pytest or the package) and
checks the env switch is what decides.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parents[1] / "realdocker" / "_guard.py"


def _guard():
    spec = importlib.util.spec_from_file_location("hullrd_guard_under_test", GUARD)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_guard_skips_without_docker_real(monkeypatch):
    monkeypatch.delenv("DOCKER_REAL", raising=False)
    why = _guard().skip_reason()
    assert why is not None and "DOCKER_REAL" in why


def test_guard_reports_a_reason_rather_than_raising_on_any_host(monkeypatch):
    # With the switch on, a host without a daemon (or not on Linux) still gets a reason, never an exception.
    monkeypatch.setenv("DOCKER_REAL", "1")
    why = _guard().skip_reason()
    assert why is None or isinstance(why, str)


@pytest.mark.parametrize("host", ["tcp://192.0.2.10:2376", "unix:///run/user/1000/docker.sock", ""])
def test_guard_refuses_any_daemon_but_the_local_default(monkeypatch, host):
    # The lab sweeps every hullrd- object, so only the local default daemon is ever a target.
    monkeypatch.setenv("DOCKER_REAL", "1")
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.setenv("DOCKER_HOST", host)
    why = _guard().skip_reason()
    assert why is not None and "DOCKER_HOST" in why


def test_guard_refuses_to_run_under_xdist(monkeypatch):
    # One worker's straggler sweep would remove another worker's lab mid-test.
    monkeypatch.setenv("DOCKER_REAL", "1")
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw1")
    why = _guard().skip_reason()
    assert why is not None and "serially" in why
