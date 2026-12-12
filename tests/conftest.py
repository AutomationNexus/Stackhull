"""Shared pytest configuration."""

import os
import sys

import pytest

from stackhull.core import redaction
from stackhull.core.paths import ensure_state_tree


def pytest_configure(config):
    """Register the ``linux``, ``docker`` and ``docker_heavy`` markers."""
    config.addinivalue_line("markers", "linux: needs a real Linux host (skipped elsewhere)")
    config.addinivalue_line(
        "markers", "docker: needs a real Docker daemon (CS_TEST_DOCKER=1 and a reachable daemon)"
    )
    config.addinivalue_line(
        "markers",
        "docker_heavy: needs root, iptables or long image pulls (CS_TEST_DOCKER_HEAVY=1); "
        "CI runs only the light integration tests",
    )


def _docker_skip_reason():
    """Why ``docker``-marked tests must be skipped, or ``None`` if they may run."""
    if os.environ.get("CS_TEST_DOCKER") != "1":
        return "docker tests need CS_TEST_DOCKER=1 (CS_TEST_DOCKER is not set)"
    from stackhull.docker.controller import Docker

    if not Docker(timeout=3).ping():
        return "CS_TEST_DOCKER=1 but no Docker daemon answered a ping within 3s"
    return None


def pytest_collection_modifyitems(config, items):
    """Skip ``linux``-marked tests off Linux and ``docker``-marked tests without a daemon."""
    if not sys.platform.startswith("linux"):
        skip = pytest.mark.skip(reason="requires Linux")
        for item in items:
            if item.get_closest_marker("linux") is not None:
                item.add_marker(skip)
    docker_items = [i for i in items if i.get_closest_marker("docker") is not None]
    if docker_items:
        reason = _docker_skip_reason()
        if reason:
            for item in docker_items:
                item.add_marker(pytest.mark.skip(reason=reason))
    heavy_items = [i for i in items if i.get_closest_marker("docker_heavy") is not None]
    if heavy_items and os.environ.get("CS_TEST_DOCKER_HEAVY") != "1":
        skip = pytest.mark.skip(
            reason="heavy docker test: set CS_TEST_DOCKER_HEAVY=1 to run it "
            "(root, iptables or long image pulls; CI's integration job runs the light set only)"
        )
        for item in heavy_items:
            item.add_marker(skip)


@pytest.fixture(scope="session", autouse=True)
def memo_manifest_parse():
    """``Registry.load()`` parses each ``app.yml`` text at most once per test session (per xdist worker).

    The cache lives in this process's memory only (never on disk, never across runs) and is keyed on the
    exact file text and source name, so an app added or edited on disk is parsed afresh. Every load still
    reads the files, runs every cross-check and builds a new ``Registry``; only the YAML parse and model
    validation of an unchanged text are reused, and a manifest is a frozen model. A text that fails to
    parse is never cached: it raises again on every load.
    """
    from stackhull.apps import registry

    real = registry.parse_manifest
    cache: dict[tuple[str, str], object] = {}

    def parse(text, source="<string>"):
        key = (text, source)
        if key not in cache:
            cache[key] = real(text, source)
        return cache[key]

    mp = pytest.MonkeyPatch()
    mp.setattr(registry, "parse_manifest", parse)
    yield cache
    mp.undo()


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    """A fresh state tree under ``tmp_path`` (``CS_STATE_DIR``), redaction registry reset."""
    root = tmp_path / "state"
    monkeypatch.setenv("CS_STATE_DIR", str(root))
    redaction.reset()
    yield ensure_state_tree()
    redaction.reset()


@pytest.fixture(autouse=True)
def no_probe_network(monkeypatch):
    """The dry-run's app probes never reach a real network in tests; tests inject a fake transport."""
    from stackhull.migrate import v1_probes

    def refuse(url, headers, timeout):
        raise v1_probes.ProbeError("no network in tests")

    monkeypatch.setattr(v1_probes, "urllib_get", refuse)


@pytest.fixture(autouse=True)
def no_restore_settle(monkeypatch):
    """A restored v1 container's settle window is 0 s in tests; ``test_migrate_restore_settle`` sets its own (WP-118)."""
    from stackhull.migrate import cutover

    monkeypatch.setattr(cutover, "RESTORE_SETTLE", 0.0)


@pytest.fixture(autouse=True)
def fake_config_wait(monkeypatch):
    """The bounded wait for an app's first-boot config file runs on a fake clock: no test really sleeps (WP-38a)."""
    from stackhull.links import formats

    now = [0.0]

    def sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(formats, "_clock", lambda: now[0])
    monkeypatch.setattr(formats, "_sleep", sleep)
    return now


@pytest.fixture(autouse=True)
def fake_probe_retry(monkeypatch, fake_config_wait):
    """The reconciler's bounded probe retry shares the fake clock: a down provider costs no real time (WP-38b)."""
    from stackhull.links import reconcile

    monkeypatch.setattr(reconcile, "_clock", lambda: fake_config_wait[0])
    monkeypatch.setattr(reconcile, "_sleep", lambda seconds: fake_config_wait.__setitem__(0, fake_config_wait[0] + seconds))


@pytest.fixture(autouse=True)
def fake_pull_sleep(monkeypatch):
    """The install pull's retry backoff never really sleeps; the delays it asked for are recorded (WP-38b)."""
    from stackhull.lifecycle import redeploy

    delays: list[float] = []
    monkeypatch.setattr(redeploy, "_sleep", delays.append)
    return delays


@pytest.fixture(autouse=True)
def no_v1_on_this_host(monkeypatch):
    """The v1 guard asks ``detect_v1`` on every run outside /opt; tests see a host without v1 (WP-39a)."""
    from stackhull.cli import commands

    monkeypatch.setattr(commands._common, "detect_v1", lambda *a, **k: None)


@pytest.fixture(autouse=True)
def no_raw_capture(monkeypatch):
    """The forward check's arrival probe never opens a packet socket or sends a raw packet in tests (WP-211).

    A test that wants the real functions keeps a reference taken at import time (``REAL = arrival.open_capture``).
    """
    from stackhull.net import arrival

    monkeypatch.setattr(arrival, "open_capture", lambda *a, **k: None)
    monkeypatch.setattr(arrival, "send_frame", lambda *a, **k: False)
    monkeypatch.setattr(arrival, "send_ip", lambda *a, **k: arrival.ERROR)


@pytest.fixture(autouse=True)
def isolate_logging(request, monkeypatch):
    """``cli.main()`` and ``serve()`` call ``configure_logging()``; keep that out of the suite's global logging.

    ``dictConfig`` would strip pytest's caplog/report handlers and bind a handler to the current stderr. The
    call is a no-op everywhere it is imported by name, except in ``test_logsetup.py`` (which tests the real
    one and imports it itself). Root handlers and level, the uvicorn loggers and ``lastResort`` are restored.
    """
    import logging

    from stackhull.core import logsetup

    names = ("", "uvicorn", "uvicorn.error", "uvicorn.access", "urllib3")
    saved = {n: (list(lg.handlers), lg.level, lg.propagate) for n in names for lg in [logging.getLogger(n)]}
    last_resort, raise_exc = logging.lastResort, logging.raiseExceptions
    # one test's rate-limit window or "warned once" flag must not hide another test's line (WP-312b A3)
    logsetup.reset_limits()
    monkeypatch.setattr(logsetup, "_warned_level", False)
    # Note (WP-312 N4): a real ``configure_logging()`` (``test_logsetup.py`` only) runs ``dictConfig``, which
    # closes every handler on the root logger, including pytest's ``--log-file`` handler.
    if request.module.__name__.rsplit(".", 1)[-1] != "test_logsetup":
        noop = lambda **_kw: None  # noqa: E731
        monkeypatch.setattr(logsetup, "configure_logging", noop)
        monkeypatch.setattr("stackhull.cli.configure_logging", noop)
    yield
    for n, (handlers, lvl, prop) in saved.items():
        lg = logging.getLogger(n)
        lg.handlers[:] = handlers
        lg.setLevel(lvl)
        lg.propagate = prop
    logging.lastResort, logging.raiseExceptions = last_resort, raise_exc
    logsetup.reset_limits()
