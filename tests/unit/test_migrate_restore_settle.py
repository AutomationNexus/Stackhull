"""A restored v1 container passes the restore probe only after a settle window (WP-118 scope 7c)."""

from types import SimpleNamespace

import pytest

from stackhull.migrate import cutover


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _info(running=True, restarting=False, count=0, started="t0", health=None):
    state = {"Running": running, "Restarting": restarting, "StartedAt": started}
    if health is not None:
        state["Health"] = {"Status": health}
    return {"RestartCount": count, "State": state}


def _env(seq):
    """An env whose docker answers ``seq`` in turn, then repeats the last answer."""
    calls = []

    def inspect(name):
        calls.append(name)
        return seq[min(len(calls) - 1, len(seq) - 1)]

    return SimpleNamespace(rt=SimpleNamespace(docker=SimpleNamespace(inspect_container=inspect))), calls


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(cutover, "time", c)
    monkeypatch.setattr(cutover, "RESTORE_SETTLE", 10.0)
    return c


def test_a_container_that_stays_up_through_the_window_passes(clock):
    env, calls = _env([_info()])
    assert cutover._probe(env, "crossseed") is True
    assert clock.now >= 10.0 and len(calls) > 2


@pytest.mark.parametrize("later", [
    _info(count=1, started="t1"),  # the restart policy brought it back between two polls
    _info(started="t1"),  # restarted without a counted restart (docker start)
    _info(restarting=True),
    _info(running=False),
    _info(health="unhealthy"),
])  # fmt: skip
def test_a_crash_looping_container_fails_the_probe(clock, later):
    env, _ = _env([_info(), _info(), later])
    assert cutover._probe(env, "crossseed") is False


def test_a_restarting_container_never_counts_as_running(clock):
    env, _ = _env([_info(restarting=True)])
    assert cutover._probe(env, "crossseed") is False


def test_a_starting_healthcheck_is_waited_out_then_settles(clock):
    env, _ = _env([_info(health="starting"), _info(health="healthy")])
    assert cutover._probe(env, "crossseed") is True


def test_without_a_settle_window_a_running_container_passes_at_once(clock, monkeypatch):
    monkeypatch.setattr(cutover, "RESTORE_SETTLE", 0.0)
    env, calls = _env([_info()])
    assert cutover._probe(env, "crossseed") is True
    assert calls == ["crossseed"]
