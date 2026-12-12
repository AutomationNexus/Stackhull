"""The unattended daemon watch: the scheduled check raises the notification with no panel open."""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from stackhull import notify
from stackhull.core.scheduler import Interval
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import docker_watch


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    docker_watch.reset()
    yield
    docker_watch.reset()


def recorder(monkeypatch):
    seen: list[tuple[str, dict]] = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: seen.append((event, dict(data)))])
    return seen


def test_the_scheduled_check_alone_raises_the_notification(life, monkeypatch):
    """No attention build and no API request: the tick is the whole path, as on an unopened panel."""
    seen = recorder(monkeypatch)
    rt = life.build(a={"port": 1})
    rt.docker.fail_next("list_containers", DockerUnavailable("The Docker daemon is not reachable."))

    docker_watch.tick(rt)

    assert [event for event, _ in seen] == ["docker_unreachable"]
    assert seen[0][1] == {"state": "unreachable", "episode": 1}
    assert docker_watch.down() and docker_watch.severity() == "warning"


def test_a_loss_that_outlasts_three_checks_turns_critical_and_notifies_once(life, monkeypatch):
    seen = recorder(monkeypatch)
    clock = [500.0]
    monkeypatch.setattr(docker_watch, "_clock", lambda: clock[0])
    rt = life.build(a={"port": 1})
    for _ in range(3):  # three checks, a minute apart: the loss is two minutes old
        rt.docker.fail_next("list_containers", DockerUnavailable("The Docker daemon is not reachable."))
        docker_watch.tick(rt)
        clock[0] += docker_watch.EVERY_S
    assert docker_watch.severity() == "critical"  # three minutes since the episode opened
    assert len(seen) == 1  # the episode opened once; its escalation is not a second message


def test_escalation_follows_the_episode_age_not_the_number_of_failures(monkeypatch):
    """The panel's builds also record failures, every 15 s: many of them in a minute stay a warning."""
    recorder(monkeypatch)
    clock = [500.0]
    monkeypatch.setattr(docker_watch, "_clock", lambda: clock[0])
    for _ in range(10):
        docker_watch.note_down()
        clock[0] += 5
    assert docker_watch.severity() == "warning"
    clock[0] = 500.0 + docker_watch.CRITICAL_AFTER_S - 1
    assert docker_watch.severity() == "warning"
    clock[0] += 1
    assert docker_watch.severity() == "critical"
    docker_watch.note_ok()  # a reachable check ends the episode and its clock
    docker_watch.note_down()
    assert docker_watch.severity() == "warning"


def test_a_reachable_check_ends_the_episode_and_the_next_loss_notifies_again(life, monkeypatch):
    seen = recorder(monkeypatch)
    rt = life.build(a={"port": 1})
    rt.docker.fail_next("list_containers", DockerUnavailable("The Docker daemon is not reachable."))
    docker_watch.tick(rt)

    docker_watch.tick(rt)
    assert not docker_watch.down()

    rt.docker.fail_next("list_containers", DockerUnavailable("The Docker daemon is not reachable."))
    docker_watch.tick(rt)
    assert [data["episode"] for _, data in seen] == [1, 2]


def test_a_check_that_fails_another_way_leaves_the_state_alone(life, monkeypatch):
    seen = recorder(monkeypatch)
    rt = life.build(a={"port": 1})
    rt.docker.fail_next("list_containers", RuntimeError("boom"))

    docker_watch.tick(rt)

    assert not docker_watch.down() and seen == []


def test_two_first_failures_racing_open_one_episode_and_notify_once(monkeypatch):
    seen = recorder(monkeypatch)
    barrier = threading.Barrier(2)

    def fail():
        barrier.wait(5)
        docker_watch.note_down()

    threads = [threading.Thread(target=fail) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)

    assert len(seen) == 1  # one episode, one notification
    assert seen[0][1]["episode"] == 1
    docker_watch.note_down()  # the episode is still open: never a second message
    assert len(seen) == 1


def test_a_reader_waits_while_an_episode_update_is_in_flight(monkeypatch):
    """The state is only ever seen before or after an update, never in between."""
    from stackhull.notify import events

    inside, release, done = threading.Event(), threading.Event(), threading.Event()

    def blocked_emit(event, **data):
        inside.set()
        release.wait(5)

    monkeypatch.setattr(events, "emit", blocked_emit)
    writer = threading.Thread(target=docker_watch.note_down)
    writer.start()
    assert inside.wait(5)  # first failure is mid-update
    reader = threading.Thread(target=lambda: docker_watch.down() and done.set())
    reader.start()
    try:
        assert not done.wait(0.2)  # it must not observe the half-applied episode
    finally:
        release.set()
    writer.join(5)
    reader.join(5)


def test_the_check_is_scheduled_every_minute():
    seen = []
    docker_watch.register_schedule(
        SimpleNamespace(register=lambda name, trigger, action: seen.append((name, trigger, action)))
    )
    assert seen == [("docker.watch", Interval(60), docker_watch.tick)]


def test_the_lifespan_starts_the_daemon_watch():
    from stackhull.api.lifespan import SCHEDULES

    assert SCHEDULES.count(docker_watch.register_schedule) == 1
