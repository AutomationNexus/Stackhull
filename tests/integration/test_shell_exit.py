"""Closing a shell socket ends the exec's process (needs a real Linux Docker daemon).

Run: ``CS_TEST_DOCKER=1 PYTHONPATH=./src python -m pytest tests/integration/test_shell_exit.py -q --no-cov``
The test pulls its own image if it is missing and removes its container afterwards.
"""

import subprocess
import time
import uuid

import pytest

from stackhull.api.shell_sessions import SHELL_ARGV, ShellSessions
from stackhull.docker.controller import MANAGED_LABEL, Docker
from stackhull.net.ports import APP_LABEL

pytestmark = [pytest.mark.linux, pytest.mark.docker]


def _cli(docker, *args):
    return subprocess.run([docker._bin(), *args], capture_output=True, text=True, check=False)


@pytest.fixture
def container(busybox):
    docker = Docker()
    if _cli(docker, "image", "inspect", busybox).returncode != 0:  # never assume a warm cache
        assert docker.pull_image(busybox).exit_code == 0
    name = f"cs-shelltest-{uuid.uuid4().hex[:8]}"
    run = _cli(docker, "run", "-d", "--name", name, "--label", f"{MANAGED_LABEL}=true",
               "--label", f"{APP_LABEL}=shelltest", busybox, "sleep", "600")  # fmt: skip
    assert run.returncode == 0, run.stderr
    yield docker, name
    _cli(docker, "rm", "-f", name)


def _read_until(tty, needle: bytes, timeout: float = 10.0) -> bytes:
    got, deadline = b"", time.monotonic() + timeout
    while needle not in got:
        assert time.monotonic() < deadline, f"never saw {needle!r}; got {got!r}"
        chunk = tty.recv()
        assert chunk, "the shell closed early"
        got += chunk
    return got


def _shell_processes(docker, name) -> int:
    ps = _cli(docker, "exec", name, "ps", "-o", "args")
    return sum(1 for line in ps.stdout.splitlines() if line.strip() in {"sh", "sh -c command -v bash >/dev/null && exec bash || exec sh"})


def test_closing_the_socket_and_hanging_up_ends_the_exec_within_five_seconds(container):
    docker, name = container
    tty = docker.exec_tty(name, list(SHELL_ARGV))
    tty.send(b"echo cs-shell-ready\n")
    _read_until(tty, b"cs-shell-ready")
    tty.resize(40, 120)
    assert tty.exited() is False and _shell_processes(docker, name) >= 1
    tty.close()
    tty.hangup()  # Docker never closes a TTY exec's stdin; Live._finish does the same
    deadline = time.monotonic() + 5
    while not tty.exited() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert tty.exited(), "exec inspect still reports the process running 5 s after the hangup"
    deadline = time.monotonic() + 5
    while _shell_processes(docker, name) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _shell_processes(docker, name) == 0, "the shell process is still in the container"


def test_a_live_session_reports_no_lingering_process(container):
    docker, name = container
    rows = []
    mgr = ShellSessions()
    live = mgr.admit({"session": "abcd1234", "ip": "192.0.2.1", "app": "shelltest", "container": name},
                     check=lambda: None, output=lambda data: True, closed=lambda: None,
                     audit=lambda action, detail: rows.append((action, detail)))  # fmt: skip
    live.start(docker.exec_tty(name, list(SHELL_ARGV)))
    live.send(b"true\n")
    live.close("client")
    live.finish()
    assert [a for a, _ in rows] == ["shell.open", "shell.close"]
    assert rows[1][1]["reason"] == "client" and rows[1][1]["lingering"] is False
    mgr.close_all("error")
