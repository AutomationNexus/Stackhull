"""The real-Docker suite's guard: why it must be skipped, or ``None`` when it may run.

Kept free of pytest and of ``stackhull`` so the normal suite can load it by path and check that it skips.

The suite creates and removes ``hullrd-`` objects and sweeps every ``hullrd-`` straggler, so it only ever runs against
the LOCAL default daemon (``DOCKER_HOST`` unset or exactly ``unix:///var/run/docker.sock``, ``docker context show`` = ``default``) and only in
one process: under pytest-xdist a worker's sweep would remove another worker's lab mid-test.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess
import sys

ENV = "DOCKER_REAL"
MIN_ENGINE = (28, 0)  # gw_priority, and the default-route facts the suite asserts
LOCAL_SOCKET = "unix:///var/run/docker.sock"
MIN_COMPOSE = (2, 40)  # interface_name and gw_priority in the long network syntax, as measured


def _version(text: str) -> tuple[int, ...] | None:
    m = re.match(r"\s*v?(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def _run(*argv: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _tail(text: str | None, n: int = 300) -> str:
    return " ".join((text or "").split())[-n:]


@functools.cache
def skip_reason() -> str | None:
    """Return why the suite is skipped (printed in the report header), or ``None`` when it runs."""
    if os.environ.get(ENV) != "1":
        return f"real-Docker tests need {ENV}=1 ({ENV} is not set to 1)"
    if os.environ.get("PYTEST_XDIST_WORKER"):
        return "real-Docker tests must run serially (not under pytest-xdist -n): the lab sweep is daemon-wide"
    host = os.environ.get("DOCKER_HOST")
    if host is not None and host != LOCAL_SOCKET:
        return f"real-Docker tests run against the local default daemon only (DOCKER_HOST={host!r} is not {LOCAL_SOCKET})"
    if not sys.platform.startswith("linux"):
        return "real-Docker tests run on Linux only (WSL Ubuntu is the reference host)"
    if shutil.which("docker") is None:
        return "real-Docker tests need the docker CLI on PATH"
    ctx = _run("docker", "context", "show")
    if ctx is None or ctx.returncode != 0 or ctx.stdout.strip() != "default":
        found = ctx.stdout.strip() if ctx is not None and ctx.stdout.strip() else "unknown"
        return f"real-Docker tests run against the default docker context only (current: {found})"
    info = _run("docker", "info", "--format", "{{.ServerVersion}}")
    if info is None or info.returncode != 0 or not info.stdout.strip():
        err = _tail(info.stderr) if info is not None else "docker info did not finish"
        return f"no Docker daemon answered `docker info`: {err or 'no output'}"
    engine = _version(info.stdout.strip())
    if engine is None or engine < MIN_ENGINE:
        return f"Docker Engine {info.stdout.strip()} is older than {MIN_ENGINE[0]}.{MIN_ENGINE[1]}"
    comp = _run("docker", "compose", "version", "--short")
    have = _version(comp.stdout.strip()) if comp is not None and comp.returncode == 0 else None
    if have is None or have < MIN_COMPOSE:
        found = comp.stdout.strip() if comp is not None and comp.stdout.strip() else "none"
        return f"Docker Compose {found} is older than {MIN_COMPOSE[0]}.{MIN_COMPOSE[1]}"
    return None
