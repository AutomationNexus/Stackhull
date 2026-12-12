"""Docker support-matrix floors and the ``docker.version`` check result."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from stackhull.docker.controller import DockerVersions

ENGINE_MIN = (28, 0)
COMPOSE_MIN = (2, 33)
CHECK_KEY = "docker.version"

_VERSION = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(s: str | None) -> tuple[int, int, int] | None:
    """Parse the leading ``X.Y[.Z]`` of a version string; suffixes are ignored."""
    if not s:
        return None
    match = _VERSION.match(s.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


@dataclass(frozen=True)
class VersionCheck:
    """Outcome of comparing the installed Docker against the floors."""

    status: Literal["ok", "warn", "fail"]
    engine: str
    compose: str | None
    message: str


def check_versions(v: DockerVersions) -> VersionCheck:
    """Compare ``v`` with ``ENGINE_MIN`` / ``COMPOSE_MIN``."""

    def result(status: Literal["ok", "warn", "fail"], message: str) -> VersionCheck:
        return VersionCheck(status, v.engine, v.compose, message)

    if v.compose is None:
        return result(
            "fail",
            "Docker Compose v2 plugin not found. Install the docker-compose-plugin package.",
        )
    engine, compose = parse_version(v.engine), parse_version(v.compose)
    if (engine and engine[:2] < ENGINE_MIN) or (compose and compose[:2] < COMPOSE_MIN):
        return result(
            "fail",
            f"Docker Engine {v.engine} / Compose {v.compose} is below the supported "
            "minimum (Engine 28, Compose 2.33). Upgrade Docker.",
        )
    for raw, parsed in ((v.engine, engine), (v.compose, compose)):
        if parsed is None:
            return result(
                "warn", f"Cannot parse the Docker version '{raw}'; assuming it is supported."
            )
    return result("ok", f"Docker Engine {v.engine}, Compose {v.compose}.")
