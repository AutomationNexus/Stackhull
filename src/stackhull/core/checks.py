"""The shared check runner: preflight and doctor checks register here."""

from __future__ import annotations

import json
import logging
import os
import re
import socket
import subprocess
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from stackhull.core.atomic import atomic_write
from stackhull.core.paths import StatePaths
from stackhull.core.redaction import redact
from stackhull.docker.controller import DockerError

log = logging.getLogger(__name__)

Status = Literal["ok", "warn", "fail"]
PHASES = frozenset({"setup", "install", "doctor"})
_ID = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")


@dataclass(frozen=True)
class CheckResult:
    """One check outcome; ``summary`` and ``hint`` are redacted, ``data`` is JSON-safe."""

    id: str
    status: Status
    summary: str
    hint: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Redact the free-text fields."""
        object.__setattr__(self, "summary", redact(self.summary))
        if self.hint is not None:
            object.__setattr__(self, "hint", redact(self.hint))


class HostProbe(Protocol):
    """Every host read a check makes, so unit tests can inject a fake."""

    def read_text(self, path: str) -> str | None:
        """Return a file's text (sysctl, ``/proc/mounts``, ``daemon.json``) or ``None``."""

    def ip_json(self, *args: str) -> list[dict[str, Any]] | None:
        """Run ``ip -j <args>`` and return the parsed rows, or ``None`` on failure."""

    def geteuid(self) -> int:
        """Return the effective uid."""

    def write_text(self, path: str, text: str, mode: int = 0o644) -> None:
        """Atomically write a file (only ``fix_accept_ra`` writes to the host)."""

    def run(self, argv: list[str]) -> tuple[int, str] | None:
        """Run a command; return ``(exit code, stdout)``, or ``None`` if it is not installed."""

    def tcp_open(self, host: str, port: int) -> bool:
        """Return True if a TCP connect from the host succeeds."""

    def listen(self, host: str, port: int) -> AbstractContextManager[bool]:
        """Hold a temporary TCP listener for the block; yields False if it cannot bind."""


class SystemHostProbe:
    """The real host; ``root`` re-bases file reads (tests, containers)."""

    def __init__(self, root: Path = Path("/")) -> None:
        self.root = root

    def read_text(self, path: str) -> str | None:
        """Return a file's text or ``None``."""
        try:
            return (self.root / path.lstrip("/")).read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None

    def ip_json(self, *args: str) -> list[dict[str, Any]] | None:
        """Run ``ip -j`` and parse its output."""
        try:
            out = subprocess.run(
                ["ip", "-j", *args], capture_output=True, text=True, timeout=10, check=True
            ).stdout
            rows = json.loads(out or "[]")
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
        return rows if isinstance(rows, list) else None

    def geteuid(self) -> int:
        """Return the effective uid (``-1`` where the OS has none)."""
        return os.geteuid() if hasattr(os, "geteuid") else -1

    def write_text(self, path: str, text: str, mode: int = 0o644) -> None:
        """Atomically write a file, creating parent directories."""
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(target, text.encode("utf-8"), mode)

    def run(self, argv: list[str]) -> tuple[int, str] | None:
        """Run a command with a timeout."""
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return done.returncode, done.stdout

    def tcp_open(self, host: str, port: int) -> bool:
        """Try a TCP connect (2 s)."""
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            return False

    @contextmanager
    def listen(self, host: str, port: int) -> Iterator[bool]:
        """Bind and listen (the kernel completes handshakes without ``accept``)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
            sock.listen(8)
            bound = True
        except OSError:
            bound = False
        try:
            yield bound
        finally:
            sock.close()


@dataclass
class CheckContext:
    """What a check may use; ``listen_port`` is the manager port."""

    settings: Any
    docker: Any
    paths: StatePaths | None
    listen_port: int
    host: HostProbe
    secrets: Any = None
    db: Any = None
    registry: Any = None
    fixtures: Any = None  # the dev fixture apps state
    gpu_facts: Any = None  # callable returning GpuFacts; None = detect on the real host
    packs: Any = None  # the operator app-pack state


CheckFn = Callable[[CheckContext], CheckResult | None]  # None: the check has nothing to report


@dataclass(frozen=True)
class _Registered:
    id: str
    fn: CheckFn
    order: int
    phases: frozenset[str]


_REGISTRY: dict[str, _Registered] = {}


def register_check(id: str, fn: CheckFn, *, order: int, phases: Iterable[str]) -> None:
    """Register ``fn`` under a dotted, lower-case, unique ``id``; a duplicate raises."""
    phase_set = frozenset(phases)
    if not _ID.match(id):
        raise ValueError(f"check id {id!r} must be dotted and lower case")
    if not phase_set or not phase_set <= PHASES:
        raise ValueError(f"check {id!r}: phases must be a non-empty subset of {sorted(PHASES)}")
    if id in _REGISTRY:
        raise ValueError(f"duplicate check id {id!r}")
    _REGISTRY[id] = _Registered(id, fn, order, phase_set)


def run_checks(
    ctx: CheckContext, *, phase: str, ids: Iterable[str] | None = None
) -> list[CheckResult]:
    """Run the checks of ``phase`` (optionally only ``ids``), by ``order`` then id.

    A check that raises becomes a ``fail`` result; the exception text is never shown.
    """
    wanted = None if ids is None else set(ids)
    selected = [
        c for c in _REGISTRY.values()
        if phase in c.phases and (wanted is None or c.id in wanted)
    ]  # fmt: skip
    results = []
    for check in sorted(selected, key=lambda c: (c.order, c.id)):
        try:
            if (res := check.fn(ctx)) is not None:
                results.append(res)
        except Exception as exc:
            # exception text stays out; a DockerError's integer HTTP status is safe
            what = type(exc).__name__
            if isinstance(exc, DockerError) and isinstance(exc.status, int):
                what += f" {exc.status}"
            log.warning("check %s crashed: %s", check.id, what)
            results.append(CheckResult(check.id, "fail", f"check crashed: {what}"))
    return results


# Where an operator fixes a problem an id names (in-app paths); most ids have no such page and get no link.
_FIX_LINKS = (
    ("edge.external_routes", "/settings/external-routes"),
    ("edge.", "/settings/auth"),
    ("certs.", "/settings/domain"),
    ("storage.", "/settings/storage"),
    ("backups.", "/settings/backups"),
    ("updates.", "/settings/updates"),
    ("vpn.", "/settings/vpn"),
    ("auth.", "/settings/auth"),
    ("net.", "/settings/network"),
    ("ipv6.", "/settings/network"),
    ("apps.packs", "/settings/app-packs"),
)


def fix_link(check_id: str) -> str | None:
    """Return the in-app page that resolves ``check_id`` (first matching prefix wins), or ``None``."""
    for prefix, path in _FIX_LINKS:
        if check_id.startswith(prefix):
            return path
    return None


def checks_document(results: list[CheckResult]) -> dict[str, Any]:
    """Build the ``cs doctor --json`` document, shared with ``POST /api/system/doctor``.

    A warn or fail carries ``link``: the settings page where it is fixed, for the panel's "Fix it" jump. An ok
    check never does: there is nothing to fix.
    """
    counts = {s: sum(r.status == s for r in results) for s in ("ok", "warn", "fail")}
    checks = [
        {"id": r.id, "status": r.status, "summary": r.summary, "hint": r.hint, "data": r.data,
         "link": None if r.status == "ok" else fix_link(r.id)}
        for r in results
    ]  # fmt: skip
    return {"version": 1, "checks": checks, "summary": counts}
