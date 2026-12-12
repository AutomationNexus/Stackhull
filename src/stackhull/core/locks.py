"""Cross-process locks taken in one fixed order.

Names are ``self_update``, ``setup``, ``network``, ``cert:<name>``, ``edge``, ``packs`` and ``app:<id>``; the canonical
order is ``self_update`` < ``setup`` < ``network`` < ``cert:*`` < ``edge`` < ``packs`` < ``app:*`` (certs and apps
sorted by name). ``packs`` serializes changes to the app packs on disk (``cs pack``, the panel's pack removal); an
in-place pack upgrade or a pack removal takes it with the ``app:*`` locks of the pack's apps, so it waits for
their running jobs. ``setup``
serializes ``system.setup`` jobs, which take ``network`` themselves; ``cert:<name>`` serializes
``cert.issue`` jobs for one certificate, which take ``edge`` and apps inside. The kernel lock is the
authority; the owner JSON in the lock file is diagnostics only.

Live joins and leaves: a live join or leave of app ``X``'s containers needs ``app:X`` (``require`` asserts
it); creating or removing a StackHull network needs ``network``; a job that does both takes ``network`` first. A caller
that holds app locks but not ``network`` never goes on without it: ``link_net._network_lock`` raises instead.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from stackhull.core.db import now_iso
from stackhull.core.paths import StatePaths, ensure_dir, state_dir

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

_APP_RE = re.compile(r"^app:[a-z0-9][a-z0-9_.-]{0,127}$")
_CERT_RE = re.compile(r"^cert:[a-z0-9][a-z0-9_.-]{0,63}$")
_POLL = 0.02
_held = threading.local()


class LockBusy(RuntimeError):
    """A lock stayed taken for the whole timeout."""

    def __init__(self, name: str) -> None:
        super().__init__(f"lock {name!r} is busy")
        self.name = name


class LockOrderError(RuntimeError):
    """A lock was requested out of the canonical order, or twice."""


class LockNotHeld(RuntimeError):
    """A code path that needs a lock was reached without it (a bug in the caller's lock declaration)."""

    def __init__(self, *names: str) -> None:
        super().__init__(f"lock {', '.join(repr(n) for n in names)} is not held by this thread (held: {held()!r})")
        self.names = names


def _key(name: str) -> tuple[int, str]:
    if name == "self_update":
        return (-2, name)  # the manager's own update: taken alone, before anything else
    if name == "setup":
        return (-1, name)
    if name == "network":
        return (0, name)
    if _CERT_RE.match(name):
        return (1, name)
    if name == "edge":
        return (2, name)
    if name == "packs":
        return (3, name)
    if _APP_RE.match(name):
        return (4, name)
    raise ValueError(f"invalid lock name {name!r}")


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(fd: int) -> None:
    if sys.platform == "win32":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    os.close(fd)  # on POSIX, closing the descriptor drops the flock


def _take(path: Path, name: str, deadline: float, owner: str) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    while not _try_lock(fd):
        if time.monotonic() >= deadline:
            os.close(fd)
            raise LockBusy(name)
        time.sleep(_POLL)
    info = json.dumps({"owner": owner, "pid": os.getpid(), "since": now_iso()}).encode()
    try:  # byte 0 is the locked byte (msvcrt); diagnostics start at byte 1
        os.ftruncate(fd, 1)
        os.lseek(fd, 1, os.SEEK_SET)
        os.write(fd, info)
    except OSError:
        pass  # diagnostics are best-effort
    return fd


def held() -> tuple[str, ...]:
    """Return the lock names this thread holds, in the order they were taken."""
    return tuple(getattr(_held, "names", []))


def require(*names: str) -> None:
    """Raise ``LockNotHeld`` unless this thread holds every named lock (an assertion, never a wait)."""
    have = held()
    if missing := [n for n in names if n not in have]:
        raise LockNotHeld(*missing)


@contextmanager
def acquire(
    *names: str,
    timeout: float,
    owner: str = "",
    paths: StatePaths | None = None,
) -> Iterator[None]:
    """Take every named lock in canonical order; release in reverse order.

    Raises ``LockBusy`` (after releasing what it took) on timeout and
    ``LockOrderError`` at once for a duplicate or out-of-order nested request.
    """
    ordered = sorted(names, key=_key)
    if len(set(ordered)) != len(ordered):
        raise LockOrderError(f"duplicate lock in {names!r}")
    held: list[str] = getattr(_held, "names", [])
    if held and any(n in held or _key(n) < _key(held[-1]) for n in ordered):
        raise LockOrderError(f"cannot take {ordered!r} while holding {held!r}")
    paths = paths or StatePaths(state_dir())
    if not paths.locks.exists():
        ensure_dir(paths.locks)
    deadline = time.monotonic() + timeout
    fds: list[int] = []
    try:
        for name in ordered:
            lock_file = paths.locks / (name.replace(":", "-") + ".lock")
            fds.append(_take(lock_file, name, deadline, owner))
        _held.names = held + ordered
        yield
    finally:
        _held.names = held
        for fd in reversed(fds):
            _unlock(fd)
