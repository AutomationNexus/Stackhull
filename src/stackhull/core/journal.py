"""The narrow reader for this host's journal of the daemon unit.

One fixed unit, one fixed absolute binary, an argv list (no shell): the only values a caller can
change are the two integers the route has already bounded. Nothing from a request reaches argv.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import subprocess  # nosec B404 - a fixed absolute binary with an argv list, never a shell
import sys
import time
from collections.abc import Iterator
from typing import Any

from stackhull.core.unit import UNIT_NAME

UNIT = UNIT_NAME
JOURNALCTL_PATHS = ("/usr/bin/journalctl", "/bin/journalctl")
_PREFIX = re.compile(r"^<[0-7]>")
_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
_POPEN = subprocess.Popen
log = logging.getLogger(__name__)
TOO_LONG = "[message too long for the journal JSON export; view it with journalctl on the host]"


class JournalUnavailable(RuntimeError):
    """The journal cannot be read on this host; the message the route sends is fixed and carries no path."""


def _find() -> str | None:
    """Return the first executable ``journalctl`` in the fixed tuple, or None."""
    for path in JOURNALCTL_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


JOURNALCTL = _find()


def available() -> bool:
    """Return True only on Linux with a journalctl we can execute."""
    return JOURNALCTL is not None and sys.platform.startswith("linux")


def _argv(binary: str, tail: int, since: int | None, follow: bool) -> list[str]:
    """Build the exact journalctl argv for one stream; integers only, no caller string reaches it."""
    argv = [binary, "--unit", UNIT, "--output=json", "--no-pager", f"--lines={tail}"]
    if follow:
        argv.append("--follow")
    if since:
        argv.append(f"--since=-{since}s")
    return argv


def _timestamp(value: Any) -> str | None:
    """``__REALTIME_TIMESTAMP`` (microseconds since the epoch) as an ISO-8601 UTC string."""
    try:
        micros = int(value)
    except (TypeError, ValueError):
        return None
    try:
        return (_EPOCH + dt.timedelta(microseconds=micros)).isoformat(timespec="microseconds")
    except (OverflowError, ValueError):
        return None


def _priority(value: Any) -> int | None:
    """Return the journald ``PRIORITY`` as an int 0-7, or None when absent or out of range."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 7 else None


def _text(message: Any) -> tuple[str, bool] | None:
    """Decode ``MESSAGE`` to ``(text, too_long)``, or None when it has no usable form.

    journalctl exports a field of 4096 bytes or more as JSON null (without ``--all``); that becomes a
    fixed placeholder. A list of ints is journald's form for non-UTF-8 bytes; a list of strings is a field
    repeated in one entry.
    """
    if message is None:
        return TOO_LONG, True
    if isinstance(message, str):
        return message, False
    if isinstance(message, list):
        if all(isinstance(x, int) and not isinstance(x, bool) for x in message):
            try:
                return bytes(message).decode("utf-8", "replace"), False
            except (TypeError, ValueError):
                return None
        if all(isinstance(x, str) for x in message):
            return "\n".join(message), False
    return None


def _parse(raw: bytes, cutoff_us: int | None = None) -> tuple[str, bytes, dict[str, Any]] | None:
    """One ``--output=json`` line as ``(name, message bytes + newline, extra)``, or None to skip it.

    An entry older than ``cutoff_us`` is dropped (a journalctl that ignores ``--since`` with ``--lines``);
    a missing or unparseable timestamp keeps the entry.
    """
    try:
        entry = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(entry, dict):
        return None
    if cutoff_us is not None:
        try:
            if int(entry.get("__REALTIME_TIMESTAMP")) < cutoff_us:
                return None
        except (TypeError, ValueError):
            pass
    # A missing MESSAGE is an empty line; a present null is the too-long placeholder.
    decoded = _text(entry["MESSAGE"]) if "MESSAGE" in entry else ("", False)
    if decoded is None:
        return None
    text, too_long = decoded
    # Journald normally strips the ``<N>`` priority prefix itself, but the daemon writes one
    # (logsetup) and a parser must tolerate both: strip it from every line of the message.
    text = "\n".join(_PREFIX.sub("", line) for line in text.split("\n"))
    extra: dict[str, Any] = {
        "ts": _timestamp(entry.get("__REALTIME_TIMESTAMP")),
        "priority": _priority(entry.get("PRIORITY")),
    }
    if too_long:
        extra["truncated"] = True
    return "daemon", text.encode("utf-8") + b"\n", extra


class JournalStream:
    """An open journalctl: yields ``(name, chunk, extra)`` entries; ``close`` stops the child."""

    def __init__(self, proc: Any, since: int | None = None) -> None:
        self._proc = proc
        self._cutoff = int((time.time() - since) * 1_000_000) if since else None

    def __iter__(self) -> Iterator[tuple[str, bytes, dict[str, Any]]]:
        """Yield journal entries until the child ends or is closed."""
        yielded = False
        try:
            for raw in self._proc.stdout:
                item = _parse(raw, self._cutoff)
                if item is not None:
                    yielded = True
                    yield item
            # Non-zero exit with nothing read (no journal files, a restricted user) is "not available".
            if not yielded and self._proc.wait() != 0:
                raise JournalUnavailable()
        finally:
            self.close()

    def close(self) -> None:
        """Terminate the child, wait two seconds, then kill it, then close its pipe; idempotent."""
        proc = self._proc
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            log.warning("the journalctl child did not exit after a kill")  # stdout.close() below can still block while a reader holds the pipe; it stays, an open fd would leak
        finally:
            try:
                proc.stdout.close()
            except (OSError, ValueError, AttributeError):
                pass


def open_journal(*, tail: int, since: int | None, follow: bool) -> JournalStream:
    """Start ``journalctl`` for the daemon unit; stderr is discarded because it can carry paths."""
    if JOURNALCTL is None:
        raise JournalUnavailable()
    # Safe by construction: a fixed absolute binary, an argv list, no shell, integers only from the caller.
    proc = _POPEN(
        _argv(JOURNALCTL, tail, since, follow),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        shell=False,
    )
    return JournalStream(proc, since)
