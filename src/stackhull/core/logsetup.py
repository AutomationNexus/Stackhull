"""One logging setup for the daemon and the CLI: redacted, levelled, journald-aware, rate-limited."""

from __future__ import annotations

import logging
import logging.config
import os
import sys
import threading
import time
from urllib.parse import unquote_plus
from collections import OrderedDict

from stackhull.core import naming
from stackhull.core.logctx import ContextFilter
from stackhull.core.redaction import MASK, RedactingFormatter, _redacts

FORMAT = "%(levelname)s %(name)s: %(message)s"
LOG_LEVEL_ENV = naming.env("LOG_LEVEL")
CTX_FORMAT = "%(levelname)s %(name)s%(cs_ctx)s: %(message)s"  # cs_ctx: "" when no context is set
PRIORITY = {
    logging.DEBUG: 7, logging.INFO: 6, logging.WARNING: 4, logging.ERROR: 3, logging.CRITICAL: 2,
}  # fmt: skip
NL = "\n"
MAX_KEYS = 1024
_UVICORN = ("uvicorn", "uvicorn.error", "uvicorn.access")


class _PriorityFormatter(logging.Formatter):
    """Wrap a (redacting) formatter; prefix every line with its journald priority (``<N>``) when enabled.

    The prefix goes on after redaction, so a secret that spans a line break is still masked whole.
    """

    def __init__(self, inner: logging.Formatter, *, journald: bool = False) -> None:
        super().__init__()
        self.inner, self.journald = inner, journald
        self.redacts = _redacts(inner)  # this wrapper only adds a prefix: it is redacted iff its inner is

    def format(self, record: logging.LogRecord) -> str:
        """Format the record; with journald on, every line (split on newline only) carries the prefix."""
        text = self.inner.format(record)
        if not self.journald:
            return text
        level = max((p for p in PRIORITY if p <= record.levelno), default=logging.DEBUG)
        prefix = f"<{PRIORITY[level]}>"
        return NL.join(prefix + line for line in text.split(NL))


class _StderrHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Write to whatever ``sys.stderr`` is at emit time (like the stdlib's lastResort handler)."""

    def __init__(self, level: int = logging.NOTSET) -> None:
        logging.Handler.__init__(self, level)

    @property
    def stream(self):  # type: ignore[no-untyped-def]
        """The current ``sys.stderr``."""
        return sys.stderr

    def handleError(self, record: logging.LogRecord) -> None:  # the stdlib's name
        """Report a logging failure as one fixed line: logger name and call site, never the message or args.

        The message, its arguments and the traceback may hold a secret, and this line bypasses the redactor.
        Rate-limited per call site with the same limiter as ``warn_limited``.
        """
        try:
            site = f"{os.path.basename(record.pathname)}:{record.lineno}"
            if _admit(f"logging-error:{record.name}:{site}", 60.0) is None:
                return
            prefix = "<4>" if getattr(self.formatter, "journald", False) is True else ""  # warning, for journalctl -p
            sys.stderr.write(f"{prefix}logging error in {record.name} at {site} (message dropped)" + NL)
        except Exception:  # a logging failure must never raise  # nosec B110
            pass


def _formatter(journald: bool) -> logging.Formatter:
    return _PriorityFormatter(RedactingFormatter(logging.Formatter(CTX_FORMAT, defaults={"cs_ctx": ""})), journald=journald)




def _mask_grep(path: str) -> str:
    """Mask the value of every query key that decodes to ``grep`` (``gr%65p`` and ``%67rep`` bind to it too)."""
    base, sep, query = path.partition("?")
    if not sep:
        return path
    parts = []
    for part in query.split("&"):
        key, eq, _ = part.partition("=")
        parts.append(f"{key}={MASK}" if eq and unquote_plus(key) == "grep" else part)
    return base + "?" + "&".join(parts)


class _GrepMask(logging.Filter):
    """Mask the ``grep`` query value in uvicorn's access line; an operator may type something sensitive."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Rewrite the path element of the access record's args; never drop the record, never raise."""
        try:
            args = record.args
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
                record.args = (*args[:2], _mask_grep(args[2]), *args[3:])
        except Exception:  # noqa: S110 - an unexpected shape leaves the record as it is
            pass
        return True


_warned_level = False


def _resolve_level(level: int | str) -> tuple[int, str | None]:
    """Return the effective level (a valid ``CS_LOG_LEVEL`` wins) and a warning for an invalid override."""
    base = level if isinstance(level, int) else logging.getLevelName(str(level).upper())
    if not isinstance(base, int):
        base = logging.INFO
    override = os.environ.get(LOG_LEVEL_ENV, "").strip()
    if not override:
        return base, None
    resolved = logging.getLevelName(override.upper())
    if isinstance(resolved, int):
        return resolved, None
    return base, f"ignoring invalid {LOG_LEVEL_ENV} {override[:20]!r}; using {logging.getLevelName(base)}"


def _stderr_is_journal() -> bool:
    """Say whether fd 2 is the journal stream systemd handed over (``JOURNAL_STREAM`` is ``<dev>:<ino>``)."""
    try:
        dev, _, ino = os.environ.get("JOURNAL_STREAM", "").partition(":")
        st = os.fstat(2)
        return (int(dev), int(ino)) == (st.st_dev, st.st_ino)
    except (ValueError, OSError):
        return False


# uvicorn's websocket protocol logs every frame (the exec ticket, keystrokes, terminal output) at DEBUG through
# ``uvicorn.error``; the websockets library does the same under ``websockets``. They never go below INFO.
_FRAME_LOGGERS = ("uvicorn.error", "websockets")


def configure_logging(*, level: int | str = "INFO", journald: bool | None = None) -> None:
    """Route every record through one redacting stderr handler (idempotent)."""
    global _warned_level
    if journald is None:
        journald = _stderr_is_journal()
    resolved, problem = _resolve_level(level)
    logging.raiseExceptions = False  # for the other handlers; ours reports through its own fixed line
    logging.config.dictConfig({
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"hull": {"()": lambda: _formatter(journald)}},
        "filters": {"ctx": {"()": ContextFilter}},
        "handlers": {"stderr": {"()": _StderrHandler, "formatter": "hull", "filters": ["ctx"]}},
        "root": {"level": resolved, "handlers": ["stderr"]},
        "loggers": {
            **{name: {"handlers": [], "level": "NOTSET", "propagate": True} for name in _UVICORN},
            **{name: {"handlers": [], "level": max(logging.INFO, resolved), "propagate": True}
               for name in _FRAME_LOGGERS},
            "urllib3": {"level": "ERROR"},  # the docker SDK's connection-pool-full noise
        },
    })  # fmt: skip
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _GrepMask) for f in access.filters):
        access.addFilter(_GrepMask())
    backstop = _StderrHandler(logging.WARNING)
    backstop.setFormatter(_formatter(journald))
    backstop.addFilter(ContextFilter())
    logging.lastResort = backstop
    if problem and not _warned_level:
        _warned_level = True
        logging.getLogger(__name__).warning(problem)


_lock = threading.Lock()
_seen: OrderedDict[str, list[float | int]] = OrderedDict()  # key -> [last emit time, suppressed count]
_clock = time.monotonic


def reset_limits() -> None:
    """Forget every rate-limit window (tests)."""
    with _lock:
        _seen.clear()


def _admit(key: str, every_s: float) -> int | None:
    """Return the suppressed count to report if ``key`` may emit now, or ``None`` while it is rate-limited."""
    now = _clock()
    with _lock:
        entry = _seen.get(key)
        if entry is not None and now - entry[0] < every_s:
            entry[1] += 1
            _seen.move_to_end(key)  # a key still being suppressed is not the one to evict
            return None
        suppressed = int(entry[1]) if entry else 0
        _seen[key] = [now, 0]
        _seen.move_to_end(key)
        while len(_seen) > MAX_KEYS:
            _seen.popitem(last=False)
    return suppressed


def warn_limited(logger: logging.Logger, key: str, msg: str, *args: object, every_s: float = 60.0) -> None:
    """Warn once per ``key`` per ``every_s``; the next one after the window reports how many were dropped."""
    suppressed = _admit(key, every_s)
    if suppressed is None:
        return
    if suppressed:
        msg = f"{msg} ({suppressed} similar suppressed)"
    logger.warning(msg, *args, stacklevel=2)  # name the caller, not this module
