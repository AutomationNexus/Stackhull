"""Structured log context: job, kind, app and request id on every daemon log line.

Four ContextVars hold the fields; ``ContextFilter`` stamps them on each record as ``record.cs_ctx``
(``""`` when nothing is set, so a line with no context is byte-identical to the plain format).
A ``threading.Thread`` does not copy the context, so a thread that runs inside a job or a request
must be started with ``start_thread`` / ``in_context`` (anyio's ``to_thread`` copies it already).
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import re
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import Executor, Future
from typing import Any

FIELDS = ("job", "kind", "app", "req")
MAX_VALUE = 64
_VARS: dict[str, contextvars.ContextVar[Any]] = {
    name: contextvars.ContextVar(f"cs_log_{name}", default=None) for name in FIELDS
}
_UNSAFE = re.compile(r"[\s\[\]\x00-\x1f\x7f]")


def bind(**fields: object) -> dict[str, contextvars.Token[Any]]:
    """Set the named fields; return the tokens for ``reset``."""
    unknown = set(fields) - set(FIELDS)
    if unknown:
        raise ValueError(f"unknown log context field: {sorted(unknown)}")
    return {name: _VARS[name].set(value) for name, value in fields.items()}


def reset(tokens: dict[str, contextvars.Token[Any]]) -> None:
    """Undo a ``bind``."""
    for name, token in tokens.items():
        _VARS[name].reset(token)


@contextlib.contextmanager
def scope(**fields: object) -> Iterator[None]:
    """Bind the fields for the ``with`` body."""
    tokens = bind(**fields)
    try:
        yield
    finally:
        reset(tokens)


def current(name: str) -> Any:
    """Return the raw value of one field (``None`` when unset)."""
    return _VARS[name].get()


def _clean(value: object) -> str:
    return _UNSAFE.sub("_", str(value))[:MAX_VALUE]


def render() -> str:
    """Return the bracket group for the current context, with a leading space; ``""`` when nothing is set."""
    parts = [f"{name}={_clean(v)}" for name in FIELDS if (v := _VARS[name].get()) is not None]
    return f" [{' '.join(parts)}]" if parts else ""


class ContextFilter(logging.Filter):
    """Stamp ``record.cs_ctx`` on every record (never drops one)."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Set the group from the context of the logging thread."""
        record.cs_ctx = render()
        return True


def in_context(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Return ``fn`` wrapped to run in a copy of the context taken now, at this call."""
    ctx = contextvars.copy_context()

    def run(*args: Any, **kwargs: Any) -> Any:
        return ctx.run(fn, *args, **kwargs)

    return run


def start_thread(target: Callable[..., Any], *args: Any, **kwargs: Any) -> threading.Thread:
    """Start a thread (daemon unless ``daemon=`` says otherwise) that runs ``target`` in the caller's context."""
    daemon = kwargs.pop("daemon", True)
    name = kwargs.pop("name", None)
    thread = threading.Thread(target=in_context(target), args=args, kwargs=kwargs, daemon=daemon, name=name)
    thread.start()
    return thread


def submit(pool: Executor, fn: Callable[..., Any], *args: Any) -> Future[Any]:
    """``pool.submit`` with the caller's context."""
    return pool.submit(in_context(fn), *args)
