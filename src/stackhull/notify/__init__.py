"""Notification events and channel dispatch."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

SINKS: list[Callable[[str, dict[str, Any]], None]] = []  # the dispatcher appends itself


def emit(event: str, **data: Any) -> None:
    """Hand an event (``cert_failed``, ...) to every sink; with none registered it is dropped."""
    for sink in list(SINKS):
        sink(event, data)
