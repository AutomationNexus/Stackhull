"""The suite's ``isolate_logging`` fixture resets rate-limit state between tests."""

from __future__ import annotations

import logging

from stackhull.core.logsetup import warn_limited

log = logging.getLogger("stackhull.isolation")


def _first_line_is_emitted(caplog):
    with caplog.at_level("WARNING", logger=log.name):
        warn_limited(log, "isolation-key", "same key")
    assert [r.getMessage() for r in caplog.records] == ["same key"]


def test_first_use_of_a_key_emits(caplog):
    _first_line_is_emitted(caplog)


def test_second_test_with_the_same_key_emits_too(caplog):
    _first_line_is_emitted(caplog)
