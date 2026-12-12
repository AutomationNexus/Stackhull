"""Integration-test fixtures and constants."""

import pytest

# Test-only digest-pinned busybox (busybox:1.37.0 index digest, checked 2026-10-14).
# a later check may reuse it for its alias check; it is never a production helper pin.
TEST_BUSYBOX = (
    "docker.io/library/busybox:1.37.0"
    "@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e"
)


@pytest.fixture
def busybox():
    """The test-only digest-pinned busybox reference."""
    return TEST_BUSYBOX
