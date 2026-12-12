"""The root-only local token."""

from __future__ import annotations

import pytest

from stackhull.core import redaction
from stackhull.core.localtoken import (
    TOKEN_FILE,
    LocalTokenMissing,
    ensure_local_token,
    read_local_token,
)


@pytest.mark.linux
def test_ensure_creates_the_file_0600(state_dir):
    ensure_local_token(state_dir)
    path = state_dir.root / TOKEN_FILE
    assert path.stat().st_mode & 0o777 == 0o600
    assert len(path.read_text(encoding="utf-8").strip()) >= 32


def test_ensure_keeps_an_existing_value(state_dir):
    ensure_local_token(state_dir)
    first = read_local_token(state_dir)
    ensure_local_token(state_dir)
    assert read_local_token(state_dir) == first


@pytest.mark.linux
def test_ensure_repairs_a_loose_mode(state_dir):
    ensure_local_token(state_dir)
    path = state_dir.root / TOKEN_FILE
    path.chmod(0o644)
    value = path.read_text(encoding="utf-8")
    ensure_local_token(state_dir)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_text(encoding="utf-8") == value


def test_existing_token_is_not_overwritten(state_dir):
    (state_dir.root / TOKEN_FILE).write_text("operator-chosen-token-value-123\n", encoding="utf-8")
    ensure_local_token(state_dir)
    assert read_local_token(state_dir) == "operator-chosen-token-value-123"


def test_an_empty_file_is_replaced(state_dir):
    (state_dir.root / TOKEN_FILE).write_text("\n", encoding="utf-8")
    ensure_local_token(state_dir)
    assert len(read_local_token(state_dir)) >= 32


def test_the_value_is_masked_by_redact(state_dir):
    ensure_local_token(state_dir)
    value = read_local_token(state_dir)
    assert value not in redaction.redact(f"Authorization: Bearer {value} leaked")


def test_read_without_a_file_raises(state_dir):
    with pytest.raises(LocalTokenMissing):
        read_local_token(state_dir)
