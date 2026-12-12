"""The backup key file, its id and the recovery-key text."""

from __future__ import annotations

import os

import pytest

from stackhull.backups import keys
from stackhull.core import redaction

KEY = bytes(range(1, 33))


def test_recovery_text_round_trips_and_ignores_case_and_separators():
    text = keys.recovery_text(KEY)
    assert text.count("-") == 12 and text == text.upper()
    assert keys.parse_recovery(text) == KEY
    assert keys.parse_recovery(" " + text.lower().replace("-", " ") + "\n") == KEY


@pytest.mark.parametrize("bad", ["", "ABCD", "1" * 52, keys.recovery_text(KEY)[:-5]])
def test_a_bad_recovery_key_is_rejected(bad):
    with pytest.raises(ValueError, match="recovery key"):
        keys.parse_recovery(bad)


def test_key_id_is_stable_short_and_not_the_key():
    assert keys.key_id(KEY) == keys.key_id(KEY) != keys.key_id(b"k" * 32)
    assert len(keys.key_id(KEY)) == 16 and keys.key_id(KEY) not in keys.recovery_text(KEY)


def test_ensure_creates_once_and_load_checks_the_size(tmp_path):
    assert keys.load(tmp_path) is None
    made = keys.ensure(tmp_path)
    assert len(made) == 32 and keys.ensure(tmp_path) == made == keys.load(tmp_path)
    assert [p.name for p in (tmp_path / "secrets").iterdir()] == ["backups.key"]
    if os.name == "posix":
        assert keys.key_file(tmp_path).stat().st_mode & 0o777 == 0o600
    keys.key_file(tmp_path).write_bytes(b"short")
    with pytest.raises(ValueError, match="damaged"):
        keys.load(tmp_path)


def test_every_form_of_the_key_is_registered_for_redaction(tmp_path):
    redaction.reset()
    keys.install(tmp_path, KEY)
    for form in (keys.recovery_text(KEY), keys.recovery_text(KEY).replace("-", ""), KEY.hex()):
        assert form not in redaction.redact(f"x {form} y")


def test_read_key_file_parses_one_line_and_refuses_a_large_file(tmp_path):
    f = tmp_path / "k.txt"
    f.write_text(keys.recovery_text(KEY) + "\n", encoding="utf-8")
    assert keys.read_key_file(f) == KEY
    f.write_bytes(b"A" * 10000)
    with pytest.raises(ValueError, match="recovery key"):
        keys.read_key_file(f)
