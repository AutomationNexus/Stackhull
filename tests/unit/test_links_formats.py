"""WP-27a: ``links/formats.py`` (YAML and INI helpers for hooks, the file-consumer edit)."""

from __future__ import annotations

import pytest

from stackhull.lifecycle.hooks import LinkFailed
from stackhull.links import formats

YAML = "# keep me\nauth:\n  type: form\nsonarr:\n  ip: 127.0.0.1\n"
INI = "[General]\nA=1\n\n[Other]\nb = 2\nC=3\n"


def test_yaml_round_trip_is_byte_identical_on_a_no_op():
    assert formats.yaml_edit(YAML, lambda d: None) == YAML
    assert formats.yaml_edit(YAML, lambda d: d["auth"].update(type="form")) == YAML  # same value
    assert formats.yaml_load(YAML)["sonarr"]["ip"] == "127.0.0.1"
    assert formats.yaml_load("") == {}


def test_yaml_edit_changes_only_the_asked_key_and_never_reorders():
    out = formats.yaml_edit(YAML, lambda d: d["sonarr"].update(ip="sonarr", port=8989))
    data = formats.yaml_load(out)
    assert list(data) == ["auth", "sonarr"] and data["sonarr"] == {"ip": "sonarr", "port": 8989}


def test_yaml_that_does_not_parse_is_a_value_error():
    with pytest.raises(ValueError):
        formats.yaml_load("a: [unclosed")


def test_ini_get_is_case_insensitive_and_ini_set_a_no_op_returns_the_same_text():
    assert formats.ini_get(INI, "Other", "B") == "2" and formats.ini_get(INI, "Other", "missing") is None
    assert formats.ini_set(INI, "Other", "b", "2") == INI


def test_ini_set_replaces_in_place_and_keeps_key_order_and_eol():
    out = formats.ini_set(INI, "Other", "b", "9")
    assert out == "[General]\nA=1\n\n[Other]\nb = 9\nC=3\n"
    crlf = INI.replace("\n", "\r\n")
    assert "\n" not in formats.ini_set(crlf, "General", "A", "5").replace("\r\n", "")


def test_ini_set_creates_a_missing_section_and_a_missing_key():
    assert formats.ini_set(INI, "New", "k", "v").endswith("[New]\nk = v\n")
    added = formats.ini_set(INI, "General", "Z", "26")
    assert formats.ini_get(added, "General", "Z") == "26" and added.index("Z =") < added.index("[Other]")
    assert formats.ini_get(added, "Other", "b") == "2"


def test_ini_set_refuses_a_value_with_a_line_break():
    """WP-273a (audit L7): a break would end the value's line and the rest would land as another key."""
    for bad in ("x\r\n[General]\nA = 2", "x\nA = 2", "x\rA = 2"):
        with pytest.raises(ValueError, match="line break"):
            formats.ini_set(INI, "Other", "b", bad)
    assert formats.ini_set(INI, "Other", "b", "2") == INI  # a clean value is unaffected


def test_form_encode_url_encodes_values():
    assert formats.form_encode({"a": "x y", "b": "p&q=1"}) == "a=x+y&b=p%26q%3D1"


class _Files:
    def __init__(self, text):
        self.text, self.writes = text, 0

    def read(self, root, rel):
        return None if self.text is None else self.text.encode()

    def write(self, root, rel, data):
        self.text, self.writes = data.decode(), self.writes + 1


class _Docker:
    def __init__(self, running=True):
        self.calls, self.running = [], running

    def inspect(self, name):
        return {"State": {"Running": self.running}}

    def stop(self, name):
        self.calls.append(("stop", name))

    def start(self, name):
        self.calls.append(("start", name))


class _Ctx:
    class app:
        id = "bazarr"

    def __init__(self, text, running=True):
        self.files, self.docker = _Files(text), _Docker(running)


def test_edit_config_stops_writes_and_starts_only_when_the_text_changes():
    ctx = _Ctx("a: 1\n")
    assert formats.edit_config(ctx, "c.yaml", lambda t: t) is False and ctx.docker.calls == []
    assert formats.edit_config(ctx, "c.yaml", lambda t: "a: 2\n") is True
    assert ctx.docker.calls == [("stop", "cs-bazarr"), ("start", "cs-bazarr")] and ctx.files.text == "a: 2\n"


def test_edit_config_starts_the_app_again_when_the_edit_raises():
    ctx = _Ctx("a: 1\n")

    def boom(_t):
        raise LinkFailed("slot taken")

    with pytest.raises(LinkFailed):
        formats.edit_config(ctx, "c.yaml", boom)
    assert ctx.docker.calls in ([], [("stop", "cs-bazarr"), ("start", "cs-bazarr")])


def test_edit_config_leaves_a_stopped_app_stopped():
    """An app the operator stopped is edited in place, never started (the WP-22a rule)."""
    ctx = _Ctx("a: 1\n", running=False)
    assert formats.edit_config(ctx, "c.yaml", lambda t: "a: 2\n") is True
    assert ctx.docker.calls == [] and ctx.files.text == "a: 2\n"


def test_edit_config_on_a_missing_file_is_a_link_failure():
    with pytest.raises(LinkFailed, match="not there yet"):
        formats.edit_config(_Ctx(None), "c.yaml", lambda t: t)


class _Late:
    """A files accessor whose file appears on the Nth read."""

    def __init__(self, appears_on):
        self.reads, self.appears_on = 0, appears_on
        self.files = self

    def read(self, root, rel):
        self.reads += 1
        return b"k = 1\n" if self.reads >= self.appears_on else None


def test_wait_for_config_polls_until_the_file_appears(fake_config_wait):
    ctx = _Late(appears_on=4)
    assert formats.wait_for_config(ctx, "c.ini") == b"k = 1\n"
    assert ctx.reads == 4 and fake_config_wait[0] == 3 * formats.POLL_S  # three polls on the fake clock


def test_wait_for_config_returns_at_once_when_the_file_is_there(fake_config_wait):
    ctx = _Late(appears_on=1)
    assert formats.wait_for_config(ctx, "c.ini") == b"k = 1\n" and fake_config_wait[0] == 0


def test_wait_for_config_gives_up_after_the_bound_with_the_old_message(fake_config_wait):
    ctx = _Late(appears_on=10**6)
    with pytest.raises(LinkFailed, match="c.ini is not there yet"):
        formats.wait_for_config(ctx, "c.ini")
    assert formats.WAIT_S <= fake_config_wait[0] < formats.WAIT_S + formats.POLL_S


def test_edit_config_waits_for_a_late_file(fake_config_wait):
    ctx = _Ctx(None)
    reads = []
    real = ctx.files.read

    def read(root, rel):
        reads.append(rel)
        if len(reads) == 3:
            ctx.files.text = "a: 1\n"
        return real(root, rel)

    ctx.files.read = read
    assert formats.edit_config(ctx, "c.yaml", lambda t: "a: 2\n") is True and fake_config_wait[0] == 2 * formats.POLL_S
