"""The harvest helpers (PBKDF2 hashes, the conf editor, secret generation, config.xml)."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from stackhull.core.secrets import Secret, SecretNotFound
from stackhull.links.harvest import (
    ConfEditor,
    ensure_secret,
    qbit_pbkdf2,
    qbit_verify,
    servarr_config_key,
    servarr_set_config_key,
)

# A fixed vector: salt 00..0f, password "adminadmin" (synthetic, not a real credential).
VECTOR_SALT = bytes(range(16))
VECTOR = qbit_pbkdf2("adminadmin", VECTOR_SALT)


def test_pbkdf2_round_trips_and_is_salted():
    value = qbit_pbkdf2("pw")
    assert value.startswith("@ByteArray(") and qbit_verify("pw", value) and not qbit_verify("px", value)
    assert qbit_pbkdf2("pw") != value


def test_the_known_vector_is_stable_and_verifies():
    assert VECTOR == qbit_pbkdf2("adminadmin", VECTOR_SALT)
    assert VECTOR.startswith("@ByteArray(AAECAwQFBgcICQoLDA0ODw==:")
    assert qbit_verify("adminadmin", VECTOR)


@pytest.mark.parametrize("wrap", ["{}", '"{}"', "  {}  "])
def test_quoted_and_unquoted_values_verify(wrap):
    assert qbit_verify("adminadmin", wrap.format(VECTOR))


@pytest.mark.parametrize("bad", ["", "plain", "@ByteArray(abc)", "@ByteArray(!!!:???)", "@ByteArray(AAAA:)"])
def test_a_malformed_value_is_false(bad):
    assert qbit_verify("adminadmin", bad) is False


def test_conf_editor_keeps_unrelated_lines_and_their_order():
    src = "[LegalNotice]\nAccepted=true\n\n[Preferences]\nA=1\nB=2\n\n[Other]\nZ=9\n"
    ed = ConfEditor(src)
    assert ed.set("C", "3") is True
    assert ed.text() == "[LegalNotice]\nAccepted=true\n\n[Preferences]\nA=1\nB=2\nC=3\n\n[Other]\nZ=9\n"
    assert ed.get("A") == "1" and ed.get("missing") is None


def test_conf_editor_replaces_a_value_and_reports_no_change_for_identical_content():
    ed = ConfEditor("[Preferences]\nA=1\n")
    assert ed.set("A", "1") is False and ed.text() == "[Preferences]\nA=1\n"
    assert ed.set("A", "2") is True and ed.text() == "[Preferences]\nA=2\n"


def test_conf_editor_adds_a_missing_section_and_handles_an_empty_file():
    assert ConfEditor("").set("A", "1") is True
    ed = ConfEditor("[Other]\nZ=9\n")
    ed.set("A", "1")
    assert ed.text() == "[Other]\nZ=9\n\n[Preferences]\nA=1\n"


def test_conf_editor_keeps_backslash_keys_literal():
    ed = ConfEditor("[Preferences]\n")
    ed.set(r"WebUI\Port", "8080")
    assert ed.get(r"WebUI\Port") == "8080" and r"WebUI\Port=8080" in ed.text()


class Store:
    def __init__(self, **values):
        self.values, self.puts = dict(values), []

    def get(self, name):
        if name not in self.values:
            raise SecretNotFound(name)
        return Secret(name, self.values[name])

    def put(self, name, value, *, generated=False):
        self.values[name] = value
        self.puts.append(name)
        self.generated = getattr(self, "generated", []) + ([name] if generated else [])
        return True


def ctx_with(**values):
    return SimpleNamespace(secrets=Store(**values))


def test_ensure_secret_prefers_stored_then_existing_then_generates():
    c = ctx_with(a="stored")
    assert ensure_secret(c, "a", kind="api_key", existing="x") == "stored" and not c.secrets.puts
    assert ensure_secret(c, "b", kind="api_key", existing="adopted") == "adopted"
    assert c.secrets.values["b"] == "adopted"
    key = ensure_secret(c, "c", kind="api_key")
    assert re.fullmatch(r"[0-9a-f]{32}", key)
    pw = ensure_secret(c, "d", kind="password")
    assert re.fullmatch(r"[A-Za-z0-9_-]{24}", pw)
    assert c.secrets.generated == ["c", "d"]  # only made-up values are "generated"; "b" is the app's own


def test_config_xml_key_read_and_set():
    xml = "<Config>\n  <Port>8989</Port>\n  <ApiKey>old</ApiKey>\n</Config>\n"
    assert servarr_config_key(xml) == "old" and servarr_config_key("<Config></Config>") is None
    assert servarr_config_key("<Config><ApiKey></ApiKey></Config>") is None
    assert "<Port>8989</Port>" in servarr_set_config_key(xml, "new")
    assert servarr_config_key(servarr_set_config_key(xml, "new")) == "new"
    assert servarr_config_key(servarr_set_config_key("<Config>\n</Config>\n", "k")) == "k"
    assert servarr_config_key(servarr_set_config_key("", "k")) == "k"
