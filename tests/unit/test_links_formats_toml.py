"""The flat-key TOML line editor (``toml_get`` / ``toml_set`` / ``toml_del``)."""

from __future__ import annotations

import pytest

from stackhull.links import formats

BASE = '# first boot\nserver.hostname = "mail"\nflag = false\n'


def test_get_reads_dotted_keys():
    text = BASE + 'a.b.c = ["x", "y"]\n'
    assert formats.toml_get(text, "server.hostname") == "mail"
    assert formats.toml_get(text, "a.b.c") == ["x", "y"]
    assert formats.toml_get(text, "flag") is False
    assert formats.toml_get(text, "nope.here") is None


def test_set_adds_replaces_and_keeps_comments():
    out = formats.toml_set(BASE, "server.hostname", "other")
    assert out == '# first boot\nserver.hostname = "other"\nflag = false\n'
    added = formats.toml_set(BASE, "x.y", ["a", "b"])
    assert added.endswith('x.y = ["a", "b"]\n') and added.startswith(BASE)


@pytest.mark.parametrize("value", ["mail", True, False, ["a", "b"], []])
def test_a_noop_returns_identical_text(value):
    once = formats.toml_set(BASE, "k.v", value)
    assert formats.toml_set(once, "k.v", value) is once


def test_bool_and_string_are_different_values():
    text = 'k = "true"\n'
    assert formats.toml_set(text, "k", True) == "k = true\n"


def test_string_escapes_round_trip():
    value = "a" + chr(34) + "b" + chr(92) + "c" + chr(10) + chr(9) + "%{env:X}%"
    out = formats.toml_set("", "k", value)
    assert formats.toml_get(out, "k") == value


def test_del_removes_only_that_key_and_noop_is_identical():
    out = formats.toml_del(BASE, "flag")
    assert out == '# first boot\nserver.hostname = "mail"\n'
    assert formats.toml_del(BASE, "absent") is BASE


def test_crlf_is_kept():
    out = formats.toml_set("a = 1\r\n", "b", "x")
    assert out == 'a = 1\r\nb = "x"\r\n'


@pytest.mark.parametrize("text", ["[[listener]]\nx = 1\n", "a = 1\n  [[t]]\n"])
def test_an_array_of_tables_is_refused(text):
    for call in (
        lambda: formats.toml_get(text, "a"),
        lambda: formats.toml_set(text, "a", "x"),
        lambda: formats.toml_del(text, "a"),
    ):
        with pytest.raises(ValueError, match="array of tables"):
            call()


def test_bad_key_value_and_text_are_refused():
    with pytest.raises(ValueError):
        formats.toml_set("", 'bad key"', "x")
    with pytest.raises(ValueError):
        formats.toml_set("", "k", 3)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="not valid TOML"):
        formats.toml_get("k = = 1\n", "k")


@pytest.mark.parametrize(
    "text",
    [
        'k = [\n  "a",\n  "b",\n]\n',  # a multi-line array: replacing its first line breaks the file
        "a = { b = 1 }\n",  # an inline table: a.b has no line of its own
    ],
)
def test_a_value_that_is_not_one_flat_line_fails_closed(text):
    key = "k" if text.startswith("k") else "a.b"
    with pytest.raises(ValueError):
        formats.toml_set(text, key, "x")
    with pytest.raises(ValueError):
        formats.toml_del(text, key)


TABLES = """\
# stalwart-shaped file (made-up values)
server.hostname = "mail"

[server.listener.smtp]
bind = "[::]:25"  # smtp
protocol = "smtp"

[server.listener.imaptls]
bind = "[::]:993"

# the store
[storage]
data = "rocksdb"

[authentication.fallback-admin]
user = "admin"
secret = "old"
"""


def test_get_reads_keys_in_root_and_in_tables():
    assert formats.toml_get(TABLES, "server.hostname") == "mail"
    assert formats.toml_get(TABLES, "server.listener.smtp.protocol") == "smtp"
    assert formats.toml_get(TABLES, "storage.data") == "rocksdb"
    assert formats.toml_get(TABLES, "authentication.fallback-admin.secret") == "old"
    assert formats.toml_get(TABLES, "authentication.fallback-admin.nope") is None


def test_set_edits_an_existing_key_in_place_inside_its_table():
    out = formats.toml_set(TABLES, "authentication.fallback-admin.secret", "new")
    assert out == TABLES.replace('secret = "old"', 'secret = "new"')
    out = formats.toml_set(TABLES, "server.hostname", "other")
    assert out == TABLES.replace('hostname = "mail"', 'hostname = "other"')
    assert formats.toml_set(TABLES, "storage.data", "rocksdb") is TABLES


def test_set_a_new_key_goes_under_the_longest_matching_header():
    out = formats.toml_set(TABLES, "server.listener.smtp.proxy.trusted-networks", ["10.0.0.0/8"])
    lines = out.splitlines()
    i = lines.index('proxy.trusted-networks = ["10.0.0.0/8"]')
    assert lines[i - 1] == 'protocol = "smtp"' and lines[i + 1] == ""  # end of its section, before the blank line
    assert lines.index("[server.listener.smtp]") < i < lines.index("[server.listener.imaptls]")
    assert formats.toml_get(out, "server.listener.smtp.proxy.trusted-networks") == ["10.0.0.0/8"]
    lines = formats.toml_set(TABLES, "storage.fts", "x").splitlines()  # before the next header's comment
    assert lines[lines.index("[storage]") + 2] == 'fts = "x"'
    out = formats.toml_set(TABLES, "authentication.fallback-admin.extra", True)  # the last section
    assert out.endswith('secret = "old"\nextra = true\n')


def test_set_a_new_key_without_a_matching_header_lands_before_the_first_header():
    out = formats.toml_set(TABLES, "certificate.cs.default", True)
    lines = out.splitlines()
    assert lines.index("certificate.cs.default = true") < lines.index("[server.listener.smtp]")
    assert lines[1] == 'server.hostname = "mail"' and lines[2] == "certificate.cs.default = true"
    assert formats.toml_get(out, "certificate.cs.default") is True and formats.toml_get(out, "storage.data") == "rocksdb"
    assert formats.toml_get(out, "server.listener.smtp.protocol") == "smtp"  # nothing slid into the root


def test_set_keeps_comments_blank_lines_and_order():
    out = formats.toml_set(TABLES, "storage.data", "foundationdb")
    assert "# the store\n[storage]" in out and "# smtp" in out
    assert [ln for ln in out.splitlines() if ln.startswith("[")] == [ln for ln in TABLES.splitlines() if ln.startswith("[")]


def test_del_removes_the_line_in_whichever_section_it_is():
    out = formats.toml_del(TABLES, "authentication.fallback-admin.secret")
    assert out == TABLES.replace('secret = "old"\n', "")
    out = formats.toml_del(TABLES, "server.hostname")
    assert out == TABLES.replace('server.hostname = "mail"\n', "")
    assert formats.toml_del(TABLES, "storage.absent") is TABLES


def test_a_table_file_with_an_array_of_tables_is_refused_for_every_call():
    text = TABLES + "\n[[extra]]\nk = 1\n"
    for call in (
        lambda: formats.toml_get(text, "storage.data"),
        lambda: formats.toml_set(text, "storage.data", "x"),
        lambda: formats.toml_del(text, "storage.data"),
    ):
        with pytest.raises(ValueError, match="array of tables"):
            call()


def test_a_multi_line_value_inside_a_table_fails_closed():
    text = '[t]\nk = [\n  "a",\n]\n'
    with pytest.raises(ValueError):
        formats.toml_set(text, "t.k", "x")
