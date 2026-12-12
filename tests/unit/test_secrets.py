import json
import logging
import os
import pickle
import re
import stat

import pytest
from pydantic import BaseModel

from stackhull.core import redaction
from stackhull.core.db import Database
from stackhull.core.secrets import (
    InvalidSecret,
    Secret,
    SecretNotFound,
    SecretStore,
    api_key_conforms,
    generated_value,
)

VALUE = "s3cr3t-value-0123456789"


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


@pytest.fixture
def store(state_dir, db):
    return SecretStore(state_dir, db)


def test_secret_repr_str_json_never_reveal_value():
    s = Secret("app.key", VALUE)

    class M(BaseModel):
        s: Secret

    for text in (repr(s), str(s), f"{s}", f"{s:>40}", M(s=s).model_dump_json()):
        assert VALUE not in text
    assert repr(s) == "Secret(name='app.key', value='****')"
    assert json.loads(M(s=s).model_dump_json()) == {"s": "****"}
    assert s.reveal() == VALUE
    with pytest.raises(TypeError):
        json.dumps({"s": s})
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(TypeError):
        hash(s)
    assert s == Secret("other", VALUE)
    assert s != Secret("app.key", VALUE + "x")


def test_set_get_round_trip_and_file_content(store, state_dir):
    store.set("app.key", VALUE, kind="api_key", owner_app="app")
    assert store.get("app.key").reveal() == VALUE
    assert (state_dir.secrets / "app.key").read_bytes() == VALUE.encode()
    assert store.exists("app.key")
    [meta] = store.list()
    assert (meta.name, meta.kind, meta.owner_app, meta.rotated_at) == (
        "app.key",
        "api_key",
        "app",
        None,
    )
    assert VALUE not in repr(meta)


def test_rotated_at_updated_and_created_at_kept(store):
    store.set("app.key", VALUE, kind="token")
    created = store.list()[0].created_at
    store.set("app.key", VALUE + "2", kind="token")
    meta = store.list()[0]
    assert meta.rotated_at is not None
    assert meta.created_at == created
    assert store.get("app.key").reveal() == VALUE + "2"


@pytest.mark.parametrize(
    "name", ["../x", "a/b", "a\\b", "Upper", ".hidden", "a..b", "", "-lead", "x" * 129]
)
def test_name_validation_rejects(store, name):
    with pytest.raises(InvalidSecret):
        store.set(name, VALUE, kind="token")
    with pytest.raises(InvalidSecret):
        store.get(name)


@pytest.mark.parametrize("value", ["a\0bcdefgh", "abc\ndef", "abc\rdef", ""])
def test_bad_values_rejected(store, value):
    with pytest.raises(InvalidSecret):
        store.set("app.key", value, kind="token")
    assert not store.exists("app.key")


def test_bad_kind_rejected(store):
    with pytest.raises(InvalidSecret):
        store.set("app.key", VALUE, kind="nope")


def test_store_errors_never_contain_value(store):
    with pytest.raises(InvalidSecret) as e:
        store.set("app.key", "line1\n" + VALUE, kind="token")
    assert VALUE not in str(e.value)
    with pytest.raises(InvalidSecret) as e:
        store.set("app.key", VALUE, kind="bogus")
    assert VALUE not in str(e.value)
    with pytest.raises(SecretNotFound):
        store.get("missing")


def test_failed_index_write_removes_new_file(store, state_dir, db):
    db.connection().execute("DROP TABLE secrets_index")
    with pytest.raises(Exception, match="secrets_index"):
        store.set("app.key", VALUE, kind="token")
    assert not (state_dir.secrets / "app.key").exists()


def test_failed_index_write_restores_old_value_on_rotation(store, db):
    store.set("app.key", VALUE, kind="token")
    db.connection().execute("DROP TABLE secrets_index")
    with pytest.raises(Exception, match="secrets_index"):
        store.set("app.key", VALUE + "2", kind="token")
    assert store.get("app.key").reveal() == VALUE


def test_delete_removes_row_and_file(store):
    store.set("app.key", VALUE, kind="token")
    assert store.delete("app.key") is True
    assert store.list() == [] and not store.exists("app.key")
    assert store.delete("app.key") is False


def test_verify_reports_orphans_both_ways(store, state_dir):
    assert store.verify().ok
    store.set("a.one", VALUE, kind="token")
    store.set("a.two", VALUE, kind="token")
    (state_dir.secrets / "stray").write_text("x")
    (state_dir.secrets / "a.two").unlink()
    r = store.verify()
    assert (r.orphan_files, r.missing_files, r.ok) == (["stray"], ["a.two"], False)


def test_verify_skips_the_backup_key_but_not_a_foreign_file(store, state_dir):
    """The secrets/backups.key has no index row by design; a stray file still fails."""
    from stackhull.backups import keys

    assert keys.NAME in SecretStore.NON_INDEX_FILES
    assert store.verify().ok  # no key yet (no admin): not a failure either
    (state_dir.secrets / keys.NAME).write_bytes(b"\0" * keys.SIZE)  # synthetic, not a real key
    r = store.verify()
    assert (r.orphan_files, r.missing_files, r.ok) == ([], [], True)
    (state_dir.secrets / "stray").write_text("x")
    r = store.verify()
    assert (r.orphan_files, r.missing_files, r.ok) == (["stray"], [], False)


def test_generate_length_and_alphabet(store):
    s = store.generate("app.gen", kind="api_key", nbytes=24)
    assert len(s.reveal()) == 32  # token_hex(16): the shape exportarr accepts
    alphabet = set("0123456789abcdef")
    assert set(s.reveal()) <= alphabet
    assert store.get("app.gen") == s
    assert store.generate("app.gen2", kind="api_key") != s


def test_every_generated_api_key_is_one_exportarr_accepts():
    for nbytes in (8, 24, 32):
        value = generated_value("api_key", nbytes)
        assert len(value) == 32 and re.fullmatch(r"[0-9a-f]{32}", value)
        assert api_key_conforms(value)  # the nbytes argument never changes an api_key's shape


def test_password_and_token_generation_keeps_the_url_safe_form(store):
    for kind in ("password", "token", "registry"):
        value = store.generate(f"app.{kind}", kind=kind).reveal()
        assert len(value) == 43  # token_urlsafe(32)
        alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        assert set(value) <= alphabet


@pytest.mark.parametrize(("value", "ok"), [
    ("a" * 20, True), ("a" * 32, True), ("A1" * 10, True),
    ("a" * 19, False), ("a" * 33, False), ("a" * 31 + "-", False), ("a" * 31 + "_", False),
    ("", False), (None, False),
])  # fmt: skip
def test_api_key_conforms_is_exactly_20_to_32_letters_or_digits(value, ok):
    assert api_key_conforms(value) is ok


def test_every_value_is_registered_for_redaction(store):
    store.set("app.a", VALUE, kind="token")
    assert VALUE not in redaction.redact(f"leak {VALUE}")
    redaction.reset()
    assert store.get("app.a").reveal() == VALUE
    assert VALUE not in redaction.redact(f"leak {VALUE}")
    redaction.reset()
    gen = store.generate("app.b", kind="token").reveal()
    assert gen not in redaction.redact(f"leak {gen}")


def test_short_value_warns_without_value(store, caplog):
    with caplog.at_level(logging.WARNING, logger="stackhull.core.secrets"):
        store.set("app.short", "xqz", kind="password")
    assert "app.short" in caplog.text
    assert "xqz" not in caplog.text


def test_get_tightens_wide_file(store, state_dir):
    if os.name != "posix":
        pytest.skip("POSIX modes")
    store.set("app.key", VALUE, kind="token")
    os.chmod(state_dir.secrets / "app.key", 0o644)
    store.get("app.key")
    assert stat.S_IMODE((state_dir.secrets / "app.key").stat().st_mode) == 0o600
