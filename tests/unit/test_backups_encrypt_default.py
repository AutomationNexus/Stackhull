"""Encryption is on by default, and migration ``0540`` keeps an existing install off.

``SettingsStore.get`` returns the model defaults when a group has no row, so the default flip alone
would encrypt an install that was set up before this WP, with no key ever shown. ``0540`` pins
``encrypt: false`` on exactly that state and writes nothing on a fresh database.
"""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, USER, Browser

from stackhull.backups import keys, run
from stackhull.core import auth as core
from stackhull.core.db import Database, load_migrations
from stackhull.core.settings import BackupsSettings, Retention, SettingsStore

ALL = load_migrations()
BEFORE = [m for m in ALL if m[0] < 540]
SQL = dict(ALL)[540]
TS = "2026-01-01T00:00:00Z"


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate(BEFORE)  # everything before 0540, as an install that was set up earlier would have
    yield d
    d.close()


def set_up(d):
    """An install that already has its admin (the state ``0540`` keys on)."""
    d.connection().execute(
        "INSERT INTO admin(id, username, argon2id_hash, password_changed_at) VALUES (1, ?, 'x', ?)",
        ("admin", TS))  # fmt: skip


def store_row(d):
    r = d.connection().execute("SELECT value_json FROM settings WHERE key = 'backups'").fetchone()
    return None if r is None else json.loads(r[0])


def test_a_set_up_install_pins_exactly_encrypt_false(db):
    set_up(db)
    assert db.migrate() == [540, 620, 670, 1590, 1870, 1890, 1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    assert store_row(db) == {"encrypt": False}  # nothing else: other fields keep following the code
    got = SettingsStore(db).get("backups")
    defaults = BackupsSettings()
    assert got.encrypt is False
    assert (got.schedule, got.retention, got.include_manager_db) == (
        defaults.schedule, Retention(), defaults.include_manager_db)


def test_a_row_without_an_encrypt_key_gets_false_and_keeps_what_it_stored(db):
    set_up(db)
    db.connection().execute("INSERT INTO settings VALUES ('backups', ?, ?)",
                            (json.dumps({"schedule": None, "include_manager_db": False}), TS))  # fmt: skip
    db.migrate()
    assert store_row(db) == {"schedule": None, "include_manager_db": False, "encrypt": False}
    got = SettingsStore(db).get("backups")
    assert got.encrypt is False and got.schedule is None and got.include_manager_db is False


def test_a_stored_encrypt_true_is_never_overwritten(db):
    set_up(db)
    db.connection().execute("INSERT INTO settings VALUES ('backups', ?, ?)",
                            (json.dumps({"encrypt": True}), TS))  # fmt: skip
    db.migrate()
    assert store_row(db) == {"encrypt": True}
    assert SettingsStore(db).get("backups").encrypt is True


def test_a_fresh_database_gets_no_row_so_the_new_default_applies(db):
    assert db.migrate() == [540, 620, 670, 1590, 1870, 1890, 1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    assert store_row(db) is None
    assert SettingsStore(db).load().backups.encrypt is True


@pytest.mark.parametrize("stored", [None, {"encrypt": True}, {"schedule": None}])
def test_applying_540_twice_changes_nothing(db, stored):
    set_up(db)
    if stored is not None:
        db.connection().execute("INSERT INTO settings VALUES ('backups', ?, ?)", (json.dumps(stored), TS))
    db.migrate()
    once = store_row(db)
    db.connection().executescript(SQL)  # the data migration alone, a second time
    assert store_row(db) == once


@pytest.mark.usefixtures("cheap_hash")
def test_setup_creates_the_key_and_the_first_set_is_encrypted(cli):
    api = make_api(cli)
    assert keys.load(api.rt.paths.root) is None and api.rt.store.get("backups").encrypt is True
    token = core.issue_setup_token(api.rt.db)
    r = Browser(api).post("/api/auth/setup", {"token": token, "username": USER, "password": PASSWORD})
    assert r.status_code == 200
    key = keys.load(api.rt.paths.root)  # created after the admin row committed
    assert key is not None and len(key) == keys.SIZE
    params = {"apps": [], "pinned": False, "label": None, "actor": "operator"}
    assert api.rt.runner.run_inline(run.KIND, params, actor="operator").status == "succeeded"
    (row,) = run.list_sets(api.rt)
    assert (row["encrypted"], row["key_id"]) == (True, keys.key_id(key))


@pytest.mark.usefixtures("cheap_hash")
def test_a_setup_whose_key_cannot_be_made_still_succeeds_and_logs_no_key(cli, monkeypatch, caplog):
    api = make_api(cli)

    def boom(state):
        raise OSError("synthetic disk full")

    monkeypatch.setattr(keys, "ensure", boom)
    token = core.issue_setup_token(api.rt.db)
    r = Browser(api).post("/api/auth/setup", {"token": token, "username": USER, "password": PASSWORD})
    assert r.status_code == 200 and api.rt.store.get("backups").encrypt is True
    assert "backups.key was not created" in caplog.text and "OSError" in caplog.text
    assert keys.load(api.rt.paths.root) is None
