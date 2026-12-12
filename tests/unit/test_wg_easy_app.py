"""wg-easy's admin password, the setting that seeds it, and the v14 import step."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from stackhull.apps.registry import Registry
from stackhull.backups.archive import archive_dir

DOCS = Path(__file__).parents[2] / "docs"
M = Registry.load().get("wg-easy")


def test_the_admin_password_is_seeded_on_the_first_start_and_is_not_rotatable():
    by = {s.name: s for s in M.secrets}
    assert set(by) == {"password"}
    password = by["password"]
    assert (password.kind, password.harvest, password.env) == ("password", "preseed", "INIT_PASSWORD")
    # INIT_PASSWORD is read only while the app sets itself up, so a new stored value would not log in
    assert password.rotatable is False


def test_the_initial_setup_is_an_editable_boolean_setting():
    by = {s.key: s for s in M.settings}
    assert set(by) == {"init_enabled"}
    setting = by["init_enabled"]
    assert (setting.env, setting.type, setting.default, setting.container) == ("INIT_ENABLED", "bool", True, "main")
    assert setting.problem(False) is None and setting.render(False) == "false"
    assert "INIT_ENABLED" not in M.containers.main.env  # the setting is the only source of the value


def test_the_migration_step_turns_the_initial_setup_off_and_back_on():
    by = {c.id: c.title for c in M.checklist}
    title = by["wg-host-dns"]
    assert "wg0.json" in title
    assert "Initial setup (INIT_ENABLED) off" in title and "turn it back on" in title
    assert len(title) <= 300  # the manifest caps a checklist title at 300 characters


def test_the_migration_step_names_the_connection_fields_the_import_leaves_empty():
    by = {c.id: c.title for c in M.checklist}
    title = by["wg-v15-connection"]
    assert "Host and Port" in title and "empty Endpoint" in title
    assert "INIT_HOST and INIT_PORT only apply to an unattended first start" in title
    assert len(title) <= 300


def test_the_operator_docs_route_the_rotation_into_the_app():
    text = " ".join((DOCS / "apps.md").read_text(encoding="utf-8").split())
    assert "cannot be rotated by StackHull" in text
    assert "not_rotatable" not in text  # the refusal is described in words, not by its API code
    assert "Account → Password" in text  # the panel's own change-password control
    assert "cli db:admin:reset" in text and "cli db:admin:reset --password" in text
    assert "at least 12 characters" in text and "clears two-factor authentication" in text
    assert "cs credentials set wg-easy password --current" in text


def test_a_backup_copies_the_database_online_without_an_undeclared_file_warning(tmp_path):
    assert M.snapshot.sqlite == ("wg-easy.db",)
    src = tmp_path / "WG-Easy"  # what the one config mount (/etc/wireguard) holds under v15
    src.mkdir()
    conn = sqlite3.connect(src / "wg-easy.db")
    conn.execute("CREATE TABLE users_table (id INTEGER PRIMARY KEY, username TEXT)")
    conn.execute("INSERT INTO users_table(username) VALUES ('admin')")
    conn.commit()
    conn.close()
    (src / "wg0.conf").write_text("[Interface]\n", encoding="utf-8")
    lines: list[str] = []
    res = archive_dir(src, tmp_path / "a.tar.gz", sqlite_globs=list(M.snapshot.sqlite), label="wg-easy",
                      log=lines.append)
    assert not [ln for ln in lines if "undeclared" in ln]
    assert res.methods == {"wg-easy.db": "online"} and res.quick_checks == {"wg-easy.db": "ok"}
    assert not res.stopped  # a consistent copy, so no stop of the VPN server
