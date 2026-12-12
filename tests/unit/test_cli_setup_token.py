"""``cs setup --issue-token`` and ``--reset-admin``."""

from __future__ import annotations

import hashlib
import logging
import os

import pytest
from _auth_helpers import PASSWORD, USER

from stackhull.cli import commands
from stackhull.core import auth as core

pytestmark = pytest.mark.usefixtures("cheap_hash")


def _token(capsys) -> str:
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln and " " not in ln]
    assert len(lines) == 1  # one token, alone on its line
    return lines[0]


def _rows(rt, table):
    return rt.db.connection().execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608


def test_issue_token_prints_one_token_and_stores_only_its_hash(cli, capsys, caplog):
    rt = cli.build()
    caplog.set_level(logging.DEBUG)
    assert cli.run("setup", "--issue-token") == 0
    out = capsys.readouterr()
    token = [ln for ln in out.out.splitlines() if ln and " " not in ln]
    assert len(token) == 1 and "127.0.0.1" in out.out
    rows = _rows(rt, "setup_tokens")
    assert [r["token_hash"] for r in rows] == [hashlib.sha256(token[0].encode()).hexdigest()]
    assert token[0] not in caplog.text and token[0] not in str(_rows(rt, "activity")[-1]["detail_json"])


def test_the_panel_url_hint_uses_the_domain_when_set(cli, capsys):
    rt = cli.build()
    rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    assert cli.run("setup", "--issue-token") == 0
    assert "https://cs.example.com/" in capsys.readouterr().out


def test_issue_token_refuses_when_an_admin_exists(cli, capsys):
    rt = cli.build()
    core.consume_setup_token(rt.db, core.issue_setup_token(rt.db), USER, core.hash_password(PASSWORD))
    assert cli.run("setup", "--issue-token") == 1
    assert "already exists" in capsys.readouterr().err and _rows(rt, "setup_tokens") == []


def test_reset_admin_needs_confirmation(cli, capsys, monkeypatch):
    rt = cli.build()
    core.consume_setup_token(rt.db, core.issue_setup_token(rt.db), USER, core.hash_password(PASSWORD))
    assert cli.run("setup", "--reset-admin") == 2  # not a terminal, no --yes
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.run("setup", "--reset-admin") == 2
    assert core.admin_row(rt.db) is not None and "nothing was changed" in capsys.readouterr().out


def test_reset_admin_with_yes_deletes_admin_and_sessions(cli, capsys, caplog):
    rt = cli.build()
    core.consume_setup_token(rt.db, core.issue_setup_token(rt.db), USER, core.hash_password(PASSWORD))
    core.SessionStore(rt.db).create_pair(ttl=3600, sso=True, ip="127.0.0.1", ua=None)
    caplog.set_level(logging.DEBUG)
    assert cli.run("setup", "--reset-admin", "--yes") == 0
    token = _token(capsys)
    assert core.admin_row(rt.db) is None and _rows(rt, "sessions") == []
    assert len(_rows(rt, "setup_tokens")) == 1 and token not in caplog.text
    actions = [r["action"] for r in _rows(rt, "activity")]
    assert "auth.admin_reset" in actions and "auth.setup_token_issued" in actions


@pytest.mark.linux
def test_a_full_setup_ends_with_a_token_and_prints_the_network_lines_once(cli, tmp_path, capsys, monkeypatch):
    from stackhull.storage import preflight

    monkeypatch.setattr(preflight, "_free", lambda path: (10**12, 10**13))
    monkeypatch.setattr(os, "chown", lambda *a, **k: None, raising=False)
    rt = cli.build()
    roots = [f"--config-root={(tmp_path / 'cfg').as_posix()}", f"--data-root={(tmp_path / 'data').as_posix()}"]
    assert cli.run("setup", "--yes", "--v6-mode", "off", *roots) == 0
    out = capsys.readouterr().out
    assert out.count("layout: ") == 1 and out.count(f"network {rt.settings.network.name}: ") == 1
    assert len(_rows(rt, "setup_tokens")) == 1
