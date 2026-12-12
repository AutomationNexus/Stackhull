"""WP-54a: ``cs backup encryption status|on|off``, ``cs backup recovery-key [--ack]`` and ``run --pin --label``.

The recovery key is a credential: the CLI prints it only when asked, and the ack row (or the log)
never carries it.
"""

from __future__ import annotations

import json
import logging

import pytest
from _cli_helpers import configure
from test_cli_client import Fake, data, jdoc, job_doc, run_with

from stackhull.backups import keys

RUN = ("POST", "/api/backups/run")
EVENTS = ("GET", "/api/jobs/7/events")
JOB = ("GET", "/api/jobs/7")


@pytest.fixture
def env(cli):
    configure(cli.build())
    return cli


def test_status_reports_the_setting_and_the_key(env, capsys):
    assert env.run("backup", "encryption", "status") == 0
    out = capsys.readouterr().out
    assert "encryption: on, AES-256-GCM (see docs/updates-and-backups.md)" in out
    assert "key id" not in out  # no key exists yet, so there is nothing to name


def test_on_shows_a_new_key_once_and_off_keeps_it(env, capsys):
    root = env.rt.paths.root
    assert env.run("backup", "encryption", "off") == 0  # a fresh install starts out on (ADR-067)
    assert "the key is kept" not in capsys.readouterr().out  # there was no key yet
    assert env.run("backup", "encryption", "on") == 0
    first = capsys.readouterr().out
    key = keys.load(root)
    assert key is not None and keys.recovery_text(key) in first
    assert "cs backup recovery-key --ack" in first
    assert env.run("backup", "encryption", "on") == 0
    assert "save this recovery key" not in capsys.readouterr().out
    assert env.run("backup", "encryption", "off") == 0
    out = capsys.readouterr().out
    assert "encryption: off (see docs/updates-and-backups.md)" in out and "the key is kept" in out
    assert keys.load(root) == key


def test_recovery_key_prints_it_and_the_ack_names_only_its_id(env, capsys, caplog):
    root = env.rt.paths.root
    assert env.run("backup", "encryption", "on") == 0
    capsys.readouterr()
    with caplog.at_level(logging.DEBUG):
        assert env.run("backup", "recovery-key", "--ack") == 0
    key = keys.load(root)
    out = capsys.readouterr().out
    assert keys.recovery_text(key) in out and "acknowledged" in out
    (row,) = env.rt.db.connection().execute(
        "SELECT * FROM activity WHERE action = ?", (keys.ACK_ACTION,)).fetchall()  # fmt: skip
    assert row["target"] == keys.key_id(key)
    dump = " ".join(str(tuple(r)) for r in env.rt.db.connection().execute("SELECT * FROM activity"))
    forms = (keys.recovery_text(key), keys.recovery_text(key).replace("-", ""), key.hex())
    assert not any(f in dump or f in caplog.text for f in forms)
    assert env.run("backup", "encryption", "status") == 0
    assert "recovery key saved" in capsys.readouterr().out


def test_a_missing_key_is_reported_without_a_key_material_line(env, capsys):
    assert env.run("backup", "recovery-key") == 1
    assert "no backup key" in capsys.readouterr().err


def test_run_passes_pin_and_label(cli):
    f = Fake({RUN: [jdoc({"job_id": 7}, 202)],
              EVENTS: [(200, data({"type": "status", "status": "succeeded"}))],
              JOB: [jdoc(job_doc(status="succeeded"))]})  # fmt: skip
    assert run_with(cli, f, "backup", "run", "--pin", "--label", "pre-x") == 0
    assert json.loads(f.calls[0][3]) == {"pinned": True, "label": "pre-x"}
