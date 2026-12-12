"""``cs stalwart upgrade [--dry-run] [--rollback]`` (through the local API)."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, run_with

from stackhull.apps.stalwart_upgrade import PHRASE, ROLLBACK_PHRASE
from stackhull.cli import commands

JOB = {("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
       ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})]}  # fmt: skip
REFUSAL = {"code": "not_installed", "message": "Stalwart is not installed", "fix": "a fresh install takes 1.x directly"}


def pre(*refusals):
    return {"ok": not refusals, "refusals": list(refusals), "data_bytes": 1000,
            "free_bytes": 10**9, "arch": "amd64", "domain": "example.com", "phrase": PHRASE,
            "rollback_phrase": ROLLBACK_PHRASE, "last": None}  # fmt: skip


def fake(*refusals, post=None):
    routes = {("GET", "/api/stalwart/upgrade/preflight"): [jdoc(pre(*refusals))], **JOB}
    if post:
        routes[("POST", post)] = [jdoc({"job_id": 7}, 202)]
    return Fake(routes)


@pytest.fixture(autouse=True)
def tty(monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: False)


def test_dry_run_prints_every_refusal_with_its_fix_and_posts_nothing(cli, capsys):
    t = fake(REFUSAL)
    assert run_with(cli, t, "stalwart", "upgrade", "--dry-run") == 2
    out = capsys.readouterr().out
    assert "REFUSED" in out and REFUSAL["message"] in out and REFUSAL["fix"] in out
    assert t.paths("POST") == []
    t = fake()
    assert run_with(cli, t, "stalwart", "upgrade", "--dry-run", "--json") == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_a_refused_preflight_stops_the_upgrade(cli, capsys):
    t = fake(REFUSAL, post="/api/stalwart/upgrade")
    assert run_with(cli, t, "stalwart", "upgrade", "--confirm", PHRASE) == 2
    assert REFUSAL["fix"] in capsys.readouterr().out and t.paths("POST") == []


def test_yes_and_a_wrong_phrase_post_nothing(cli, capsys):
    t = fake(post="/api/stalwart/upgrade")
    assert run_with(cli, t, "stalwart", "upgrade", "--yes") == 2
    assert "--yes is refused" in capsys.readouterr().err
    assert run_with(cli, fake(), "stalwart", "upgrade", "--confirm", "yes") == 2
    assert PHRASE in capsys.readouterr().err
    assert run_with(cli, fake(), "stalwart", "upgrade") == 2  # no phrase, no TTY
    assert t.paths("POST") == []


def test_the_upgrade_posts_the_phrase_and_follows_the_job(cli, capsys):
    t = fake(post="/api/stalwart/upgrade")
    assert run_with(cli, t, "stalwart", "upgrade", "--confirm", PHRASE) == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": PHRASE}
    assert "job 7 succeeded" in capsys.readouterr().out


def test_the_rollback_warns_that_mail_is_lost_and_posts_its_phrase(cli, capsys):
    t = fake(REFUSAL, post="/api/stalwart/upgrade/rollback")  # a refused preflight does not block a rollback
    assert run_with(cli, t, "stalwart", "upgrade", "--rollback", "--confirm", ROLLBACK_PHRASE) == 0
    assert "lost" in capsys.readouterr().err
    assert t.paths("POST") == ["/api/stalwart/upgrade/rollback"]
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": ROLLBACK_PHRASE}


def test_dry_run_and_rollback_are_exclusive(cli, capsys):
    t = fake()
    assert run_with(cli, t, "stalwart", "upgrade", "--dry-run", "--rollback") == 2
    assert "not allowed" in capsys.readouterr().err and t.calls == []
