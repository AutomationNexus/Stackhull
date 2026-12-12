"""``cs migrate --apply | --rollback | --finalize | --status`` (through the local API)."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, run_with

from stackhull.cli import commands
from stackhull.migrate.dryrun import OPERATOR_PRECONDITION
from stackhull.migrate.steps.s00_preconditions import PHRASE

JOB = {("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
       ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})]}  # fmt: skip


def fake(verb):
    return Fake({("POST", f"/api/migrate/{verb}"): [jdoc({"job_id": 7}, 202)], **JOB})


@pytest.fixture(autouse=True)
def tty(monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: False)


def test_apply_prints_the_four_preconditions_before_the_phrase_check(cli, capsys):
    t = fake("apply")
    assert run_with(cli, t, "migrate", "--apply") == 2  # no phrase, no TTY
    out = capsys.readouterr()
    for item in OPERATOR_PRECONDITION:
        assert item in out.out
    assert len(OPERATOR_PRECONDITION) == 4
    assert PHRASE in out.err and t.paths("POST") == []


def test_apply_with_confirm_posts_the_phrase_and_follows_the_job(cli, capsys):
    t = fake("apply")
    assert run_with(cli, t, "migrate", "--apply", "--confirm", PHRASE) == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": PHRASE}
    out = capsys.readouterr().out
    assert OPERATOR_PRECONDITION[0] in out and "job 7 succeeded" in out


def test_yes_is_refused_for_every_verb(cli, capsys):
    for verb in ("--apply", "--rollback", "--finalize"):
        t = fake("apply")
        assert run_with(cli, t, "migrate", verb, "--yes") == 2
        assert "--yes is refused" in capsys.readouterr().err and t.paths("POST") == []


def test_a_wrong_phrase_posts_nothing(cli, capsys):
    t = fake("rollback")
    assert run_with(cli, t, "migrate", "--rollback", "--confirm", "yes") == 2
    assert t.paths("POST") == []


def test_rollback_and_finalize_phrases(cli, capsys):
    t = fake("rollback")
    assert run_with(cli, t, "migrate", "--rollback", "--confirm", "roll back migration") == 0
    t = fake("finalize")
    assert run_with(cli, t, "migrate", "--finalize", "--confirm", "finalize migration", "--move-panel-port") == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": "finalize migration", "move_panel_port": True}


def test_status_prints_the_window_and_json_is_the_api_body(cli, capsys):
    body = {"state": "applied", "operator_precondition": [], "steps": [{"id": "s0", "title": "preconditions", "state": "done"}],
            "window": {"applied_at": "2026-10-20T00:00:00+00:00", "days_since": 9, "recommended_days": 7, "overdue": True}}  # fmt: skip
    t = Fake({("GET", "/api/migrate/status"): [jdoc(body)]})
    assert run_with(cli, t, "migrate", "--status") == 0
    out = capsys.readouterr().out
    assert "applied" in out and "day 10 of 7" in out and "OVERDUE" in out
    t = Fake({("GET", "/api/migrate/status"): [jdoc(body)]})
    assert run_with(cli, t, "migrate", "--status", "--json") == 0
    assert json.loads(capsys.readouterr().out)["state"] == "applied"
