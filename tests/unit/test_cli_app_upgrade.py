"""``cs app upgrade <app>`` (through the local API) and its ``cs stalwart upgrade`` alias."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, run_with

from stackhull.cli import commands

BASE = "/api/apps/stalwart/generation-upgrade"
JOB = {("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
       ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})]}  # fmt: skip
REFUSAL = {"code": "migration_unfinalized", "message": "a migration is open", "fix": "finalize it"}
LAST = {"id": 1, "from_generation": 0, "to_generation": 1, "from_label": "Stalwart 0.15.5", "to_label": "Stalwart 1.2.x",
        "state": "done", "phase": "done", "finished_at": "2026-11-20T00:00:00Z", "finalized_at": None,
        "rollback_phrase": "roll back stalwart", "rollback_warning": "mail since the cutover is lost",
        "rollback_available": True, "finalize_available": True, "window_remaining_seconds": 4 * 86400,
        "needs_finalize": False}  # fmt: skip


def state(last=None, hop=True):
    offered = {"from_generation": 0, "to_generation": 1, "from_label": "Stalwart 0.15.5", "to_label": "Stalwart 1.2.x"}
    return {"app": "stalwart", "generation": 0 if hop else 1, "hop": offered if hop else None,
            "keeps": ["accounts"], "loses": ["a converter gap"], "notes": ["send a test mail"],
            "notes_url": "https://example.com/notes", "phrase": "upgrade stalwart", "last_run": last,
            "running_job_id": None}  # fmt: skip


def pre(*refusals):
    return {"ok": not refusals, "refusals": list(refusals), "data_bytes": 5, "free_bytes": 10, "facts": {},
            "phrase": "upgrade stalwart", "rollback_phrase": "roll back stalwart"}  # fmt: skip


def fake(*, st=None, refusals=(), post=None):
    routes = {("GET", BASE): [jdoc(st or state())], ("GET", BASE + "/preflight"): [jdoc(pre(*refusals))], **JOB}
    if post:
        routes[("POST", post)] = [jdoc({"job_id": 7}, 202)]
    return Fake(routes)


@pytest.fixture(autouse=True)
def tty(monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: False)


def test_no_flag_prints_the_cheap_state_and_posts_nothing(cli, capsys):
    t = fake(st=state(LAST))
    assert run_with(cli, t, "app", "upgrade", "stalwart") == 0
    out = capsys.readouterr().out
    assert "generation 0" in out and "Stalwart 0.15.5 -> Stalwart 1.2.x" in out and "send a test mail" in out
    assert "https://example.com/notes" in out and "4d 0h left" in out and "--finalize" in out
    assert t.paths("POST") == [] and [p for _, p, *_ in t.calls] == [BASE]  # never the preflight


def test_state_json_and_an_app_with_no_offer(cli, capsys):
    assert run_with(cli, fake(st=state(hop=False)), "app", "upgrade", "stalwart", "--json") == 0
    assert json.loads(capsys.readouterr().out)["hop"] is None
    assert run_with(cli, fake(st=state(hop=False)), "app", "upgrade", "stalwart") == 0
    assert "no upgrade is offered" in capsys.readouterr().out


def test_dry_run_runs_the_preflight_and_shows_every_fix(cli, capsys):
    t = fake(refusals=(REFUSAL,))
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--dry-run") == 2
    out = capsys.readouterr().out
    assert "REFUSED" in out and "fix: finalize it" in out and t.paths("POST") == []
    assert run_with(cli, fake(), "app", "upgrade", "stalwart", "--dry-run", "--json") == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_the_upgrade_needs_the_phrase_and_a_clean_preflight(cli, capsys):
    t = fake(post=BASE)
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--confirm", "yes") == 2
    assert "upgrade stalwart" in capsys.readouterr().err
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--yes") == 2
    assert "--yes is refused" in capsys.readouterr().err
    refused = fake(refusals=(REFUSAL,), post=BASE)
    assert run_with(cli, refused, "app", "upgrade", "stalwart", "--confirm", "upgrade stalwart") == 2
    assert t.paths("POST") == [] and refused.paths("POST") == []
    t = fake(post=BASE)
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--confirm", "upgrade stalwart") == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": "upgrade stalwart"}
    assert "job 7 succeeded" in capsys.readouterr().out


def test_the_rollback_uses_the_runs_phrase_and_warns(cli, capsys):
    t = fake(st=state(LAST), post=BASE + "/rollback")
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--rollback", "--confirm", "roll back stalwart") == 0
    assert "mail since the cutover is lost" in capsys.readouterr().err
    assert t.paths("POST") == [BASE + "/rollback"]
    assert run_with(cli, fake(st=state(LAST)), "app", "upgrade", "stalwart", "--rollback") == 2  # no phrase, no TTY


def test_finalize_needs_the_phrase_off_a_terminal_and_asks_on_one(cli, monkeypatch):
    t = fake(post=BASE + "/finalize")
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--finalize") == 2  # no TTY, no phrase
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--finalize", "--confirm", "finalize mail") == 2
    assert t.paths("POST") == []
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--finalize", "--confirm", "finalize stalwart") == 0
    assert t.paths("POST") == [BASE + "/finalize"]
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("stackhull.cli.commands.app_upgrade.ask", lambda prompt: False)
    t = fake(post=BASE + "/finalize")
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--finalize") == 2
    assert t.paths("POST") == []
    monkeypatch.setattr("stackhull.cli.commands.app_upgrade.ask", lambda prompt: True)
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--finalize") == 0
    assert t.paths("POST") == [BASE + "/finalize"]


def test_the_modes_are_exclusive(cli, capsys):
    assert run_with(cli, fake(), "app", "upgrade", "stalwart", "--dry-run", "--finalize") == 2
    assert "not allowed" in capsys.readouterr().err


def test_the_stalwart_alias_finalizes_through_the_generic_route(cli):
    t = fake(post=BASE + "/finalize")
    assert run_with(cli, t, "stalwart", "upgrade", "--finalize", "--confirm", "finalize stalwart") == 0
    assert t.paths("POST") == [BASE + "/finalize"]


def test_dry_run_of_an_installed_app_with_no_hop_says_so_and_exits_0(cli, capsys):
    msg = "stalwart: no generation upgrade is offered (already on the latest generation)"
    body = {"code": "conflict", "message": msg, "detail": {"code": "no_upgrade_offered"}}
    t = Fake({("GET", BASE + "/preflight"): [jdoc(body, 409)]})
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--dry-run") == 0
    out = capsys.readouterr()
    assert "no generation upgrade is offered" in out.out and "unknown app" not in out.err
    t = Fake({("GET", BASE + "/preflight"): [jdoc(body, 409)]})
    assert run_with(cli, t, "app", "upgrade", "stalwart", "--dry-run", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {"app": "stalwart", "offered": False, "message": msg}


def test_dry_run_of_an_unknown_app_still_says_unknown(cli, capsys):
    body = {"code": "not_found", "message": "no generation upgrade of nope is shipped"}
    t = Fake({("GET", "/api/apps/nope/generation-upgrade/preflight"): [jdoc(body, 404)]})
    assert run_with(cli, t, "app", "upgrade", "nope", "--dry-run") == 2
    assert "unknown app 'nope'" in capsys.readouterr().err
