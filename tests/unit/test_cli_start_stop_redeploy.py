"""``cs start``, ``cs stop`` and ``cs redeploy`` through the local API."""

from __future__ import annotations

import pytest
from test_cli_client import Fake, data, job_doc, jdoc, run_with

from stackhull.cli import commands

VERBS = (("start", []), ("stop", ["--yes"]), ("redeploy", []), ("restart", []))


ALONE = {"app": "a", "required_by": [], "linked_by": [], "confirm_required": False}
NEEDED = {**ALONE, "linked_by": ["sonarr", "radarr"], "confirm_required": True}


def route(verb: str, app: str = "a") -> tuple[str, str]:
    """The API route one verb posts to (a confirmed stop and restart carry ``?confirm=true``)."""
    confirm = "?confirm=true" if verb == "stop" else ""
    return ("POST", f"/api/apps/{app}/{verb}{confirm}")


DEPS = ("GET", "/api/apps/a/dependents")


def accepted(verb: str) -> dict:
    """A fake client that accepts the job and nothing more (enough for ``--no-wait``)."""
    return {route(verb): [jdoc({"job_id": 7}, 202)], DEPS: [jdoc(ALONE)]}


def followed(verb: str) -> dict:
    """A fake client whose job 7 streams to ``succeeded``."""
    return {
        **accepted(verb),
        ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status="succeeded"))],
    }


@pytest.mark.parametrize(("verb", "extra"), VERBS)
def test_each_verb_posts_its_route_and_follows_the_job(cli, capsys, verb, extra):
    fake = Fake(followed(verb))
    assert run_with(cli, fake, verb, "a", *extra) == 0
    assert fake.paths("POST") == [route(verb)[1]]
    out = capsys.readouterr().out
    assert f"job 7: app.{verb} a" in out and "job 7 succeeded" in out


@pytest.mark.parametrize(("verb", "extra"), VERBS)
def test_no_wait_prints_the_job_id(cli, capsys, verb, extra):
    fake = Fake(accepted(verb))
    assert run_with(cli, fake, verb, "a", *extra, "--no-wait") == 0
    assert capsys.readouterr().out.strip() == "7"
    assert fake.paths("POST") == [route(verb)[1]]


@pytest.mark.parametrize(("verb", "extra"), VERBS)
def test_an_unknown_app_is_a_usage_error(cli, capsys, verb, extra):
    body = {"code": "not_found", "message": "unknown app nope"}
    fake = Fake({route(verb, "nope"): [jdoc(body, 404)], ("GET", "/api/apps/nope/dependents"): [jdoc(body, 404)]})
    assert run_with(cli, fake, verb, "nope", *extra) == 2
    assert "unknown app 'nope'" in capsys.readouterr().err


def test_a_refused_action_prints_the_servers_message(cli, capsys):
    busy = {"code": "job_conflict", "message": "a job is already running for a"}
    fake = Fake({route("start"): [jdoc(busy, 409)]})
    assert run_with(cli, fake, "start", "a") == 1
    assert "a job is already running for a" in capsys.readouterr().err


def test_stop_off_a_terminal_without_yes_refuses_and_posts_nothing(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "stop", "a") == 2
    assert "stop a is destructive: pass --yes to confirm" in capsys.readouterr().err
    assert fake.calls == []  # no request at all


@pytest.mark.parametrize("answer", ["y", "yes", "YES"])
def test_stop_on_a_terminal_posts_after_yes(cli, capsys, monkeypatch, answer):
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or answer)
    fake = Fake(accepted("stop"))
    assert run_with(cli, fake, "stop", "a", "--no-wait") == 0
    assert "Stop a? [y/N]" in capsys.readouterr().out
    assert fake.paths("POST") == ["/api/apps/a/stop?confirm=true"]


@pytest.mark.parametrize("answer", ["n", "", "no"])
def test_stop_on_a_terminal_declines_and_posts_nothing(cli, capsys, monkeypatch, answer):
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or answer)
    fake = Fake({DEPS: [jdoc(ALONE)]})
    assert run_with(cli, fake, "stop", "a") == 2
    assert "cancelled" in capsys.readouterr().err
    assert fake.paths("POST") == []


def test_stop_on_a_terminal_treats_eof_as_no(cli, capsys, monkeypatch):
    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", eof)
    fake = Fake({DEPS: [jdoc(ALONE)]})
    assert run_with(cli, fake, "stop", "a") == 2
    assert "cancelled" in capsys.readouterr().err
    assert fake.paths("POST") == []


@pytest.mark.parametrize("verb", ["start", "redeploy"])
def test_start_and_redeploy_never_ask(cli, monkeypatch, verb):
    def refuse(prompt=""):
        raise AssertionError("this verb must not prompt")

    monkeypatch.setattr("builtins.input", refuse)
    fake = Fake(accepted(verb))
    assert run_with(cli, fake, verb, "a", "--no-wait") == 0
    assert fake.paths("POST") == [route(verb)[1]]


def test_stop_with_yes_posts_confirm_true(cli):
    fake = Fake(accepted("stop"))
    assert run_with(cli, fake, "stop", "a", "--yes", "--no-wait") == 0
    assert fake.paths("POST") == ["/api/apps/a/stop?confirm=true"]


def test_stop_names_the_dependents_in_the_prompt(cli, capsys, monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or "y")
    fake = Fake({**accepted("stop"), DEPS: [jdoc(NEEDED)]})
    assert run_with(cli, fake, "stop", "a", "--no-wait") == 0
    assert "Stop a? It is needed by: sonarr, radarr (links). [y/N]" in capsys.readouterr().out


def test_restart_with_dependents_off_a_terminal_refuses_with_2(cli, capsys):
    fake = Fake({DEPS: [jdoc(NEEDED)]})
    assert run_with(cli, fake, "restart", "a") == 2
    assert "needed by: sonarr, radarr (links)" in capsys.readouterr().err
    assert fake.paths("POST") == []


def test_restart_with_dependents_and_yes_posts_confirm_true(cli):
    fake = Fake({DEPS: [jdoc(NEEDED)], ("POST", "/api/apps/a/restart?confirm=true"): [jdoc({"job_id": 7}, 202)]})
    assert run_with(cli, fake, "restart", "a", "--yes", "--no-wait") == 0


def test_restart_with_dependents_on_a_terminal_can_be_declined(cli, capsys, monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    fake = Fake({DEPS: [jdoc(NEEDED)]})
    assert run_with(cli, fake, "restart", "a") == 2
    assert fake.paths("POST") == []


def test_restart_without_dependents_posts_with_no_prompt(cli, monkeypatch):
    def refuse(prompt=""):
        raise AssertionError("no dependents, no prompt")

    monkeypatch.setattr("builtins.input", refuse)
    fake = Fake({DEPS: [jdoc(ALONE)], ("POST", "/api/apps/a/restart"): [jdoc({"job_id": 7}, 202)]})
    assert run_with(cli, fake, "restart", "a", "--no-wait") == 0
    assert fake.paths("POST") == ["/api/apps/a/restart"]


@pytest.mark.parametrize("verb", ["stop", "restart"])
def test_yes_always_sends_confirm_even_when_the_preview_is_empty(cli, verb):
    fake = Fake({DEPS: [jdoc(ALONE)], ("POST", f"/api/apps/a/{verb}?confirm=true"): [jdoc({"job_id": 7}, 202)]})
    assert run_with(cli, fake, verb, "a", "--yes", "--no-wait") == 0
    assert fake.paths("POST") == [f"/api/apps/a/{verb}?confirm=true"]
