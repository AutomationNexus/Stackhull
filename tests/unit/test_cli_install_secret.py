"""``cs install --secret`` takes a one-shot value from stdin or an echo-off prompt, never argv."""

from __future__ import annotations

import getpass
import io
import json
import logging

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull.cli import commands
from stackhull.core import redaction

CLAIM = "claim-value-1"
ARG_VALUE = "argument-value-2"
PREVIEW = ("POST", "/api/apps/plex/install/preview")
INSTALL = ("POST", "/api/apps/plex/install")


@pytest.fixture(autouse=True)
def _logs(caplog):
    caplog.set_level(logging.DEBUG)
    redaction.reset()
    yield
    redaction.reset()


def fake(one_shot=("claim",)):
    return Fake({PREVIEW: [jdoc({"missing_requires": [], "one_shot": list(one_shot)})],
                 INSTALL: [jdoc({"job_id": 7}, 202)]})  # fmt: skip


def sent(f):
    return [json.loads(b)["secrets"] for m, p, _, b in f.calls if (m, p) == INSTALL]


def no_value_anywhere(capsys, caplog, *values):
    out, err = capsys.readouterr()
    logged = caplog.text + "".join(r.getMessage() for r in caplog.records)
    for v in values:
        assert v not in out and v not in err and v not in logged
    return out, err


@pytest.mark.parametrize("given", [f"claim={ARG_VALUE}", "claim="])
def test_a_value_on_the_command_line_is_refused_unechoed_before_any_request(cli, capsys, caplog, given):
    cli.build()
    f = fake()
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", given) == 2
    _, err = no_value_anywhere(capsys, caplog, ARG_VALUE)
    assert "--secret NAME=-" in err and "--secret NAME on a terminal" in err and "(NAME claim)" in err
    assert f.calls == []


def test_a_value_from_stdin_is_sent_and_registered_for_masking(cli, monkeypatch, capsys, caplog):
    cli.build()
    f = fake()
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{CLAIM}\n"))
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", "claim=-") == 0
    assert sent(f) == [{"claim": CLAIM}]
    assert redaction.redact(f"x {CLAIM} y") == f"x {redaction.MASK} y"
    no_value_anywhere(capsys, caplog, CLAIM)


def test_an_empty_stdin_value_is_refused_and_nothing_is_installed(cli, monkeypatch, capsys):
    cli.build()
    f = fake()
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", "claim=-") == 2
    assert "empty" in capsys.readouterr().err and sent(f) == []


def test_a_bare_name_is_refused_off_a_terminal_and_asked_with_echo_off_on_one(cli, monkeypatch, capsys, caplog):
    cli.build()
    f = fake()
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", "claim") == 2
    assert "(NAME claim)" in capsys.readouterr().err and f.calls == []
    prompts = []
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or CLAIM)
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", "claim") == 0
    assert prompts == ["plex claim token: "] and sent(f) == [{"claim": CLAIM}]
    assert redaction.redact(CLAIM) == redaction.MASK
    no_value_anywhere(capsys, caplog, CLAIM)


def test_an_asked_input_not_given_is_prompted_on_a_terminal_and_masked(cli, monkeypatch, capsys, caplog):
    cli.build()
    f = fake()
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: CLAIM)
    assert run_with(cli, f, "install", "plex", "--no-wait") == 0
    assert sent(f) == [{"claim": CLAIM}] and redaction.redact(CLAIM) == redaction.MASK
    no_value_anywhere(capsys, caplog, CLAIM)


def test_an_input_whose_purpose_is_met_reads_nothing(cli, monkeypatch):
    cli.build()
    f = fake(one_shot=())
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{CLAIM}\n"))
    assert run_with(cli, f, "install", "plex", "--no-wait", "--secret", "claim=-") == 0
    assert sent(f) == [{}]
