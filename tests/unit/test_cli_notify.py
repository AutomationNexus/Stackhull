"""``cs notify`` channels and events through the local API."""

from __future__ import annotations

import getpass
import io
import json
import logging

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull.cli import commands
from stackhull.notify.channels import KINDS

BASE = "/api/notifications"
TOPIC = "notify-topic-1"
TOKEN = "notify-token-2"
ARG_VALUE = "notify-argument-3"


def channel(cid="ch", kind="ntfy", config=None, events=("app.update_failed",), enabled=True, last=None):
    secrets = {f: {"set": True} for f in KINDS[kind][0]}
    return {"id": cid, "kind": kind, "config": config if config is not None else {"server": "https://ntfy.example.com"},
            "events": list(events), "enabled": enabled, "secrets": secrets, "last_result": last}  # fmt: skip


def body(fake, method):
    return [json.loads(b) if b else None for m, _, _, b in fake.calls if m == method]


def stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def no_value_anywhere(capsys, caplog, *values):
    out, err = capsys.readouterr()
    logged = caplog.text + "".join(r.getMessage() for r in caplog.records)
    for v in values:
        assert v not in out and v not in err and v not in logged
    return out, err


@pytest.fixture(autouse=True)
def _logs(caplog):
    caplog.set_level(logging.DEBUG)


# -- read verbs ---------------------------------------------------------------------------


def test_list_shows_secrets_as_set_and_the_last_result_as_its_class(cli, capsys):
    rows = [channel("a", last={"ts": "t", "ok": False, "error_class": "timeout", "status": None}),
            channel("b", kind="discord", config={}, enabled=False, last={"ts": "t", "ok": True,
                                                                         "error_class": None, "status": 204})]  # fmt: skip
    rows[1]["secrets"]["webhook"]["set"] = False
    fake = Fake({("GET", f"{BASE}/channels"): [jdoc(rows)]})
    assert run_with(cli, fake, "notify", "channels", "list") == 0
    out = capsys.readouterr().out.splitlines()
    assert "[topic set, token set]" in out[0] and "last=error timeout" in out[0] and "enabled" in out[0]
    assert "[webhook unset]" in out[1] and "last=ok" in out[1] and "disabled" in out[1]


@pytest.mark.parametrize(("argv", "path", "doc"), [
    (["channels", "list"], "/channels", [channel()]),
    (["channels", "show", "ch"], "/channels/ch", channel()),
    (["events"], "/events", [{"name": "app.update_failed", "severity": "error", "default_on": True}]),
])  # fmt: skip
def test_json_prints_the_api_body_unchanged(cli, capsys, argv, path, doc):
    fake = Fake({("GET", BASE + path): [jdoc(doc)]})
    assert run_with(cli, fake, "notify", *argv, "--json") == 0
    assert json.loads(capsys.readouterr().out) == doc


def test_show_and_events_tables(cli, capsys):
    fake = Fake({("GET", f"{BASE}/channels/ch"): [jdoc(channel())],
                 ("GET", f"{BASE}/events"): [jdoc([{"name": "backup.failed", "severity": "error",
                                                    "default_on": True}])]})  # fmt: skip
    assert run_with(cli, fake, "notify", "channels", "show", "ch") == 0
    out = capsys.readouterr().out
    assert "config: server=https://ntfy.example.com" in out and "secret fields: topic set, token set" in out
    assert "last result: -" in out
    assert run_with(cli, fake, "notify", "events") == 0
    assert capsys.readouterr().out.split() == ["backup.failed", "error", "default_on=true"]


def test_an_unknown_channel_is_a_usage_error(cli, capsys):
    fake = Fake({("GET", f"{BASE}/channels/nope"): [jdoc({"code": "not_found", "message": "no such channel"}, 404)]})
    assert run_with(cli, fake, "notify", "channels", "show", "nope") == 2
    assert "unknown channel 'nope'" in capsys.readouterr().err


# -- secrets: never an argument -----------------------------------------------------------


@pytest.mark.parametrize("verb", ["add", "edit"])
@pytest.mark.parametrize("given", [f"topic={ARG_VALUE}", "topic="])
def test_a_secret_value_given_as_an_argument_is_refused_unechoed_before_any_request(cli, capsys, caplog,
                                                                                    verb, given):  # fmt: skip
    fake = Fake({})
    kind = ["--kind", "ntfy"] if verb == "add" else []
    assert run_with(cli, fake, "notify", "channels", verb, "ch", *kind, "--secret", given) == 2
    _, err = no_value_anywhere(capsys, caplog, ARG_VALUE)
    assert "(NAME topic)" in err
    assert fake.calls == []


@pytest.mark.parametrize("verb", ["add", "edit"])
@pytest.mark.parametrize("key", sorted({f for secrets, _, _ in KINDS.values() for f in secrets}))
def test_a_secret_field_in_config_is_refused_unechoed(cli, capsys, caplog, verb, key):
    fake = Fake({})
    kind = ["--kind", "ntfy"] if verb == "add" else []
    assert run_with(cli, fake, "notify", "channels", verb, "ch", *kind, "--config", f"{key}={ARG_VALUE}") == 2
    _, err = no_value_anywhere(capsys, caplog, ARG_VALUE)
    assert f"(NAME {key})" in err and "****" not in err
    assert fake.calls == []


def test_no_kind_has_a_public_field_named_like_a_secret_field():
    secret = {f for secrets, _, _ in KINDS.values() for f in secrets}
    assert not secret & {f for _, _, public in KINDS.values() for f in public}


def test_a_bare_secret_name_off_a_terminal_is_refused(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "ntfy", "--secret", "topic") == 2
    assert "(NAME topic)" in capsys.readouterr().err and fake.calls == []


def test_secrets_from_stdin_are_read_in_order_with_only_the_line_ending_stripped(cli, monkeypatch, capsys, caplog):
    fake = Fake({("POST", f"{BASE}/channels"): [jdoc(channel(), 201)]})
    stdin(monkeypatch, f"{TOKEN}\r\n {TOPIC} \n")
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "ntfy",
                    "--secret", "token=-", "--secret", "topic=-") == 0  # fmt: skip
    assert body(fake, "POST")[0]["secrets"] == {"token": TOKEN, "topic": f" {TOPIC} "}
    no_value_anywhere(capsys, caplog, TOPIC, TOKEN)


@pytest.mark.parametrize("text", ["", "\n", "\r\n"])
def test_an_empty_stdin_value_is_refused_before_any_request(cli, monkeypatch, capsys, text):
    fake = Fake({})
    stdin(monkeypatch, text)
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "ntfy", "--secret", "topic=-") == 2
    assert "empty" in capsys.readouterr().err and fake.calls == []


def test_an_unknown_or_repeated_secret_name_is_refused(cli, monkeypatch, capsys):
    fake = Fake({})
    stdin(monkeypatch, f"{TOPIC}\n")
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "discord", "--secret", "topic=-") == 2
    assert "unknown secret field(s) topic" in capsys.readouterr().err
    argv = ["--secret", "topic=-", "--secret", "topic=-"]
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "ntfy", *argv) == 2
    assert "given twice" in capsys.readouterr().err and fake.calls == []


def test_a_missing_required_secret_is_refused_off_a_terminal_and_asked_on_one(cli, monkeypatch, capsys, caplog):
    fake = Fake({("POST", f"{BASE}/channels"): [jdoc(channel("ch", "discord", {}), 201)]})
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "discord") == 2
    assert "(NAME webhook)" in capsys.readouterr().err and fake.calls == []
    prompts = []
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: prompts.append(prompt) or TOKEN)
    assert run_with(cli, fake, "notify", "channels", "add", "ch", "--kind", "discord") == 0
    assert prompts == ["ch webhook: "] and body(fake, "POST")[0]["secrets"] == {"webhook": TOKEN}
    no_value_anywhere(capsys, caplog, TOKEN)


def test_a_bare_secret_name_on_a_terminal_asks_with_echo_off(cli, monkeypatch, capsys, caplog):
    fake = Fake({("GET", f"{BASE}/channels/ch"): [jdoc(channel())], ("PUT", f"{BASE}/channels/ch"): [jdoc(channel())]})
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(getpass, "getpass", lambda prompt: TOKEN)
    assert run_with(cli, fake, "notify", "channels", "edit", "ch", "--secret", "token") == 0
    assert body(fake, "PUT")[0]["secrets"] == {"token": TOKEN}
    no_value_anywhere(capsys, caplog, TOKEN)


# -- add: config conversion ---------------------------------------------------------------


def test_port_is_the_only_integer_field():
    assert "port" in KINDS["smtp"][2]


def test_port_is_sent_as_an_integer_and_everything_else_as_a_string(cli, monkeypatch):
    doc = channel("mail", "smtp", {"host": "smtp.example.com"})
    fake = Fake({("POST", f"{BASE}/channels"): [jdoc(doc, 201)]})
    stdin(monkeypatch, f"{TOKEN}\n")
    argv = ["--config", "host=smtp.example.com", "--config", "port=587", "--config", "from=a@example.com",
            "--config", "to=b@example.com", "--config", "username=0123", "--event", "backup.failed",
            "--secret", "password=-", "--disabled"]  # fmt: skip
    assert run_with(cli, fake, "notify", "channels", "add", "mail", "--kind", "smtp", *argv) == 0
    sent = body(fake, "POST")[0]
    assert sent == {"id": "mail", "kind": "smtp", "events": ["backup.failed"], "enabled": False,
                    "secrets": {"password": TOKEN},
                    "config": {"host": "smtp.example.com", "port": 587, "from": "a@example.com",
                               "to": "b@example.com", "username": "0123"}}  # fmt: skip


@pytest.mark.parametrize("port", ["abc", "5.5", "0x1f"])
def test_a_non_integer_port_is_refused_before_any_request(cli, capsys, port):
    fake = Fake({})
    assert run_with(cli, fake, "notify", "channels", "add", "m", "--kind", "smtp", "--config", f"port={port}") == 2
    assert "port must be an integer" in capsys.readouterr().err and fake.calls == []


def test_a_config_without_an_equals_sign_is_refused_unechoed(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "notify", "channels", "add", "m", "--kind", "smtp", "--config", ARG_VALUE) == 2
    assert ARG_VALUE not in capsys.readouterr().err and fake.calls == []


# -- edit: GET, merge, full PUT -----------------------------------------------------------


def test_edit_merges_onto_the_stored_channel_and_sends_only_named_secrets(cli, monkeypatch, capsys, caplog):
    stored = channel(config={"server": "https://ntfy.example.com"}, events=("app.update_failed", "backup.failed"))
    fake = Fake({("GET", f"{BASE}/channels/ch"): [jdoc(stored)], ("PUT", f"{BASE}/channels/ch"): [jdoc(stored)]})
    assert run_with(cli, fake, "notify", "channels", "edit", "ch", "--disable") == 0
    assert body(fake, "PUT")[-1] == {"kind": "ntfy", "config": {"server": "https://ntfy.example.com"},
                                     "events": ["app.update_failed", "backup.failed"], "enabled": False,
                                     "secrets": {}}  # fmt: skip
    stdin(monkeypatch, f"{TOKEN}\n")
    assert run_with(cli, fake, "notify", "channels", "edit", "ch", "--config", "server=https://n.example.com",
                    "--event", "backup.failed", "--secret", "token=-", "--enable") == 0  # fmt: skip
    assert body(fake, "PUT")[-1] == {"kind": "ntfy", "config": {"server": "https://n.example.com"},
                                     "events": ["backup.failed"], "enabled": True, "secrets": {"token": TOKEN}}  # fmt: skip
    assert run_with(cli, fake, "notify", "channels", "edit", "ch", "--config", "server=") == 0
    assert body(fake, "PUT")[-1]["config"] == {} and body(fake, "PUT")[-1]["enabled"] is True
    no_value_anywhere(capsys, caplog, TOKEN)


def test_edit_keeps_the_stored_kind_and_checks_secret_names_against_it(cli, monkeypatch, capsys):
    fake = Fake({("GET", f"{BASE}/channels/ch"): [jdoc(channel("ch", "discord", {}))]})
    stdin(monkeypatch, f"{TOKEN}\n")
    assert run_with(cli, fake, "notify", "channels", "edit", "ch", "--secret", "topic=-") == 2
    assert "this kind has: webhook" in capsys.readouterr().err and fake.paths("PUT") == []


def test_enable_and_disable_are_exclusive(cli, capsys):
    assert run_with(cli, Fake({}), "notify", "channels", "edit", "ch", "--enable", "--disable") == 2


# -- rm and test --------------------------------------------------------------------------


def test_rm_needs_yes_off_a_terminal_and_asks_on_one(cli, monkeypatch, capsys):
    fake = Fake({("DELETE", f"{BASE}/channels/ch"): [(204, [])]})
    assert run_with(cli, fake, "notify", "channels", "rm", "ch") == 2
    assert "pass --yes" in capsys.readouterr().err and fake.calls == []
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    answers = iter(["n", "y"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert run_with(cli, fake, "notify", "channels", "rm", "ch") == 2 and fake.calls == []
    assert run_with(cli, fake, "notify", "channels", "rm", "ch") == 0
    assert fake.paths("DELETE") == [f"{BASE}/channels/ch"]
    monkeypatch.setattr(commands._common, "interactive", lambda: False)
    assert run_with(cli, fake, "notify", "channels", "rm", "ch", "--yes") == 0
    assert "channel ch removed" in capsys.readouterr().out


@pytest.mark.parametrize(("sent", "code"), [
    ({"ok": True, "error_class": None, "status": 200}, 0),
    ({"ok": False, "error_class": "connect", "status": None}, 1),
])  # fmt: skip
def test_test_prints_the_send_result_and_exits_by_ok(cli, capsys, sent, code):
    fake = Fake({("POST", f"{BASE}/channels/ch/test"): [jdoc(sent)]})
    assert run_with(cli, fake, "notify", "channels", "test", "ch") == code
    out = capsys.readouterr().out
    assert f"ok: {str(sent['ok']).lower()}" in out and f"error_class: {sent['error_class'] or '-'}" in out
    assert run_with(cli, fake, "notify", "channels", "test", "ch", "--json") == code
    assert json.loads(capsys.readouterr().out) == sent


# -- the real API -------------------------------------------------------------------------


def test_a_round_trip_through_the_real_api_never_returns_the_secret(cli, monkeypatch, capsys, caplog):
    cli.build()
    stdin(monkeypatch, f"{TOPIC}\n")
    assert cli.run("notify", "channels", "add", "cs-test", "--kind", "ntfy", "--config",
                   "server=https://127.0.0.1:9", "--secret", "topic=-") == 0  # fmt: skip
    assert cli.rt.secrets.get("notify.cs-test.topic").reveal() == TOPIC
    assert cli.run("notify", "channels", "edit", "cs-test", "--disable") == 0
    assert cli.rt.secrets.get("notify.cs-test.topic").reveal() == TOPIC  # an omitted secret keeps its value
    capsys.readouterr()
    assert cli.run("notify", "channels", "show", "cs-test", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["secrets"]["topic"] == {"set": True} and doc["enabled"] is False
    assert cli.run("notify", "channels", "rm", "cs-test", "--yes") == 0
    assert not cli.rt.secrets.exists("notify.cs-test.topic")
    no_value_anywhere(capsys, caplog, TOPIC)
