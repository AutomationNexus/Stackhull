"""WP-55c: ``cs credentials`` list, reveal, rotate, reharvest and set through the local API (ADR-068, S1).

The server's own ``secret.reveal`` activity row is proven by
``test_api_credentials.py::test_reveal_needs_a_fresh_reauth_and_records_the_name_only``; here ``reveal`` must call
that route and nothing else.
"""

from __future__ import annotations

import getpass
import io
import json
import logging

import pytest
from test_cli_client import Fake, data, jdoc, job_doc, run_with

from stackhull.cli import commands

CRED = "/api/apps/a/credentials"
PUT = "/api/apps/a/secrets/pw"
VALUE = "wp55c-secret-value-4"
NEW = "wp55c-new-value-5"


def followed(method, path, kind="secret.rotate", status="succeeded"):
    """A fake whose request queues job 7, which streams to ``status``."""
    doc = {"job_id": 7} if method == "POST" else {"app": "a", "secret": "pw", "action": "reset", "job_id": 7}
    return {(method, path): [jdoc(doc, 202)],
            ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": status}))],
            ("GET", "/api/jobs/7"): [jdoc({**job_doc(status=status), "kind": kind})]}  # fmt: skip


def stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def terminal(monkeypatch, answers=(), secrets=()):
    a, s = iter(answers), iter(secrets)
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(a))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(s))


def bodies(fake, method):
    return [json.loads(b) if b else None for m, _, _, b in fake.calls if m == method]


def nowhere(capsys, caplog, *values, stdout_ok=False):
    out, err = capsys.readouterr()
    logged = caplog.text + "".join(r.getMessage() for r in caplog.records)
    for v in values:
        assert v not in err and v not in logged and (stdout_ok or v not in out)
    return out, err


@pytest.fixture(autouse=True)
def _logs(caplog):
    caplog.set_level(logging.DEBUG)


# -- list ---------------------------------------------------------------------------------


LISTED = {"app": "a", "credentials": [
    {"name": "pw", "kind": "password", "harvest": "none", "rotatable": True, "set": True,
     "rotated_at": "2026-10-01T00:00:00Z", "links": [], "derived_from": None, "in_use": False},
    {"name": "api_key", "kind": "token", "harvest": "readback", "rotatable": False, "set": False,
     "rotated_at": None, "links": [{"consumer": "b", "capability": "api"}], "derived_from": None}]}  # fmt: skip


def test_list_is_a_table_of_facts(cli, capsys):
    fake = Fake({("GET", CRED): [jdoc(LISTED)]})
    assert run_with(cli, fake, "credentials", "list", "a") == 0
    head, pw, key = capsys.readouterr().out.splitlines()
    assert head.split() == ["NAME", "KIND", "HARVEST", "ROTATABLE", "SET", "STATE", "ROTATED_AT"]
    assert pw.split() == ["pw", "password", "none", "true", "set", "not", "in", "use", "2026-10-01T00:00:00Z"]
    assert key.split() == ["api_key", "token", "readback", "false", "unset", "-", "-"]


def test_list_json_is_the_api_body_unchanged(cli, capsys):
    fake = Fake({("GET", CRED): [jdoc(LISTED)]})
    assert run_with(cli, fake, "credentials", "list", "a", "--json") == 0
    assert json.loads(capsys.readouterr().out) == LISTED


def test_an_unknown_app_or_secret_prints_the_servers_words(cli, capsys):
    fake = Fake({("POST", f"{CRED}/nope/reveal"): [jdoc({"code": "not_found", "message": "a has no secret nope"}, 404)]})
    assert run_with(cli, fake, "credentials", "reveal", "a", "nope") == 2
    assert "a has no secret nope" in capsys.readouterr().err


# -- reveal -------------------------------------------------------------------------------


def test_reveal_calls_only_the_reveal_route_and_prints_only_the_value(cli, capsys, caplog):
    fake = Fake({("POST", f"{CRED}/pw/reveal"): [jdoc({"name": "pw", "value": VALUE})]})
    assert run_with(cli, fake, "credentials", "reveal", "a", "pw") == 0
    assert [(m, p) for m, p, *_ in fake.calls] == [("POST", f"{CRED}/pw/reveal")]
    out, err = nowhere(capsys, caplog, VALUE, stdout_ok=True)
    assert out == VALUE + "\n" and err == ""


def test_reveal_prints_a_value_the_redactor_knows_unmasked(cli, capsys):
    from stackhull.core.redaction import register_secret_value

    register_secret_value(VALUE)
    fake = Fake({("POST", f"{CRED}/pw/reveal"): [jdoc({"name": "pw", "value": VALUE})]})
    assert run_with(cli, fake, "credentials", "reveal", "a", "pw") == 0
    assert capsys.readouterr().out == VALUE + "\n"


# -- rotate and reharvest -----------------------------------------------------------------


def test_rotate_off_a_terminal_without_yes_is_refused_and_sends_nothing(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw") == 2
    assert "pass --yes" in capsys.readouterr().err and fake.calls == []


def test_rotate_asks_on_a_terminal(cli, monkeypatch, capsys):
    fake = Fake(followed("POST", f"{CRED}/pw/rotate"))
    terminal(monkeypatch, answers=["", "y"])
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw") == 2 and fake.calls == []
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw") == 0
    out = capsys.readouterr().out
    assert "job 7: secret.rotate a" in out and "job 7 succeeded" in out


def test_rotate_yes_follows_the_job_and_no_wait_prints_its_id(cli, capsys):
    fake = Fake(followed("POST", f"{CRED}/pw/rotate"))
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw", "--yes") == 0
    assert "job 7 succeeded" in capsys.readouterr().out
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw", "--yes", "--no-wait") == 0
    assert capsys.readouterr().out == "7\n"
    assert fake.paths("POST") == [f"{CRED}/pw/rotate"] * 2


@pytest.mark.parametrize(("code", "message"), [
    ("not_rotatable", "a.pw cannot be rotated by Stackhull"),
    ("conflict", "a has option changes not deployed yet; redeploy it first"),
])  # fmt: skip
def test_rotate_prints_the_apis_refusal_as_worded(cli, capsys, code, message):
    fake = Fake({("POST", f"{CRED}/pw/rotate"): [jdoc({"code": code, "message": message}, 409)]})
    assert run_with(cli, fake, "credentials", "rotate", "a", "pw", "--yes") == 1
    assert capsys.readouterr().err.strip() == message


def test_reharvest_is_a_job_verb_without_a_prompt(cli, capsys):
    fake = Fake(followed("POST", f"{CRED}/api_key/reharvest", kind="secret.reharvest"))
    assert run_with(cli, fake, "credentials", "reharvest", "a", "api_key") == 0
    assert "job 7: secret.reharvest a" in capsys.readouterr().out
    assert run_with(cli, fake, "credentials", "reharvest", "a", "api_key", "--no-wait") == 0
    assert capsys.readouterr().out == "7\n"


def test_reharvest_prints_the_apis_409_as_is(cli, capsys):
    msg = "pw is not read back from the app"
    fake = Fake({("POST", f"{CRED}/pw/reharvest"): [jdoc({"code": "conflict", "message": msg}, 409)]})
    assert run_with(cli, fake, "credentials", "reharvest", "a", "pw") == 1
    assert capsys.readouterr().err.strip() == msg


# -- set ----------------------------------------------------------------------------------


def test_the_set_mode_is_required_and_exclusive(cli, monkeypatch, capsys):
    fake = Fake({})
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--yes") == 2
    assert "one of the arguments --current --reset is required" in capsys.readouterr().err
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--yes", "--current", "--reset") == 2
    assert fake.calls == []


def test_a_value_as_an_argument_is_refused_unechoed(cli, capsys, caplog):
    fake = Fake({})
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes", VALUE) == 2
    nowhere(capsys, caplog, VALUE)
    assert fake.calls == []


@pytest.mark.parametrize("mode", ["--current", "--reset"])
def test_set_off_a_terminal_without_yes_is_refused_and_reads_nothing(cli, monkeypatch, capsys, mode):
    fake = Fake({})
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", mode) == 2
    assert "pass --yes" in capsys.readouterr().err and fake.calls == []
    import sys

    assert sys.stdin.read() == f"{VALUE}\n"  # the value was not consumed


def test_set_current_reads_one_stdin_line_and_prints_the_stored_line(cli, monkeypatch, capsys, caplog):
    fake = Fake({("PUT", PUT): [jdoc({"app": "a", "secret": "pw", "action": "current", "job_id": None})]})
    stdin(monkeypatch, f" {VALUE}\t\r\nnext line\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == 0
    assert bodies(fake, "PUT") == [{"value": f" {VALUE}\t", "action": "current"}]
    out, _ = nowhere(capsys, caplog, VALUE)
    assert out == "a pw stored as the current value\n"


def checked_after_set(verdict, reason="login refused", status="succeeded"):
    """#31: ``PUT current`` answers with verify job 7, which streams to ``status``; the list shows ``verdict``."""
    last = {"verdict": verdict, "reason": reason, "status": None, "at": "2026-12-11T00:00:00Z", "job_id": 7} \
        if verdict else None
    cred = {"name": "pw", "label": "Admin password", "kind": "password", "harvest": "none", "rotatable": False,
            "set": True, "rotated_at": None, "links": [], "derived_from": None, "in_use": None,
            "verified_at": None, "last_check": last}  # fmt: skip
    return {("PUT", PUT): [jdoc({"app": "a", "secret": "pw", "action": "current", "job_id": 7})],
            ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": status}))],
            ("GET", "/api/jobs/7"): [jdoc({**job_doc(status=status), "kind": "credentials.verify"})],
            ("GET", CRED): [jdoc({"app": "a", "verifiable": True, "credentials": [cred]})]}  # fmt: skip


@pytest.mark.parametrize(
    ("verdict", "code", "line"),
    [
        ("accepted", 0, "a pw stored and verified: the app accepts it"),
        ("rejected", 1, "a pw stored, but the app rejects it (login refused)"),
        ("unknown", 0, "a pw stored as the current value; not confirmed (login refused)"),
        (None, 0, "a pw stored as the current value; not checked; run cs credentials verify a"),
    ],
)
def test_set_current_follows_the_check_and_prints_the_apps_verdict(cli, monkeypatch, capsys, caplog, verdict, code,
                                                                   line):  # fmt: skip
    fake = Fake(checked_after_set(verdict))
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == code
    out, _ = nowhere(capsys, caplog, VALUE)
    assert out == line + "\n"
    assert fake.paths("POST") == []  # the server queued the check; the CLI only follows it


def test_set_current_ignores_a_verdict_row_from_an_earlier_check(cli, monkeypatch, capsys):
    # ``last_checks`` used to compare second-precision timestamps with ``>=``, so an earlier row could
    # answer for this job -- including an exit 1 from an earlier rejection. Only the row this job wrote counts.
    last = {"verdict": "rejected", "reason": "login refused", "status": "4xx",
            "at": "2026-12-11T00:00:00Z", "job_id": 6}  # fmt: skip
    cred = {"name": "pw", "label": "Admin password", "kind": "password", "harvest": "none", "rotatable": False,
            "set": True, "rotated_at": None, "links": [], "derived_from": None, "in_use": None,
            "verified_at": None, "last_check": last}  # fmt: skip
    fake = Fake({("PUT", PUT): [jdoc({"app": "a", "secret": "pw", "action": "current", "job_id": 7})],
                 ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
                 ("GET", "/api/jobs/7"): [jdoc({**job_doc(), "kind": "credentials.verify"})],
                 ("GET", CRED): [jdoc({"app": "a", "verifiable": True, "credentials": [cred]})]})  # fmt: skip
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == 0
    assert capsys.readouterr().out == \
        "a pw stored as the current value; not checked; run cs credentials verify a\n"


def test_set_current_no_wait_prints_the_check_job_id(cli, monkeypatch, capsys, caplog):
    fake = Fake(checked_after_set("accepted"))
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes", "--no-wait") == 0
    out, _ = nowhere(capsys, caplog, VALUE)
    assert out == "a pw stored as the current value; checking it against the app\n7\n"


def test_set_current_whose_check_failed_says_so_and_keeps_exit_0(cli, monkeypatch, capsys):
    fake = Fake(checked_after_set("accepted", status="failed"))
    stdin(monkeypatch, f"{VALUE}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == 0
    assert "the check did not finish (failed): cs credentials verify a" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["", "\n"])
def test_set_refuses_an_empty_value_before_any_request(cli, monkeypatch, capsys, text):
    fake = Fake({})
    stdin(monkeypatch, text)
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == 2
    assert "empty" in capsys.readouterr().err and fake.calls == []


def test_set_reset_follows_the_rotate_job(cli, monkeypatch, capsys, caplog):
    fake = Fake(followed("PUT", PUT))
    stdin(monkeypatch, f"{NEW}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--reset", "--yes") == 0
    assert bodies(fake, "PUT") == [{"value": NEW, "action": "reset"}]
    out, _ = nowhere(capsys, caplog, NEW)
    assert "job 7: secret.rotate a" in out and "job 7 succeeded" in out
    stdin(monkeypatch, f"{NEW}\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--reset", "--yes", "--no-wait") == 0
    assert capsys.readouterr().out == "7\n"


def test_set_on_a_terminal_asks_twice_with_echo_off_and_the_answers_must_match(cli, monkeypatch, capsys, caplog):
    fake = Fake({("PUT", PUT): [jdoc({"app": "a", "secret": "pw", "action": "current", "job_id": None})]})
    terminal(monkeypatch, answers=["y"], secrets=[VALUE, NEW])
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current") == 2
    assert "do not match" in capsys.readouterr().err and fake.calls == []
    terminal(monkeypatch, answers=["y"], secrets=[VALUE, VALUE])
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current") == 0
    assert bodies(fake, "PUT") == [{"value": VALUE, "action": "current"}]
    terminal(monkeypatch, answers=["n"], secrets=[VALUE, VALUE])
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current") == 2
    assert len(bodies(fake, "PUT")) == 1
    nowhere(capsys, caplog, VALUE, NEW)


def test_the_apis_value_check_stays_the_authority(cli, monkeypatch, capsys, caplog):
    detail = {"errors": [{"loc": ["body", "value"], "msg": "must be 1-512 characters on one line", "type": "x"}]}
    fake = Fake({("PUT", PUT): [jdoc({"code": "validation_error", "message": "invalid secret value",
                                      "detail": detail}, 422)]})  # fmt: skip
    stdin(monkeypatch, "x" * 600 + "\n")
    assert run_with(cli, fake, "credentials", "set", "a", "pw", "--current", "--yes") == 2
    _, err = nowhere(capsys, caplog, "x" * 600)
    assert "invalid secret value" in err and "value: must be 1-512 characters on one line" in err


# -- verify (WP-192) ----------------------------------------------------------------------


CHECKED = {"app": "a", "verifiable": True, "credentials": [
    {"name": "pw", "label": "Admin password", "kind": "password", "harvest": "none", "rotatable": True, "set": True,
     "rotated_at": None, "links": [], "derived_from": None, "in_use": False, "verified_at": "2026-11-19T05:20:00Z",
     "last_check": {"verdict": "rejected", "reason": "login refused", "status": "4xx", "at": "2026-11-19T05:20:00Z"}},
    {"name": "api_key", "label": "API key", "kind": "api_key", "harvest": "readback", "rotatable": False, "set": True,
     "rotated_at": None, "links": [], "derived_from": None, "in_use": True, "verified_at": None,
     "last_check": {"verdict": "unknown", "reason": "unreachable", "status": None, "at": "2026-11-19T05:20:00Z"}},
    {"name": "pw_hash", "label": "Password hash", "kind": "derived", "harvest": "none", "rotatable": False,
     "set": True, "rotated_at": None, "links": [], "derived_from": "pw", "in_use": None},
    {"name": "unset", "label": "Unset", "kind": "password", "harvest": "none", "rotatable": True, "set": False,
     "rotated_at": None, "links": [], "derived_from": None}]}  # fmt: skip


def test_verify_one_app_follows_the_job_then_prints_the_verdict_table(cli, capsys, caplog):
    fake = Fake({**followed("POST", f"{CRED}/verify", kind="credentials.verify"), ("GET", CRED): [jdoc(CHECKED)]})
    assert run_with(cli, fake, "credentials", "verify", "a") == 0
    out, _ = nowhere(capsys, caplog, VALUE)
    lines = out.splitlines()
    assert "job 7: credentials.verify a" in out and "job 7 succeeded" in out
    head = next(i for i, x in enumerate(lines) if x.startswith("APP"))
    assert lines[head].split() == ["APP", "CREDENTIAL", "STATE", "REASON"]
    assert lines[head + 1].split() == ["a", "Admin", "password", "not", "in", "use", "login", "refused"]
    assert lines[head + 2].split() == ["a", "API", "key", "in", "use", "unreachable"]
    assert len(lines) == head + 3  # the derived and the unset secret are not rows
    assert fake.paths("POST") == [f"{CRED}/verify"]


def test_verify_without_an_app_checks_every_app_with_a_check(cli, capsys):
    plain = {"app": "b", "verifiable": False, "credentials": CHECKED["credentials"]}
    fake = Fake({**followed("POST", "/api/credentials/verify", kind="credentials.verify"),
                 ("GET", "/api/apps?installed=true"): [jdoc({"apps": [{"id": "a"}, {"id": "b"}]})],
                 ("GET", CRED): [jdoc(CHECKED)], ("GET", "/api/apps/b/credentials"): [jdoc(plain)]})  # fmt: skip
    assert run_with(cli, fake, "credentials", "verify") == 0
    out = capsys.readouterr().out
    assert "job 7: credentials.verify\n" in out
    assert [x.split()[0] for x in out.splitlines() if x.startswith(("a ", "b "))] == ["a", "a"]


def test_verify_json_and_no_wait(cli, capsys):
    fake = Fake({**followed("POST", f"{CRED}/verify", kind="credentials.verify"), ("GET", CRED): [jdoc(CHECKED)]})
    assert run_with(cli, fake, "credentials", "verify", "a", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["job_id"] == 7 and doc["status"] == "succeeded"
    assert [(r["name"], r["state"], r["verdict"], r["reason"]) for r in doc["credentials"]] == [
        ("pw", "not in use", "rejected", "login refused"), ("api_key", "in use", "unknown", "unreachable")]
    assert run_with(cli, fake, "credentials", "verify", "a", "--no-wait") == 0
    assert capsys.readouterr().out == "7\n"
    assert run_with(cli, fake, "credentials", "verify", "a", "--no-wait", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {"job_id": 7}


def test_verify_prints_the_apis_refusal(cli, capsys):
    msg = "a has no credential check"
    fake = Fake({("POST", f"{CRED}/verify"): [jdoc({"code": "conflict", "message": msg}, 409)]})
    assert run_with(cli, fake, "credentials", "verify", "a") == 1
    assert capsys.readouterr().err.strip() == msg
