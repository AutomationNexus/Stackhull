"""The ``cs cert`` verbs."""

from __future__ import annotations

import io
import json

from test_cli_client import STAMP, Fake, data, job_doc, jdoc, run_with

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
ISSUE = ("POST", "/api/certs/issue")
ROW = {"name": "default", "names": ["cs.example.com"], "challenge": "http01", "issuer": "Fake CA",
       "staging": True, "serial": "01", "not_after": "2027-01-01T00:00:00Z", "days_left": 80,
       "version": 1, "status": "active", "last_error": None}  # fmt: skip
STATUS = {"certs": [{"name": "default", "needs_issue": False, "reason": None, "backoff": False}],
          "last_check": None, "next_check": None, "cloudflare_set": False}  # fmt: skip


def test_issue_without_wait_prints_the_job_id(cli, capsys):
    fake = Fake({ISSUE: [jdoc({"job_id": 7}, 202)]})
    assert run_with(cli, fake, "cert", "issue") == 0
    assert capsys.readouterr().out.strip() == "7"
    assert json.loads(fake.calls[0][3]) == {"name": "default"}


def test_issue_wait_follows_the_job(cli, capsys):
    done = [*data({"type": "log", "line": STAMP + "requesting"}, 1),
            *data({"type": "status", "status": "succeeded", "progress": 1}, 2)]  # fmt: skip
    fake = Fake({ISSUE: [jdoc({"job_id": 7}, 202)], ("GET", "/api/jobs/7/events"): [(200, done)],
                 ("GET", "/api/jobs/7"): [jdoc(job_doc(status="succeeded"))]})  # fmt: skip
    assert run_with(cli, fake, "cert", "issue", "--wait") == 0
    assert "job 7 succeeded" in capsys.readouterr().out


def test_status_json_merges_the_row_with_the_due_state(cli, capsys):
    fake = Fake({("GET", "/api/certs"): [jdoc([ROW])], ("GET", "/api/certs/status"): [jdoc(STATUS)]})
    assert run_with(cli, fake, "cert", "status", "--json") == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["serial"] == "01" and rows[0]["needs_issue"] is False


def test_status_text_with_no_certificate_yet(cli, capsys):
    status = {**STATUS, "certs": [{"name": "default", "needs_issue": True, "reason": "x", "backoff": False}]}
    fake = Fake({("GET", "/api/certs"): [jdoc([])], ("GET", "/api/certs/status"): [jdoc(status)]})
    assert run_with(cli, fake, "cert", "status") == 0
    assert "needs_issue=True" in capsys.readouterr().out


def test_the_cloudflare_token_comes_from_stdin_only(cli, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(TOKEN + "\n"))
    fake = Fake({("PUT", "/api/certs/cloudflare-token"): [(204, [])]})
    assert run_with(cli, fake, "cert", "cloudflare-token") == 0
    out = capsys.readouterr()
    assert json.loads(fake.calls[0][3]) == {"token": TOKEN}
    assert TOKEN not in out.out + out.err


def test_an_empty_stdin_is_a_usage_error(cli, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert run_with(cli, Fake({}), "cert", "cloudflare-token") == 2
    assert "no token" in capsys.readouterr().err


def test_a_token_argument_is_refused_by_the_parser(cli, capsys):
    assert run_with(cli, Fake({}), "cert", "cloudflare-token", TOKEN) == 2
    assert TOKEN not in capsys.readouterr().out


def test_status_text_shows_the_last_error_of_an_active_certificate(cli, capsys):
    """A failed renewal keeps the valid certificate active; the error is still shown."""
    row = {**ROW, "last_error": "PreflightError: No ACME challenge is chosen."}
    fake = Fake({("GET", "/api/certs"): [jdoc([row])], ("GET", "/api/certs/status"): [jdoc(STATUS)]})
    assert run_with(cli, fake, "cert", "status") == 0
    out = capsys.readouterr().out
    assert "default    active" in out and "last_error: PreflightError: No ACME challenge is chosen." in out
