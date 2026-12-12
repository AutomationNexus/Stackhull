"""``cs cert add / rm / assign / assignments / renew --all`` and the per-cert token."""

from __future__ import annotations

import io
import json

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull.cli.commands import _common

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
ROW = {"name": "apps", "names": ["apps.example.com"], "base_domain": "apps.example.com",
       "wildcard": False, "challenge": "http01", "issuer": None, "staging": True, "serial": None,
       "not_after": None, "days_left": None, "version": 0, "status": "pending", "last_error": None}  # fmt: skip


def test_add_posts_the_named_certificate(cli, capsys):
    fake = Fake({("POST", "/api/certs"): [jdoc(ROW, 201)]})
    assert run_with(cli, fake, "cert", "add", "apps", "--domain", "apps.example.com") == 0
    assert json.loads(fake.calls[0][3]) == {"name": "apps", "base_domain": "apps.example.com",
                                            "wildcard": False, "challenge": None}  # fmt: skip
    assert "certificate apps added" in capsys.readouterr().out


def test_add_refuses_an_api_error_and_prints_its_message(cli, capsys):
    body = {"code": "validation_error", "message": "default is reserved and follows the settings"}
    fake = Fake({("POST", "/api/certs"): [(422, [json.dumps(body).encode()])]})
    assert run_with(cli, fake, "cert", "add", "default", "--domain", "x.example.com") == 2
    assert "default is reserved" in capsys.readouterr().err


def test_rm_without_yes_off_a_terminal_sends_nothing(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "cert", "rm", "apps") == 2
    assert fake.calls == []
    assert "needs --yes" in capsys.readouterr().err


def test_rm_with_yes_deletes(cli, capsys):
    fake = Fake({("DELETE", "/api/certs/apps"): [(204, [])]})
    assert run_with(cli, fake, "cert", "rm", "apps", "--yes") == 0
    assert fake.paths("DELETE") == ["/api/certs/apps"]
    assert "certificate apps removed" in capsys.readouterr().out


@pytest.mark.parametrize(("answer", "sent"), [("no", False), ("y", True)])
def test_rm_asks_on_a_terminal_and_an_explicit_yes_is_required(cli, capsys, monkeypatch, answer, sent):
    monkeypatch.setattr(_common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt="": answer)
    fake = Fake({("DELETE", "/api/certs/apps"): [(204, [])]})
    assert run_with(cli, fake, "cert", "rm", "apps") == (0 if sent else 2)
    assert fake.paths("DELETE") == (["/api/certs/apps"] if sent else [])


def test_assign_puts_the_app_and_certificate(cli, capsys):
    fake = Fake({("PUT", "/api/certs/assignments/web"): [(204, [])]})
    assert run_with(cli, fake, "cert", "assign", "web", "apps") == 0
    assert json.loads(fake.calls[0][3]) == {"name": "apps"}
    assert "web: certificate apps" in capsys.readouterr().out


def test_assignments_json_prints_the_rows(cli, capsys):
    rows = [{"app": "web", "url": "https://web.example.com", "cert": "default"}]
    fake = Fake({("GET", "/api/certs/assignments"): [jdoc(rows)]})
    assert run_with(cli, fake, "cert", "assignments", "--json") == 0
    assert json.loads(capsys.readouterr().out) == rows


def test_renew_all_queues_only_the_due_certificates(cli, capsys):
    status = {"certs": [
        {"name": "apps", "needs_issue": True, "reason": "x", "backoff": False},
        {"name": "back", "needs_issue": True, "reason": "x", "backoff": True},
        {"name": "default", "needs_issue": False, "reason": None, "backoff": False},
    ]}  # fmt: skip
    fake = Fake({("GET", "/api/certs/status"): [jdoc(status)],
                 ("POST", "/api/certs/apps/renew"): [jdoc({"job_id": 4, "message": "x"})]})  # fmt: skip
    assert run_with(cli, fake, "cert", "renew", "--all") == 0
    assert fake.paths("POST") == ["/api/certs/apps/renew"]
    assert "queued 1 certificate(s)" in capsys.readouterr().out


def test_a_named_token_goes_to_its_own_secret_and_never_an_argv(cli, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(TOKEN + "\n"))
    fake = Fake({("PUT", "/api/certs/cloudflare-token?name=apps"): [(204, [])]})
    assert run_with(cli, fake, "cert", "cloudflare-token", "--name", "apps") == 0
    assert json.loads(fake.calls[0][3]) == {"token": TOKEN}
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err


def test_a_token_argument_is_still_refused(cli):
    fake = Fake({})
    assert run_with(cli, fake, "cert", "cloudflare-token", "--name", "apps", TOKEN) == 2
    assert fake.calls == []  # the parser refuses it before any request
