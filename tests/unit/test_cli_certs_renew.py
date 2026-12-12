"""``cs cert renew`` and ``cs cert verify``."""

from __future__ import annotations

import json

from test_cli_client import STAMP, Fake, data, job_doc, jdoc, run_with

RENEW = ("POST", "/api/certs/default/renew")
VERIFY = ("GET", "/api/certs/default/verify")
OK = {"endpoint": "edge:443", "served": "0a", "expected": "0a", "state": "ok"}
BAD = {"endpoint": "plexlike:32400", "served": "09", "expected": "0a", "state": "mismatch"}


def test_renew_not_due_prints_the_message_and_exits_zero(cli, capsys):
    fake = Fake({RENEW: [jdoc({"job_id": None, "message": "not due (60 days left)"})]})
    assert run_with(cli, fake, "cert", "renew") == 0
    assert "not due" in capsys.readouterr().out
    assert json.loads(fake.calls[0][3]) == {"force": False}


def test_renew_force_follows_the_job(cli, capsys):
    done = [*data({"type": "log", "line": STAMP + "swapping"}, 1),
            *data({"type": "status", "status": "succeeded", "progress": 1}, 2)]  # fmt: skip
    fake = Fake({RENEW: [jdoc({"job_id": 9, "message": "queued"}, 202)], ("GET", "/api/jobs/9/events"): [(200, done)],
                 ("GET", "/api/jobs/9"): [jdoc(job_doc(status="succeeded"))]})  # fmt: skip
    assert run_with(cli, fake, "cert", "renew", "--force") == 0
    assert json.loads(fake.calls[0][3]) == {"force": True}
    assert "job 9 succeeded" in capsys.readouterr().out


def test_renew_names_the_certificate_in_the_path(cli):
    fake = Fake({("POST", "/api/certs/other/renew"): [jdoc({"job_id": None, "message": "not due"})]})
    assert run_with(cli, fake, "cert", "renew", "other") == 0


def test_verify_prints_one_line_per_endpoint_and_exits_zero_when_all_ok(cli, capsys):
    assert run_with(cli, Fake({VERIFY: [jdoc([OK])]}), "cert", "verify") == 0
    assert "edge:443" in capsys.readouterr().out


def test_verify_exits_one_when_any_endpoint_is_stale(cli, capsys):
    assert run_with(cli, Fake({VERIFY: [jdoc([OK, BAD])]}), "cert", "verify") == 1
    assert "plexlike:32400" in capsys.readouterr().out


def test_verify_json_prints_the_rows_only(cli, capsys):
    assert run_with(cli, Fake({VERIFY: [jdoc([OK, BAD])]}), "cert", "verify", "--json") == 1
    assert json.loads(capsys.readouterr().out) == [OK, BAD]


def test_a_failed_forced_renewal_exits_non_zero(cli, capsys):
    done = data({"type": "status", "status": "failed", "progress": 1}, 1)
    fake = Fake({RENEW: [jdoc({"job_id": 9, "message": "forced"}, 202)], ("GET", "/api/jobs/9/events"): [(200, done)],
                 ("GET", "/api/jobs/9"): [jdoc(job_doc(status="failed", error="SwapError: x"))]})  # fmt: skip
    assert run_with(cli, fake, "cert", "renew", "--force") != 0
