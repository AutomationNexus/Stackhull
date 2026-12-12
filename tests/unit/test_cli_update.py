"""``cs update --check`` through the local API."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, job_doc, jdoc, run_with

CHECK = ("POST", "/api/updates/check")
EVENTS = ("GET", "/api/jobs/7/events")
LIST = ("GET", "/api/updates")
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "ab" * 32


def row(app="a", container="main", **kw):
    return {"app": app, "container": container, "image": f"example.test/{app}", "tag": "1",
            "current_digest": D1, "available_digest": None, "checked_at": "2026-01-01T00:00:00Z",
            "last_result": "up_to_date", "auto_update_app": False, "auto_update_effective": False,
            "follows_release": False, "quarantined_until": None, **kw}  # fmt: skip


def fake(rows, status="succeeded"):
    return Fake({
        CHECK: [jdoc({"job_id": 7}, 202)],
        EVENTS: [(200, data({"type": "status", "status": status}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status=status, error=None))],
        LIST: [jdoc(rows)],
    })  # fmt: skip


def test_the_table_shows_short_digests_and_exits_0_with_updates(cli, capsys):
    f = fake([row(available_digest=D2, last_result="available"), row("b", last_result="error:network")])
    assert run_with(cli, f, "update", "--check") == 0
    out = capsys.readouterr().out
    assert "available=" + "ab" * 6 in out and D2 not in out
    assert "available=-" in out and "error:network" in out
    assert f.calls[0][1] == "/api/updates/check" and json.loads(f.calls[0][3]) == {}


def test_one_app_is_sent_and_filtered(cli, capsys):
    f = fake([row("a"), row("b")])
    assert run_with(cli, f, "update", "--check", "a") == 0
    out = capsys.readouterr().out
    assert json.loads(f.calls[0][3]) == {"app": "a"}
    assert out.count("main") == 1 and "\nb " not in out


def test_json_prints_full_digests_and_only_json(cli, capsys):
    rows = [row(available_digest=D2, last_result="available")]
    assert run_with(cli, fake(rows), "update", "--check", "--json") == 0
    assert json.loads(capsys.readouterr().out) == rows


def test_no_rows_say_so(cli, capsys):
    assert run_with(cli, fake([]), "update", "--check") == 0
    assert "no update results" in capsys.readouterr().out


@pytest.mark.parametrize("status", ["failed", "cancelled"])
def test_a_job_that_does_not_succeed_exits_1(cli, capsys, status):
    assert run_with(cli, fake([row()], status), "update", "--check") == 1
    assert f"job 7 {status}" in capsys.readouterr().err


def test_without_check_it_prints_usage_and_exits_2(cli, capsys):
    f = fake([])
    assert run_with(cli, f, "update") == 2
    assert "usage: cs update --check" in capsys.readouterr().err
    assert f.calls == []


def test_a_server_404_is_the_usual_usage_error(cli, capsys):
    f = Fake({CHECK: [jdoc({"code": "not_found", "message": "a is not installed"}, 404)]})
    assert run_with(cli, f, "update", "--check", "nope") == 2
    assert "unknown app 'nope'" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [("a", "--yes"), ("--all", "--yes"), ("--all", "--safe", "--yes"),
                                  ("a", "--rollback", "--yes"), ("a", "--dry-run")])
def test_json_on_an_apply_or_rollback_is_refused_before_any_call(cli, capsys, argv):
    f = Fake({})
    assert run_with(cli, f, "update", *argv, "--json") == 2
    out, err = capsys.readouterr()
    assert "--json is offered with --check only" in err and out == "" and "usage: cs update" in err
    assert f.calls == []
