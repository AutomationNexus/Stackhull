"""``cs switch`` (through the local API, with a scripted transport)."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, run_with

from stackhull.cli import commands

PREVIEW_PATH = "/api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=7"
JOB = {("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
       ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})]}  # fmt: skip
PREVIEW = {
    "from_app": "betterdesk", "to_app": "rustdesk", "group": "remote-desktop", "title": "Remote desktop",
    "carries": ["server key"], "drops": ["console users"], "files": [],
    "ports": {"released": ["21118/tcp"], "new": [], "shared": ["21116/udp"]}, "forwards": {},
    "dns": {"names_added": ["desk.example.com"], "names_dropped": [], "aliases_kept": ["betterdesk"]},
    "relinks": [], "keep_days": 7, "rollback_note": "Anything created on rustdesk after the switch is lost.",
    "warnings": ["w1"], "preview_hash": "abc",
}  # fmt: skip


def row(sid=3, state="parked", **kw):
    base = {"id": sid, "group": "remote-desktop", "from_app": "betterdesk", "to_app": "rustdesk", "job_id": 5,
            "state": state, "phase": "parked", "snapshot_id": "s1", "retained_path": None,
            "window_end": "2026-12-01T00:00:00Z", "window_expired": False, "keep_days": 7, "carried": ["key"],
            "not_carried": [], "aliases": ["betterdesk"], "warnings": [], "error": None, "failed_phase": None,
            "restored": None, "rollback_error": None, "rollback_warnings": [], "aliases_dropped": [],
            "created_at": "x", "updated_at": "x"}  # fmt: skip
    return {**base, **kw}


@pytest.fixture(autouse=True)
def tty(monkeypatch):
    monkeypatch.setattr(commands._common, "interactive", lambda: False)


def body(t):
    return json.loads(next(c[3] for c in t.calls if c[0] == "POST"))


def test_preview_prints_and_posts_nothing(cli, capsys):
    t = Fake({("GET", PREVIEW_PATH): [jdoc(PREVIEW)]})
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--preview") == 0
    out = capsys.readouterr()
    assert "betterdesk -> rustdesk" in out.out and "never auto-deleted" in out.out and "lost" in out.out
    assert "w1" in out.err and t.paths("POST") == []
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--preview", "--json") == 0
    assert json.loads(capsys.readouterr().out)["preview_hash"] == "abc"


def test_a_declined_switch_posts_nothing(cli, capsys):
    t = Fake({("GET", PREVIEW_PATH): [jdoc(PREVIEW)]})
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk") == 2
    assert "pass --yes" in capsys.readouterr().err and t.paths("POST") == []


def test_yes_posts_the_preview_hash_and_follows_the_job(cli, capsys):
    t = Fake({("GET", PREVIEW_PATH): [jdoc(PREVIEW)], ("POST", "/api/apps/rustdesk/switch"): [jdoc({"job_id": 7}, 202)],
              **JOB})  # fmt: skip
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--yes") == 0
    assert body(t) == {"from": "betterdesk", "preview_hash": "abc", "keep_days": 7}
    assert "job 7 succeeded" in capsys.readouterr().out


def test_keep_days_goes_into_the_preview_and_confirm(cli):
    path = "/api/apps/rustdesk/switch/preview?from=betterdesk&keep_days=14"
    t = Fake({("GET", path): [jdoc({**PREVIEW, "keep_days": 14})],
              ("POST", "/api/apps/rustdesk/switch"): [jdoc({"job_id": 7}, 202)], **JOB})  # fmt: skip
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--yes", "--keep-days", "14") == 0
    assert body(t)["keep_days"] == 14


def test_a_stale_preview_says_to_preview_again(cli, capsys):
    stale = jdoc({"code": "preview_stale", "message": "stale"}, 409)
    t = Fake({("GET", PREVIEW_PATH): [jdoc(PREVIEW)], ("POST", "/api/apps/rustdesk/switch"): [stale]})
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--yes") == 2
    assert "changed since it was shown" in capsys.readouterr().err


def test_reauth_required_is_reported(cli, capsys):
    t = Fake({("GET", PREVIEW_PATH): [jdoc(PREVIEW)],
              ("POST", "/api/apps/rustdesk/switch"): [jdoc({"code": "reauth_required",
                                                                       "message": "password confirmation required"}, 403)]})  # fmt: skip
    assert run_with(cli, t, "switch", "betterdesk", "rustdesk", "--yes") == 1
    assert "password confirmation required" in capsys.readouterr().err


def test_ls_and_show(cli, capsys):
    t = Fake({("GET", "/api/switches"): [jdoc({"switches": [row(), row(4, "rolled_back", window_expired=True)]})],
              ("GET", "/api/switches/3"): [jdoc(row(error="boom", failed_phase="x"))]})  # fmt: skip
    assert run_with(cli, t, "switch", "ls") == 0
    out = capsys.readouterr().out
    assert "betterdesk -> rustdesk  parked  window end 2026-12-01" in out and "(expired)" in out
    assert run_with(cli, t, "switch", "ls", "--json") == 0
    assert len(json.loads(capsys.readouterr().out)) == 2
    assert run_with(cli, t, "switch", "show", "3") == 0
    assert "error: boom" in capsys.readouterr().out
    assert run_with(cli, t, "switch", "show", "x") == 2


def test_rollback_warns_and_needs_a_yes(cli, capsys):
    t = Fake({("GET", "/api/switches/3"): [jdoc(row())], ("POST", "/api/switches/3/rollback"): [jdoc({"job_id": 7}, 202)],
              **JOB})  # fmt: skip
    assert run_with(cli, t, "switch", "rollback", "3") == 2
    assert "is lost" in capsys.readouterr().err and t.paths("POST") == []
    assert run_with(cli, t, "switch", "rollback", "3", "--yes") == 0
    assert t.paths("POST") == ["/api/switches/3/rollback"]


def test_finalize_needs_the_typed_phrase_and_yes_is_not_enough(cli, capsys):
    t = Fake({("GET", "/api/switches/3"): [jdoc(row())], ("POST", "/api/switches/3/finalize"): [jdoc({"job_id": 7}, 202)],
              **JOB})  # fmt: skip
    assert run_with(cli, t, "switch", "finalize", "3", "--yes") == 2
    assert "FINALIZE betterdesk" in capsys.readouterr().err
    assert run_with(cli, t, "switch", "finalize", "3", "--confirm", "nope") == 2
    assert t.paths("POST") == []
    assert run_with(cli, t, "switch", "finalize", "3", "--confirm", "FINALIZE betterdesk") == 0
    assert body(t) == {"confirm": "FINALIZE betterdesk"}


def test_finalize_of_a_rolled_back_switch_names_the_new_app(cli):
    t = Fake({("GET", "/api/switches/3"): [jdoc(row(state="rolled_back"))],
              ("POST", "/api/switches/3/finalize"): [jdoc({"job_id": 7}, 202)], **JOB})  # fmt: skip
    assert run_with(cli, t, "switch", "finalize", "3", "--confirm", "FINALIZE rustdesk") == 0


def test_alias_rm_prints_the_dns_note(cli, capsys):
    path = "/api/switch-groups/remote-desktop/aliases/betterdesk"
    note = "StackHull deletes no DNS record by itself: the delete waits in the DNS review"
    t = Fake({("DELETE", path): [jdoc({"group": "remote-desktop", "label": "betterdesk", "dns_job_id": 9,
                                       "dns_note": note})]})  # fmt: skip
    assert run_with(cli, t, "switch", "alias", "rm", "remote-desktop", "betterdesk") == 0
    assert note in capsys.readouterr().out
    assert run_with(cli, t, "switch", "alias", "remote-desktop") == 2


def test_wrong_usage_exits_2(cli, capsys):
    assert run_with(cli, Fake({}), "switch", "betterdesk") == 2
    assert "usage: cs switch" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [("betterdesk", "rustdesk", "--yes"), ("rollback", "3", "--yes"),
                                  ("finalize", "3", "--confirm", "FINALIZE betterdesk")])
def test_json_on_a_switch_rollback_or_finalize_is_refused_before_any_call(cli, capsys, argv):
    t = Fake({})
    assert run_with(cli, t, "switch", *argv, "--json") == 2
    assert "--json is offered with --preview, ls, show and alias rm only" in capsys.readouterr().err
    assert t.calls == []
