"""``cs self-update``, ``cs selftest`` and the hidden ``cs _selfupdate-finish``."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, run_with

from stackhull.cli import commands
from stackhull.cli.client import DaemonDown
from stackhull.cli.parser import build_parser
from stackhull.updates import selfupdate as su

STATUS = ("GET", "/api/system/self-update?refresh=true")
CHECK = ("GET", "/api/system/self-update?refresh=true&preview=true")
POLL = ("GET", "/api/system/self-update")
POST = ("POST", "/api/system/self-update")
TS = "20261023T100000Z"


def info(**kw):
    return {"current": "1.0.0", "latest": "1.1.0", "update_available": True, "in_progress": False, "last": None, **kw}


def last(state="ok", reason=None):
    return {"ts": TS, "state": state, "version_from": "1.0.0", "version_to": "1.1.0", "reason": reason}


def fake(*polls):
    return Fake({
        STATUS: [jdoc(info())], CHECK: [jdoc(info())], POST: [jdoc({"job_id": 7, "ts": TS}, 202)],
        ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
        ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})],
        POLL: [jdoc(info(last=p)) for p in polls] or [jdoc(info())],
    })  # fmt: skip


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(commands._common, "sleep", lambda s: None)


def test_check_reports_and_changes_nothing(cli, capsys):
    t = fake()
    assert run_with(cli, t, "self-update", "--check") == 0
    assert "running 1.0.0, latest 1.1.0: update available" in capsys.readouterr().out
    assert t.paths("POST") == []


def test_without_yes_a_script_is_refused_and_nothing_is_posted(cli, capsys):
    t = fake()
    assert run_with(cli, t, "self-update") == 2
    assert "--yes" in capsys.readouterr().err and t.paths("POST") == []


def test_yes_posts_follows_the_job_and_reports_the_finishers_result(cli, capsys):
    t = fake(last("running"), last("ok"))
    assert run_with(cli, t, "self-update", "--yes") == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"version": "1.1.0"}  # pinned
    assert "self-update ok: 1.0.0 -> 1.1.0" in capsys.readouterr().out


def test_a_rollback_exits_one_and_names_the_reason(cli, capsys):
    assert run_with(cli, fake(last("rolled_back", "timeout")), "self-update", "--yes") == 1
    assert "self-update rolled_back: 1.0.0 -> 1.1.0 (timeout)" in capsys.readouterr().out


def test_version_and_resolved_wheel_paths_are_sent(cli, tmp_path):
    t = fake(last())
    wheel, links = tmp_path / "cs.whl", tmp_path / "wheels"
    assert run_with(cli, t, "self-update", "--yes", "--version", "1.1.0", "--wheel", str(wheel), "--find-links", str(links)) == 0
    body = json.loads(next(c[3] for c in t.calls if c[0] == "POST"))
    assert body == {"version": "1.1.0", "wheel": str(wheel.resolve()), "find_links": str(links.resolve())}


def test_a_daemon_that_is_down_while_it_swaps_is_waited_out(cli, monkeypatch, capsys):
    t = fake(last())
    real, state = t.__call__, {"n": 0}

    def flaky(method, path, body, headers, timeout):
        if (method, path) == POLL and state["n"] < 2:
            state["n"] += 1
            raise DaemonDown
        return real(method, path, body, headers, timeout)

    assert run_with(cli, flaky, "self-update", "--yes") == 0
    assert state["n"] == 2 and "self-update ok" in capsys.readouterr().out


def test_no_result_is_reported_not_guessed(cli, monkeypatch, capsys):
    monkeypatch.setattr(commands.program, "_self_update_result", lambda client, ts: None)
    assert run_with(cli, fake(), "self-update", "--yes") == 1
    assert "no result yet" in capsys.readouterr().err


def test_a_job_that_fails_before_the_swap_does_not_poll_for_a_result(cli, capsys):
    """A refused wheel or version fails in the job with no result file; polling would hang minutes (gate 2026-12-07)."""
    t = Fake({
        STATUS: [jdoc(info())], POST: [jdoc({"job_id": 7, "ts": TS}, 202)],
        ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "failed"}))],
        ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "failed", "error": "not higher"})],
        POLL: [jdoc(info())],
    })  # fmt: skip
    assert run_with(cli, t, "self-update", "--yes") == 1
    assert "no result yet" not in capsys.readouterr().err and t.paths("POLL") == []


def test_the_parser_keeps_the_finisher_off_the_verb_list_but_accepts_it():
    p = build_parser()
    assert "_selfupdate-finish" not in p.format_usage()  # off the verb list, like _install-unit
    assert p.parse_args(["_selfupdate-finish", TS]).ts == TS
    assert p.parse_args(["selftest", "--db-copy", "x.db"]).db_copy == "x.db"
    assert "self-update" in p.format_help() and "selftest" in p.format_help()


def test_the_finisher_command_runs_finish_with_the_configured_paths(cli, monkeypatch, state_dir, capsys):
    seen = {}

    def finish(ts, **kw):
        seen.update(ts=ts, **kw)
        return "rolled_back"

    monkeypatch.setattr(su, "finish", finish)
    monkeypatch.setenv("CS_INSTALL_ROOT", "/tmp/x")
    assert cli.run("_selfupdate-finish", TS) == 1
    assert seen["ts"] == TS and seen["paths"].root == state_dir.root and seen["opt"].as_posix().endswith("/tmp/x/opt/stackhull")
    assert "rolled_back" in capsys.readouterr().out


# --- already up to date: decided before a job is queued, so no failed job is recorded ------------------


def up_to_date():
    return Fake({STATUS: [jdoc(info(latest="1.0.0", update_available=False))]})


def test_already_up_to_date_exits_zero_and_queues_nothing(cli, capsys):
    t = up_to_date()
    assert run_with(cli, t, "self-update", "--yes") == 0
    assert "already up to date: running 1.0.0 (latest 1.0.0)" in capsys.readouterr().out
    assert t.paths("POST") == []


def test_the_running_version_by_name_is_a_no_op_and_a_lower_one_is_refused(cli, capsys):
    t = up_to_date()
    assert run_with(cli, t, "self-update", "--yes", "--version", "1.0.0") == 0
    assert "already on 1.0.0" in capsys.readouterr().out
    assert run_with(cli, t, "self-update", "--yes", "--version", "0.9.0") == 1
    assert "not higher than the running version 1.0.0" in capsys.readouterr().err
    assert t.paths("POST") == []


def test_an_unreachable_pypi_still_queues_the_job(cli):
    t = fake(last())
    t.routes[STATUS] = [jdoc(info(latest=None, update_available=False))]
    assert run_with(cli, t, "self-update", "--yes") == 0
    assert t.paths("POST") == ["/api/system/self-update"]
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {}  # nothing to pin: the job resolves it


# --- the exact target, its notes, what's new and the manual rollback -------------------------

ROLLBACK = ("POST", "/api/system/self-update/rollback")
SEEN = ("POST", "/api/system/self-update/whats-new/seen")


def rb(available=True, **kw):
    return {"available": available, "to_version": "0.9.0", "from_version": "1.0.0", "finished": 1.0,
            "db_restore": True, "refused_reason": None, "changed_since": {"jobs": 2, "activity": 5},
            "warning": "the database is restored: 2 jobs and 5 activity entries since the update are lost", **kw}


def test_check_shows_the_target_the_bump_the_preview_and_the_rollback(cli, capsys):
    t = fake()
    t.routes[CHECK] = [jdoc(info(target="1.1.0", bump="minor", auto_update={"enabled": True, "blocked": "too_new",
                                                                             "reason": "the release is too young"},
                                 preview={"state": "ready", "reason": None, "notes": [{"version": "1.1.0", "text": "- new"}]},
                                 rollback=rb()))]  # fmt: skip
    assert run_with(cli, t, "self-update", "--check") == 0
    out = capsys.readouterr().out
    assert "update: 1.0.0 -> 1.1.0 (minor release)" in out and "automatic update: on; waiting: the release is too young" in out
    assert "## 1.1.0" in out and "- new" in out and "rollback available: 1.0.0 -> 0.9.0" in out
    assert t.paths("POST") == []


def test_check_says_when_the_notes_appear_and_that_a_major_is_manual(cli, capsys):
    t = fake()
    t.routes[CHECK] = [jdoc(info(latest="2.0.0", target="2.0.0", bump="major",
                                 preview={"state": "unavailable", "reason": "no wheel; the release notes appear after the update",
                                          "notes": []}))]  # fmt: skip
    assert run_with(cli, t, "self-update", "--check") == 0
    out = capsys.readouterr().out
    assert "a major release is never installed automatically" in out and "appear after the update" in out


def test_a_major_target_warns_before_it_is_installed(cli, capsys):
    t = fake(last())
    t.routes[STATUS] = [jdoc(info(latest="2.0.0", target="2.0.0", bump="major"))]
    assert run_with(cli, t, "self-update", "--yes") == 0
    assert "major release" in capsys.readouterr().err
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"version": "2.0.0"}


def test_after_an_update_the_unseen_notes_are_shown_once_and_marked_seen(cli, capsys):
    t = fake(last())
    new = {"from_version": "1.0.0", "to_version": "1.1.0", "notes": [{"version": "1.1.0", "text": "- shiny"}], "seen": False}
    t.routes[POLL] = [jdoc(info(current="1.1.0", last=last(), whats_new=new))]
    t.routes[SEEN] = [jdoc({"version": "1.1.0", "seen": True})]
    assert run_with(cli, t, "self-update", "--yes") == 0
    assert "- shiny" in capsys.readouterr().out and SEEN[1] in t.paths("POST")


def test_notes_prints_whats_new_and_marks_it_seen(cli, capsys):
    new = {"from_version": "1.0.0", "to_version": "1.1.0", "notes": [{"version": "1.1.0", "text": "- shiny"}], "seen": True}
    t = Fake({POLL: [jdoc(info(whats_new=new))], SEEN: [jdoc({"version": "1.1.0", "seen": True})]})
    assert run_with(cli, t, "self-update", "--notes") == 0
    assert "- shiny" in capsys.readouterr().out and t.paths("POST") == [SEEN[1]]
    t = Fake({POLL: [jdoc(info())]})
    assert run_with(cli, t, "self-update", "--notes") == 0
    assert "no release notes" in capsys.readouterr().out and t.paths("POST") == []


def test_check_prints_the_whats_new_line_only_when_there_are_notes(cli, capsys):
    new = {"from_version": "1.0.0", "to_version": "1.1.0", "notes": [{"version": "1.1.0", "text": "- shiny"}], "seen": False}
    t = Fake({CHECK: [jdoc(info(whats_new=new))]})
    assert run_with(cli, t, "self-update", "--check") == 0
    assert "what's new since 1.0.0" in capsys.readouterr().out
    t = Fake({CHECK: [jdoc(info(whats_new={**new, "notes": []}))]})
    assert run_with(cli, t, "self-update", "--check") == 0
    assert "what's new" not in capsys.readouterr().out


def rollback_fake(*polls, available=True, reason=None):
    return Fake({
        POLL: [jdoc(info(rollback=rb(available, refused_reason=reason)))] + [jdoc(p) for p in polls],
        ROLLBACK: [jdoc({"job_id": 8, "ts": TS, "to_version": "0.9.0", "from_version": "1.0.0", "warning": None}, 202)],
        ("GET", "/api/jobs/8/events"): [(200, data({"type": "status", "status": "succeeded"}))],
        ("GET", "/api/jobs/8"): [jdoc({"id": 8, "status": "succeeded", "error": None})],
    })  # fmt: skip


def test_rollback_without_confirm_in_a_script_posts_nothing(cli, capsys):
    t = rollback_fake()
    assert run_with(cli, t, "self-update", "--rollback") == 2
    err = capsys.readouterr()
    assert "--confirm" in err.err and "2 jobs and 5 activity" in err.out and t.paths("POST") == []


def test_a_refused_rollback_names_the_reason(cli, capsys):
    t = rollback_fake(available=False, reason="an app switch ran since the update")
    assert run_with(cli, t, "self-update", "--rollback", "--confirm") == 1
    assert "an app switch ran since the update" in capsys.readouterr().err and t.paths("POST") == []


def test_a_confirmed_rollback_posts_and_an_older_daemon_running_is_ok(cli, capsys):
    t = rollback_fake(info(current="0.9.0", last=last()))  # the older daemon shows the update it was replaced by
    assert run_with(cli, t, "self-update", "--rollback", "--confirm") == 0
    assert json.loads(next(c[3] for c in t.calls if c[0] == "POST")) == {"confirm": True}
    assert "self-update rollback ok: 1.0.0 -> 0.9.0" in capsys.readouterr().out


def test_a_failed_rollback_reports_its_result(cli, capsys):
    t = rollback_fake(info(last={**last("rolled_back", "unhealthy"), "kind": "rollback"}))
    assert run_with(cli, t, "self-update", "--rollback", "--confirm") == 1
    assert "self-update rollback rolled_back: 1.0.0 -> 0.9.0 (unhealthy)" in capsys.readouterr().out


@pytest.mark.parametrize("extra", [["--check"], ["--version", "1.1.0"], ["--notes"]])
def test_rollback_takes_no_other_option(cli, capsys, extra):
    t = rollback_fake()
    assert run_with(cli, t, "self-update", "--rollback", *extra) == 2
    assert t.calls == []
