"""``cs schedule list`` and ``cs schedule run`` through the local API."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull.core.scheduler import Daily, Interval, Scheduler

ROWS = [
    {"name": "backups.run", "enabled": False, "trigger": None, "next_run": None, "last_job": None,
     "live": False},
    {"name": "health.sweep", "enabled": True, "trigger": {"kind": "interval", "seconds": 3600, "jitter": 300},
     "next_run": "2026-06-01T13:02:11+02:00", "last_job": 41, "live": True},
    {"name": "jobs.prune", "enabled": True, "trigger": {"kind": "daily", "at": "04:15", "jitter": 0},
     "next_run": "2026-06-02T04:15:00+02:00", "last_job": 40, "live": False},
]  # fmt: skip


def prune(rt):
    return rt.runner.submit("jobs.prune", {}, actor="scheduler")


@pytest.fixture
def daemon(cli):
    """The local API over a real runtime (its runner runs the jobs) with a scheduler of the test's own."""
    cli.build()
    cli.client()  # builds the app and starts the runner
    s = Scheduler(cli.rt)
    s.register("demo.job", Interval(60), prune)
    s.register("demo.guarded", Daily("05:10"), lambda rt: None)
    s.register("demo.off", lambda settings: None, prune)
    cli.api.app.state.scheduler = s
    return cli


def test_list_prints_a_table(cli, capsys):
    fake = Fake({("GET", "/api/system/schedules"): [jdoc(ROWS)]})
    assert run_with(cli, fake, "schedule", "list") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["NAME", "ENABLED", "TRIGGER", "NEXT", "RUN", "LIVE"]
    assert lines[1].split() == ["backups.run", "no", "off", "-", "no"]
    assert lines[2].split() == ["health.sweep", "yes", "every", "3600s", "+300s", "2026-06-01T13:02:11+02:00",
                                "job", "41"]  # fmt: skip
    assert lines[3].split() == ["jobs.prune", "yes", "daily", "04:15", "2026-06-02T04:15:00+02:00", "no"]


def test_list_json_prints_the_api_body_unchanged(daemon, capsys):
    assert daemon.run("schedule", "list", "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert out == daemon.client().get("/api/system/schedules")
    assert [r["name"] for r in out] == ["demo.guarded", "demo.job", "demo.off"]


def test_run_prints_the_job_id(daemon, capsys):
    assert daemon.run("schedule", "run", "demo.job") == 0
    job = int(capsys.readouterr().out.strip())
    assert daemon.rt.runner.get(job).kind == "jobs.prune"


def test_run_json_prints_the_api_body(daemon, capsys):
    assert daemon.run("schedule", "run", "demo.job", "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) == {"name", "job"} and out["name"] == "demo.job" and isinstance(out["job"], int)


def test_run_wait_follows_the_job_to_its_end(daemon, capsys):
    assert daemon.run("schedule", "run", "demo.job", "--wait") == 0
    out = capsys.readouterr().out
    job = daemon.rt.db.connection().execute("SELECT max(id) AS id FROM jobs").fetchone()["id"]
    assert f"job {job}: jobs.prune" in out and f"job {job} succeeded" in out


def test_run_json_wait_keeps_stdout_json(daemon, capsys):
    assert daemon.run("schedule", "run", "demo.job", "--json", "--wait") == 0
    out = json.loads(capsys.readouterr().out)
    assert daemon.rt.runner.get(out["job"]).status == "succeeded"


@pytest.mark.parametrize("extra", [(), ("--wait",)])
def test_run_with_no_job_prints_the_no_job_line(daemon, capsys, extra):
    assert daemon.run("schedule", "run", "demo.guarded", *extra) == 0
    assert capsys.readouterr().out.strip() == "demo.guarded: no job queued (the schedule's own guard skipped this run)"


def test_run_json_with_no_job_prints_a_null_job(daemon, capsys):
    assert daemon.run("schedule", "run", "demo.guarded", "--json") == 0
    assert json.loads(capsys.readouterr().out) == {"name": "demo.guarded", "job": None}


@pytest.mark.parametrize(("name", "message"), [
    ("no.such", "unknown schedule 'no.such'"),
    ("demo.off", "schedule demo.off is disabled"),
])  # fmt: skip
def test_an_api_refusal_exits_1_with_its_message(daemon, capsys, name, message):
    assert daemon.run("schedule", "run", name) == 1
    io = capsys.readouterr()
    assert io.out == "" and io.err.strip() == message


def test_a_live_job_is_refused(daemon, capsys, monkeypatch):
    monkeypatch.setattr(Scheduler, "_job_live", lambda self, job_id: job_id is not None)
    assert daemon.run("schedule", "run", "demo.job") == 0
    capsys.readouterr()
    assert daemon.run("schedule", "run", "demo.job") == 1
    assert "still running" in capsys.readouterr().err
