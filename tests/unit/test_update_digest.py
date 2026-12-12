"""Phase 4: the weekly update digest -- counts, the week guard, the event and the activity row."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import test_api_updates as base
from test_api_updates_versions import offer, put_row

from stackhull import notify
from stackhull.core import activity
from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records
from stackhull.updates import digest

api = base.api  # the fixture, shared


@pytest.fixture
def sunk(monkeypatch):
    got: list = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def test_counts_split_safe_from_manual_and_skip_quiet_apps(api):
    put_row(api.rt)
    offer(api.rt)
    assert digest.counts(api.rt) == {"available": 1, "safe": 1, "manual": 0}
    records.set_update_profile(api.rt.db, "a", "manual")
    assert digest.counts(api.rt) == {"available": 0, "safe": 0, "manual": 0}
    records.set_update_profile(api.rt.db, "a", "notify")  # announced, but the schedule would not take it
    assert digest.counts(api.rt) == {"available": 1, "safe": 0, "manual": 1}


def test_a_digest_is_owed_once_a_week(api, monkeypatch):
    assert digest.due(api.rt) is True  # never sent
    digest.send(api.rt, actor="scheduler")
    assert digest.due(api.rt) is False
    monkeypatch.setattr(digest, "_last_digest", lambda rt: datetime.now(UTC) - timedelta(days=8))
    assert digest.due(api.rt) is True


def test_send_emits_the_event_and_records_the_counts(api, sunk):
    put_row(api.rt)
    offer(api.rt)
    assert digest.send(api.rt, actor="scheduler") == {"available": 1, "safe": 1, "manual": 0}
    (event, data), = sunk
    assert event == "update_digest" and data["available"] == 1 and data["safe"] == 1
    rows = activity.list_recent(api.rt.db, action="updates.digest")
    assert len(rows) == 1 and rows[0].detail == {"available": 1, "safe": 1, "manual": 0}


def test_the_registered_job_completes_through_the_runner_and_records_its_row(api):
    """The scheduler submits the job by kind; the runner calls the handler with the job's parameters."""
    put_row(api.rt)
    offer(api.rt)
    runner = JobRunner(api.rt)
    job = runner.run_inline(digest.KIND, {}, actor="scheduler")
    assert job.status == "succeeded", job.error
    rows = activity.list_recent(api.rt.db, action="updates.digest")
    assert len(rows) == 1 and rows[0].detail == {"available": 1, "safe": 1, "manual": 0}


def test_nothing_available_sends_nothing_but_still_records(api, sunk):
    assert digest.send(api.rt, actor="scheduler") == {"available": 0, "safe": 0, "manual": 0}
    assert sunk == []
    assert len(activity.list_recent(api.rt.db, action="updates.digest")) == 1


def test_a_send_that_raises_fails_the_job_and_stays_owed(api, monkeypatch):
    """A broken send must not read as a sent digest: the job fails, says why, and nothing is recorded."""
    def broken(event, data):
        raise RuntimeError("the sink is down")

    monkeypatch.setattr(notify, "SINKS", [broken])
    put_row(api.rt)
    offer(api.rt)
    runner = JobRunner(api.rt)
    job = runner.run_inline(digest.KIND, {}, actor="scheduler")
    assert job.status == "failed" and "RuntimeError" in (job.error or "")
    assert any("could not be handed to every notifier" in line for line in runner.read_log(job.id)[0])
    assert activity.list_recent(api.rt.db, action="updates.digest") == []
    assert digest.due(api.rt) is True  # the next daily trigger tries again


def test_a_digest_sent_but_not_recorded_says_so(api, sunk, monkeypatch):
    """The notifiers have it; only the record failed: the log must not claim it was never sent."""
    real = digest.activity.record

    def full(db, *, action, **k):  # the job runner records through the same module: fail only the digest's row
        if action == digest.ACTION:
            raise OSError("disk full")
        return real(db, action=action, **k)

    put_row(api.rt)
    offer(api.rt)
    monkeypatch.setattr(digest.activity, "record", full)
    runner = JobRunner(api.rt)
    job = runner.run_inline(digest.KIND, {}, actor="scheduler")
    assert job.status == "failed" and [event for event, _ in sunk] == ["update_digest"]
    lines = runner.read_log(job.id)[0]
    assert any("handed to the notifiers but could not be recorded" in line for line in lines)
    assert not any("could not be handed" in line for line in lines)
