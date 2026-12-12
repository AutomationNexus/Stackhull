"""The nightly drift check, its job, schedule and doctor check (with the Docker fake)."""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from stackhull.core import activity, jobs
from stackhull.core.checks import run_checks
from stackhull.core.locks import acquire
from stackhull.lifecycle import drift, records, stackfiles

ENV = "CS_SECRET__TOKEN='s3cr3t-env-value'\n"

DIGEST = "sha256:" + "a" * 64
RHASH = "sha256:" + "b" * 64
REPO = "registry.example.com/app"
WRITES = {"compose_up", "compose_down", "compose_pull", "compose_restart", "compose_stop", "compose_start",
          "compose_recreate",
          "pull_image", "remove_image", "start_container", "stop_container", "restart_container",
          "network_create", "network_remove", "run_oneshot", "exec", "exec_tty"}  # fmt: skip
READS = {"list_containers", "inspect_container", "inspect_image", "list_images", "compose_ps"}


def deploy(rt, app="a", keys=("main",), rev=1, *, env=ENV, files=None):
    """Install ``app`` with a clean baseline (a harvest) so file drift starts from a known state."""
    records.upsert_app(rt.db, app, options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, app, 1)
    refs = {k: {"repo": REPO, "tag": "1", "digest": DIGEST} for k in keys}
    dep_id = records.insert_deployment(
        rt.db, app, rev=rev, image_refs=refs, render_hash=RHASH, status="active")
    stack = rt.paths.stacks / app
    stack.mkdir(parents=True, exist_ok=True)
    (stack / "compose.yml").write_text(f"labels:\n  io.stackhull.render-hash: {RHASH}\n", encoding="utf-8")
    (stack / ".env").write_text(env, encoding="utf-8")
    for rel, data in (files or {}).items():
        path = stack / "files" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    stackfiles.harvest(rt, app, dep_id)
    for k in keys:
        up(rt, app, k)


def up(rt, app, key, *, image=f"{REPO}@{DIGEST}", labels=None, status="running"):
    name = f"cs-{app}" if key == "main" else f"cs-{app}-{key}"
    lab = {"io.stackhull.rev": "1", "io.stackhull.render-hash": RHASH} | (labels or {})
    rt.docker.add_container(name, image=image, labels=lab, project=f"cs-{app}", status=status)


@pytest.fixture
def rt(cli):
    r = cli.build(apps={"a": {}, "b": {}})
    deploy(r)
    return r


def kinds(rt):
    return drift.check_drift(rt).drift


def test_a_matching_app_reports_nothing(rt):
    assert drift.check_drift(rt) == drift.DriftReport()


def test_a_changed_digest_reports_digest(rt):
    up(rt, "a", "main", image=f"{REPO}@sha256:{'c' * 64}")
    assert kinds(rt) == {"a": ["digest"]}


def test_a_changed_label_reports_labels(rt):
    up(rt, "a", "main", labels={"io.stackhull.render-hash": "sha256:" + "d" * 64})
    assert kinds(rt) == {"a": ["labels"]}
    up(rt, "a", "main", labels={"io.stackhull.rev": "7"})
    assert kinds(rt) == {"a": ["labels"]}


def test_a_missing_container_reports_missing(rt):
    deploy(rt, "b", keys=("main", "db"))
    del rt.docker.containers["cs-b-db"]
    assert kinds(rt) == {"b": ["missing"]}


def test_an_extra_container_reports_extra(rt):
    up(rt, "a", "worker")
    assert kinds(rt) == {"a": ["extra"]}


def test_a_missing_or_relabelled_compose_file_reports_stack_file(rt):
    path = rt.paths.stacks / "a" / "compose.yml"
    path.write_text("labels:\n  io.stackhull.render-hash: sha256:other\n", encoding="utf-8")
    assert kinds(rt) == {"a": ["stack_file"]}
    path.unlink()
    assert kinds(rt) == {"a": ["stack_file"]}


def test_a_hand_edited_compose_body_is_a_files_kind(rt):
    path = rt.paths.stacks / "a" / "compose.yml"
    path.write_text(f"labels:\n  io.stackhull.render-hash: {RHASH}\nservices:\n  a: {{}}\n",
                    encoding="utf-8")  # fmt: skip
    report = drift.check_drift(rt)
    assert report.drift == {"a": ["files"]}
    assert report.paths == {"a": ["compose.yml"]}
    assert report.unchecked == []


def test_compose_is_listed_once_when_stack_file_also_fires(rt):
    stack = rt.paths.stacks / "a"
    (stack / "compose.yml").write_text("hand edited, no render hash\n", encoding="utf-8")
    (stack / ".env").write_text("CS_SECRET__TOKEN='rotated'\n", encoding="utf-8")
    report = drift.check_drift(rt)
    assert report.drift == {"a": ["files", "stack_file"]}
    assert report.paths == {"a": [".env"]}  # compose.yml is skipped, never double-listed


def test_an_edited_env_file_is_a_files_kind(rt):
    (rt.paths.stacks / "a" / ".env").write_text("CS_SECRET__TOKEN='rotated'\n", encoding="utf-8")
    report = drift.check_drift(rt)
    assert report.drift == {"a": ["files"]} and report.paths == {"a": [".env"]}


def test_an_edited_files_entry_is_a_files_kind(rt):
    deploy(rt, "b", files={"conf/app.conf": b"db_pass = hunter2\n"})
    (rt.paths.stacks / "b" / "files" / "conf" / "app.conf").write_bytes(b"db_pass = changed\n")
    report = drift.check_drift(rt)
    assert report.drift == {"b": ["files"]}
    assert report.paths == {"b": ["files/conf/app.conf"]}


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only")
def test_a_mode_only_change_is_a_files_kind(rt):
    path = rt.paths.stacks / "a" / "compose.yml"
    os.chmod(path, (path.stat().st_mode & 0o777) ^ 0o040)  # toggle a bit; size and digest are unchanged
    report = drift.check_drift(rt)
    assert report.drift == {"a": ["files"]} and report.paths == {"a": ["compose.yml"]}


def test_an_extra_file_under_files_is_a_files_kind(rt):
    stack = rt.paths.stacks / "a"
    (stack / "files").mkdir(exist_ok=True)
    (stack / "files" / "intruder.conf").write_bytes(b"planted")
    report = drift.check_drift(rt)
    assert report.drift == {"a": ["files"]} and report.paths == {"a": ["files/intruder.conf"]}


def test_a_hook_owned_file_is_not_flagged(rt):
    stack = rt.paths.stacks / "a"
    (stack / "files").mkdir(exist_ok=True)
    (stack / "files" / "managed.conf").write_bytes(b"a hook wrote this")
    (stack / ".hook-files").write_text("managed.conf\n", encoding="utf-8")
    report = drift.check_drift(rt)
    assert report.drift == {} and report.paths == {} and report.unchecked == []


def test_a_pre_baseline_deployment_is_unchecked_not_drifted(rt):
    records.replace_deployment_files(rt.db, records.active_deployment(rt.db, "a").id, [])
    lines = []
    report = drift.check_drift(rt, SimpleNamespace(step=lambda n: None, log=lines.append))
    assert report.unchecked == ["a"] and report.drift == {} and report.paths == {}
    assert len([line for line in lines if "unchecked" in line]) == 1
    assert "a" in lines[0]


def test_files_drift_records_paths_only_never_a_value_or_digest(rt):
    stack = rt.paths.stacks / "a"
    (stack / ".env").write_text("CS_SECRET__TOKEN='rotated-s3cr3t'\n", encoding="utf-8")
    (stack / "files").mkdir(exist_ok=True)
    (stack / "files" / "extra.conf").write_text("CS_SECRET__PW='hunter2'\n", encoding="utf-8")
    lines = []
    report = drift.check_drift(rt, SimpleNamespace(step=lambda n: None, log=lines.append))
    assert report.paths == {"a": [".env", "files/extra.conf"]}
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    row = activity.list_recent(rt.db, action=drift.ACTION)[0]
    text = json.dumps(row.detail) + "\n".join(lines)
    assert "hunter2" not in text and "rotated-s3cr3t" not in text
    assert RHASH not in text and DIGEST not in text  # no digest or render hash either


def test_a_stopped_container_is_not_drift(rt):
    up(rt, "a", "main", image=f"{REPO}@sha256:{'c' * 64}", labels={"io.stackhull.rev": "9"}, status="exited")
    assert kinds(rt) == {}


def test_a_busy_app_lock_gives_skipped_busy(rt):
    deploy(rt, "b")
    up(rt, "b", "main", image=f"{REPO}@sha256:{'c' * 64}")
    out = []
    with acquire("app:b", timeout=1, owner="test", paths=rt.paths):  # held here; the check runs in another thread
        t = threading.Thread(target=lambda: out.append(drift.check_drift(rt)))
        t.start()
        t.join()
    report = out[0]
    assert report.skipped == ["b"] and report.drift == {}
    assert drift.BUSY == "skipped (busy)"
    assert drift.check_drift(rt).drift == {"b": ["digest"]}


def test_the_fake_records_no_write_compose_pull_or_remove_call(rt):
    up(rt, "a", "main", image=f"{REPO}@sha256:{'c' * 64}")
    up(rt, "a", "worker")
    rt.docker.calls.clear()
    job = rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    assert job.status == "succeeded"
    called = {c.method for c in rt.docker.calls}
    assert called and called <= READS
    assert not called & WRITES and not [m for m in called if m.startswith("compose_") and m != "compose_ps"]


def test_the_apps_drift_row_is_written_every_run_and_holds_no_label_value_or_secret(rt):
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    clean = activity.list_recent(rt.db, action=drift.ACTION)
    assert len(clean) == 1 and clean[0].actor == "scheduler"
    assert clean[0].detail == {"apps": "none", "skipped": [], "cancelled": False}
    up(rt, "a", "main", labels={"io.stackhull.rev": "s3cr3t-label-value", "x.token": "tok-123"})
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    rows = activity.list_recent(rt.db, action=drift.ACTION)
    assert len(rows) == 2
    assert rows[0].detail["apps"] == {"a": ["labels"]}
    text = json.dumps([r.detail for r in rows])
    assert "s3cr3t-label-value" not in text and "tok-123" not in text and RHASH not in text


def _doctor(rt):
    return [r for r in run_checks(rt.check_context, phase="doctor", ids=[drift.ACTION])]


def test_the_doctor_check_is_ok_warns_with_the_app_list_and_warns_after_48_h(rt, monkeypatch):
    assert _doctor(rt) == []  # no run yet: nothing to report
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    (res,) = _doctor(rt)
    assert res.id == "apps.drift" and res.status == "ok"
    up(rt, "a", "worker")
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")
    (res,) = _doctor(rt)
    assert res.status == "warn" and "a (extra)" in res.summary
    assert res.hint == "redeploy a to restore the managed state"
    assert res.data["apps"] == {"a": ["extra"]}
    assert res.summary.startswith("drift at the last check (")
    real = drift._now()
    monkeypatch.setattr(drift, "_now", lambda: real + timedelta(hours=49))
    (res,) = _doctor(rt)
    assert res.status == "warn" and res.summary == "drift check has not run for 48 h"
    assert res.data["age_s"] >= 49 * 3600


def _iso(hours):  # now + hours, in db.now_iso's form
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat(timespec="seconds").replace("+00:00", "Z")


def _checked(rt, monkeypatch, age_h=5):
    """Run the drift check, date every deployment so far 1 h before it, and let doctor run ``age_h`` hours later."""
    rt.runner.run_inline(drift.KIND, {}, actor="scheduler")  # activity is append-only: its row keeps its ts
    rt.db.connection().execute("UPDATE deployments SET created_at = ?", (_iso(-1),))
    later = datetime.now(UTC) + timedelta(hours=age_h)
    monkeypatch.setattr(drift, "_now", lambda: later)


def _after(rt, app):  # date the app's deployments 1 h after the check row
    rt.db.connection().execute("UPDATE deployments SET created_at = ? WHERE app_id = ?", (_iso(1), app))


def _failed(rt, app):
    dep = records.insert_deployment(rt.db, app, status="failed", image_refs={}, render_hash=RHASH)
    rt.db.connection().execute("UPDATE deployments SET created_at = ? WHERE id = ?", (_iso(1), dep))


def test_the_doctor_check_gives_the_age_of_its_last_run(rt, monkeypatch):
    _checked(rt, monkeypatch)
    (res,) = _doctor(rt)
    assert res.status == "ok" and res.summary == "no app had drifted at the last check (5 h ago)"
    assert isinstance(res.data["age_s"], int) and 5 * 3600 <= res.data["age_s"] < 5 * 3600 + 60
    assert res.data["deploys_since"] == {} and res.data["failed_since"] == []


def test_the_doctor_names_files_drift_and_keeps_the_redeploy_hint(rt, monkeypatch):
    (rt.paths.stacks / "a" / ".env").write_text("CS_SECRET__TOKEN='rotated'\n", encoding="utf-8")
    _checked(rt, monkeypatch)
    (res,) = _doctor(rt)
    assert res.status == "warn" and "a (files)" in res.summary
    assert res.hint == "redeploy a to restore the managed state"
    assert res.data["paths"] == {"a": [".env"]} and res.data["unchecked"] == []


def test_the_doctor_notes_unchecked_apps_without_warning(rt, monkeypatch):
    records.replace_deployment_files(rt.db, records.active_deployment(rt.db, "a").id, [])
    _checked(rt, monkeypatch)
    (res,) = _doctor(rt)
    assert res.status == "ok" and res.hint is None
    assert res.summary == ("no app had drifted at the last check (5 h ago); "
                           "file drift not checked yet (no baseline): a")  # fmt: skip
    assert res.data["unchecked"] == ["a"] and res.data["apps"] == {}


def test_a_failed_deployment_after_the_last_check_warns_names_the_app_and_hints_a_rerun(rt, monkeypatch):
    deploy(rt, "b")
    _checked(rt, monkeypatch)
    _failed(rt, "b")
    (res,) = _doctor(rt)
    assert res.status == "warn" and res.hint == "cs schedule run system.drift_check"
    assert res.summary == ("no app had drifted at the last check (5 h ago); "
                           "1 deployment(s) failed since the last drift check (b)")  # fmt: skip
    assert res.data["failed_since"] == ["b"] and res.data["deploys_since"] == {"failed": 1}
    up(rt, "a", "worker")  # an existing drift warn keeps its summary; the failures are appended
    _checked(rt, monkeypatch, age_h=4)
    _failed(rt, "b")
    _failed(rt, "a")
    (res,) = _doctor(rt)
    assert res.status == "warn" and res.summary == ("drift at the last check (4 h ago): a (extra); "
                                                    "2 deployment(s) failed since the last drift check (a, b)")
    assert res.data["apps"] == {"a": ["extra"]} and res.data["failed_since"] == ["a", "b"]


def test_a_failed_deployment_before_the_last_check_changes_nothing(rt, monkeypatch):
    deploy(rt, "b")
    _failed(rt, "b")
    _checked(rt, monkeypatch)
    (res,) = _doctor(rt)
    assert res.status == "ok" and res.summary == "no app had drifted at the last check (5 h ago)"
    assert res.data["deploys_since"] == {} and res.data["failed_since"] == [] and res.hint is None


def test_a_non_failed_deploy_after_the_last_check_keeps_ok_and_notes_it(rt, monkeypatch):
    _checked(rt, monkeypatch)
    deploy(rt, "b")
    records.insert_deployment(rt.db, "b", status="superseded", image_refs={}, render_hash=RHASH)
    _after(rt, "b")
    (res,) = _doctor(rt)
    assert res.status == "ok" and res.summary == "no app had drifted at the last check (5 h ago); 2 deploy(s) since"
    assert res.data["deploys_since"] == {"active": 1, "superseded": 1} and res.data["failed_since"] == []


def test_the_schedule_is_registered_once_and_submits_the_drift_kind():
    seen = []
    drift.register_schedule(SimpleNamespace(register=lambda n, t, fn: seen.append((n, t, fn))))
    assert len(seen) == 1
    name, trigger, fn = seen[0]
    assert name == "system.drift_check" and (trigger.at, trigger.jitter) == ("04:45", 600)
    submitted = []
    fn(SimpleNamespace(runner=SimpleNamespace(submit=lambda k, p, **kw: submitted.append((k, p, kw)))))
    assert submitted == [("system.drift_check", {}, {"actor": "scheduler"})]
    from stackhull.api.lifespan import SCHEDULES

    assert SCHEDULES.count(drift.register_schedule) == 1


def test_a_cancelled_run_stops_between_apps_and_still_writes_its_row(rt):
    deploy(rt, "b")
    ctx = SimpleNamespace(runtime=rt, log=lambda m: None)
    calls = []

    def step(name):
        calls.append(name)
        if len(calls) == 2:
            raise jobs.JobCancelled("cancelled")

    ctx.step = step
    with pytest.raises(jobs.JobCancelled):
        drift._job(ctx, {})
    assert calls == ["check a", "check b"]
    assert activity.list_recent(rt.db, action=drift.ACTION)[0].detail["cancelled"] is True
