"""The dry-run report: no secret value in the text, the JSON or the DEBUG logs."""

from __future__ import annotations

import json
import logging

from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.migrate.dryrun import Probes, render_text, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker


def test_report_contains_no_secret_values(tmp_path, caplog):
    fx = build_v1(tmp_path, extras=True)
    caplog.set_level(logging.DEBUG)
    report = run_dry_run(
        fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
        state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None),
    )  # fmt: skip
    text = "\n".join(render_text(report.to_dict()))
    blob = json.dumps(report.to_dict())
    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert len(fx.canaries.all) >= 30 and logs
    for canary in fx.canaries.all:
        assert canary not in text
        assert canary not in blob
        assert canary not in logs


def test_cli_output_and_logs_hold_no_canary(tmp_path, monkeypatch, capsys, caplog):
    from stackhull import cli as cli_pkg
    from stackhull.cli import commands

    fx = build_v1(tmp_path, extras=True)
    monkeypatch.setenv("CS_STATE_DIR", str(tmp_path / "mgr" / "state"))
    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    monkeypatch.setattr(commands._common, "make_docker", lambda: fx.docker)
    monkeypatch.setattr(commands._common, "make_host_env", lambda: fx.env)
    caplog.set_level(logging.DEBUG)
    seen = []
    for extra in ((), ("--json",)):
        assert cli_pkg.main(["migrate", "--dry-run", *extra, "--v1-state", str(fx.state_path)]) in (0, 2)
        cap = capsys.readouterr()
        seen += [cap.out, cap.err]
    seen.append("\n".join(r.getMessage() for r in caplog.records))
    assert seen[0] and seen[2]
    for canary in fx.canaries.all:
        assert not any(canary in s for s in seen)


def test_stored_row_api_responses_and_job_log_hold_no_canary(cli, cheap_hash, tmp_path, monkeypatch):
    from _api_helpers import make_api

    from stackhull.migrate import jobs as migrate_jobs

    fx = build_v1(tmp_path, extras=True)
    api = make_api(cli)
    api.rt.docker = fx.docker
    monkeypatch.setattr(migrate_jobs, "make_host_env", lambda: fx.env)
    job = api.rt.runner.run_inline("migrate.dryrun", {}, actor="operator")
    assert job.status == "succeeded"
    c = api.client()
    latest = c.get("/api/migrate/dry-run/latest")
    seen = [
        api.rt.db.connection().execute("SELECT report_json FROM migrate_reports").fetchone()[0],
        latest.text, c.get(f"/api/migrate/dry-run/{latest.json()['id']}").text,
        c.get("/api/migrate/v1").text, "\n".join(api.rt.runner.read_log(job.id)[0]),
    ]
    assert all(seen) and len(fx.canaries.all) >= 30
    for canary in fx.canaries.all:
        assert not any(canary in s for s in seen)
