"""``sync_daemon_scrape`` writes the daemon's scrape file, the credential, and never leaks the token."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx, make_runtime

from stackhull.core import redaction
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import records
from stackhull.lifecycle.hookctx import build_context
from stackhull.links import daemon_scrape
from stackhull.links.daemon_scrape import NAME, sync_daemon_scrape

APPS = Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps"


@pytest.fixture
def rt(state_dir, tmp_path):
    root = tmp_path / "apps"
    shutil.copytree(APPS / "prometheus", root / "prometheus")
    runtime = make_runtime(state_dir, root)
    runtime.bootstrap = SimpleNamespace(port=8800)
    records.upsert_app(runtime.db, "prometheus", options={}, exposure="internal", auth_mode="sso")
    records.mark_installed(runtime.db, "prometheus", 1)
    runtime.docker.add_container("cs-prometheus", project="cs-prometheus", service="main", status="running",
                                labels={MANAGED_LABEL: "true"})
    yield runtime
    runtime.db.close()


def files_dir(rt) -> Path:
    return rt.paths.stacks / "prometheus" / "files" / "scrape"


def restarts(rt) -> int:
    return sum(1 for c in rt.docker.calls if c.method == "restart_container")


def run(rt) -> bool:
    ctx = build_context(StubCtx(rt), "prometheus", mode="reconcile")
    ctx.arm(60.0)
    return sync_daemon_scrape(rt, ctx)


def token(rt) -> str:
    return rt.secrets.get(NAME).reveal()


def test_it_writes_the_scrape_file_and_the_credential_and_the_second_run_changes_nothing(rt):
    assert run(rt) is True
    tok = token(rt)
    scrape = (files_dir(rt) / "cs-daemon.yml").read_text(encoding="utf-8")
    job = yaml.safe_load(scrape)["scrape_configs"][0]
    assert job["job_name"] == "cs-daemon" and job["metrics_path"] == "/api/metrics"
    assert job["authorization"] == {"type": "Bearer", "credentials_file": "/etc/prometheus/scrape/cs-daemon.cred"}
    (static,) = job["static_configs"]
    assert static["labels"] == {"cs_app": "cs-daemon"} and static["targets"] == ["172.30.0.1:8800"]
    assert tok not in scrape
    cred = files_dir(rt) / "cs-daemon.cred"
    assert cred.read_text(encoding="utf-8") == tok
    if os.name == "posix":
        assert cred.stat().st_mode & 0o777 == 0o640
    assert restarts(rt) == 1
    before = restarts(rt)
    assert run(rt) is False
    assert restarts(rt) == before  # nothing changed: Prometheus is not restarted again
    assert token(rt) == tok  # the secret is generated once


def test_the_first_sync_restarts_prometheus_once(rt):
    run(rt)
    assert restarts(rt) == 1


def test_a_rotation_rewrites_the_credential_and_restarts_once(rt):
    run(rt)
    scrape = (files_dir(rt) / "cs-daemon.yml").read_text(encoding="utf-8")
    base = restarts(rt)
    rt.secrets.set(NAME, "rotated-scrape-token-value-0123456789", kind="token")
    assert run(rt) is True
    assert (files_dir(rt) / "cs-daemon.cred").read_text(encoding="utf-8") == "rotated-scrape-token-value-0123456789"
    assert (files_dir(rt) / "cs-daemon.yml").read_text(encoding="utf-8") == scrape
    assert restarts(rt) == base + 1


def test_a_failed_secret_read_removes_both_files(rt, monkeypatch):
    run(rt)
    assert (files_dir(rt) / "cs-daemon.cred").exists()
    base = restarts(rt)

    def broken(name):
        raise OSError("unreadable")

    monkeypatch.setattr(rt.secrets, "get", broken)
    assert run(rt) is True
    assert not (files_dir(rt) / "cs-daemon.cred").exists() and not (files_dir(rt) / "cs-daemon.yml").exists()
    assert restarts(rt) == base + 1


def test_without_a_bridge_endpoint_nothing_stale_is_left(rt, monkeypatch):
    run(rt)
    monkeypatch.setattr(daemon_scrape, "bridge_endpoint", lambda r: None)
    run(rt)
    assert not (files_dir(rt) / "cs-daemon.cred").exists() and not (files_dir(rt) / "cs-daemon.yml").exists()


def test_removing_prometheus_removes_both_files_and_a_host_without_it_gets_nothing(rt):
    ctx = StubCtx(rt)
    assert daemon_scrape.run(ctx) is True
    assert (files_dir(rt) / "cs-daemon.yml").exists()
    records.mark_removed(rt.db, "prometheus")
    assert daemon_scrape.run(ctx) is True
    assert not (files_dir(rt) / "cs-daemon.cred").exists() and not (files_dir(rt) / "cs-daemon.yml").exists()
    assert daemon_scrape.run(ctx) is False
    rt.secrets.delete(NAME)
    assert daemon_scrape.run(ctx) is False
    assert not rt.secrets.exists(NAME)  # no Prometheus: the secret is not generated either


def test_the_token_is_in_no_log_activity_job_log_or_doctor_text(rt, caplog):
    ctx = StubCtx(rt)
    with caplog.at_level("DEBUG"):
        daemon_scrape.run(ctx)
        daemon_scrape.run(ctx)
    tok = token(rt)
    assert redaction.redact(f"x {tok} y") != f"x {tok} y"  # the registry knows it
    assert tok not in "\n".join(ctx.lines) + caplog.text
    rows = rt.db.connection().execute("SELECT * FROM activity").fetchall()
    assert tok not in json.dumps([tuple(r) for r in rows], default=str)
    from stackhull.net import preflight

    result = preflight.check_metrics_scrape(_check_ctx(rt))
    assert result is not None and tok not in json.dumps([result.summary, result.hint, result.data], default=str)


def test_the_openapi_snapshot_and_the_metrics_body_do_not_carry_the_token(cli):
    from _api_helpers import make_api

    from stackhull.api.openapi import SCHEMA_PATH

    api = make_api(cli)
    tok = api.rt.secrets.generate(NAME, kind="token").reveal()
    assert tok not in SCHEMA_PATH.read_text(encoding="utf-8")
    assert tok not in api.client().get("/api/metrics").text
    assert tok not in api.client(token=tok).get("/api/metrics").text


def _check_ctx(rt, **kw):
    from stackhull.core.checks import CheckContext

    return CheckContext(settings=rt.settings, docker=rt.docker, paths=rt.paths, listen_port=8800, host=rt.host,
                        secrets=rt.secrets, db=rt.db, registry=rt.registry, **kw)


def test_the_doctor_line_is_quiet_without_prometheus_and_warns_on_missing_or_stale_files(rt):
    from stackhull.net import preflight

    assert preflight.check_metrics_scrape(_check_ctx(rt)).status == "warn"  # installed, nothing written yet
    run(rt)
    result = preflight.check_metrics_scrape(_check_ctx(rt))
    assert result.status in ("ok", "warn")  # files present; the probe outcome depends on the fake docker
    rt.secrets.set(NAME, "rotated-scrape-token-value-0123456789", kind="token")
    assert preflight.check_metrics_scrape(_check_ctx(rt)).status == "warn"  # the credential file is older
    records.mark_removed(rt.db, "prometheus")
    assert preflight.check_metrics_scrape(_check_ctx(rt)) is None


def test_no_app_id_equals_the_daemon_scrape_job_label():
    assert not (APPS / daemon_scrape.JOB).exists()
    assert daemon_scrape.JOB not in {p.name for p in APPS.iterdir()}


def test_the_sync_runs_under_the_prometheus_lock_and_restarts_inside_it(rt):
    from stackhull.core import locks

    seen = []
    real = rt.docker.restart_container

    def restart(*a, **kw):
        seen.append("app:prometheus" in locks.held())
        return real(*a, **kw)

    rt.docker.restart_container = restart
    assert daemon_scrape.run(StubCtx(rt)) is True
    assert seen == [True]
    assert "app:prometheus" not in locks.held()  # taken and released


def test_a_busy_prometheus_lock_writes_and_restarts_nothing(rt, monkeypatch):
    from stackhull.core import locks

    def busy(*a, **kw):
        raise locks.LockBusy("app:prometheus")

    monkeypatch.setattr(daemon_scrape.locks, "acquire", busy)
    assert daemon_scrape.run(StubCtx(rt)) is False
    assert not files_dir(rt).exists() or not any(files_dir(rt).iterdir())
    assert restarts(rt) == 0
    assert not rt.secrets.exists(NAME)  # the secret is generated inside the lock too


def test_holding_a_later_app_lock_skips_without_an_error(rt):
    from stackhull.core import locks

    with locks.acquire("app:stalwart", timeout=1, owner="test", paths=rt.paths):
        assert daemon_scrape.run(StubCtx(rt)) is False  # app:prometheus would be out of order
    assert restarts(rt) == 0 and not rt.secrets.exists(NAME)


def test_a_cancelled_job_is_not_swallowed_by_the_reconcile_hook(rt, monkeypatch):
    from stackhull.links import reconcile

    class JobCancelled(Exception):
        pass

    def cancel(_ctx):
        raise JobCancelled()

    monkeypatch.setattr(daemon_scrape, "run", cancel)
    with pytest.raises(JobCancelled):
        reconcile._sync_daemon(StubCtx(rt))

    def boom(_ctx):
        raise RuntimeError("x")

    monkeypatch.setattr(daemon_scrape, "run", boom)
    reconcile._sync_daemon(StubCtx(rt))  # any other failure only logs


def test_a_lock_already_held_by_this_thread_is_kept_and_the_sync_still_writes_and_restarts(rt):
    from stackhull.core import locks

    with locks.acquire("app:prometheus", timeout=1, owner="test", paths=rt.paths):
        assert daemon_scrape.run(StubCtx(rt)) is True
        assert "app:prometheus" in locks.held()  # not released by the shortcut
    assert (files_dir(rt) / "cs-daemon.yml").exists() and restarts(rt) == 1


def test_a_skip_is_written_to_the_job_log_and_an_error_inside_the_lock_is_not_called_contention(rt, monkeypatch):
    from stackhull.core import locks

    ctx = StubCtx(rt)
    with locks.acquire("app:stalwart", timeout=1, owner="test", paths=rt.paths):
        assert daemon_scrape.run(ctx) is False
    assert any("daemon scrape skipped" in line for line in ctx.lines)

    def order_error(_jctx):
        raise locks.LockOrderError("raised inside the body")

    monkeypatch.setattr(daemon_scrape, "_run_locked", order_error)
    ctx2 = StubCtx(rt)
    with pytest.raises(locks.LockOrderError):
        daemon_scrape.run(ctx2)  # only the acquire is treated as contention
    assert not any("skipped" in line for line in ctx2.lines)
