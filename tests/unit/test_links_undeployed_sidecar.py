"""A link to a provider's sidecar that a StackHull update added waits for the provider's redeploy.

A StackHull self-update never redeploys an app. qBittorrent, updated, declares a ``metrics`` provide served by an
``exporter`` sidecar, but it keeps its old deployment until the operator redeploys it, so no ``exporter`` container
exists. The link is not ``ok`` (nothing answers) and not an ``error`` the reconciler retries forever: it stops at the
``checklist`` with the step to take, keeps what it had written, and syncs once the redeploy created the container.
A sidecar that exists, even a restarting one, is judged as before.
"""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from _links_helpers import FIXTURES, LinkCtx, healthy, install, reload, rows

from stackhull.core.jobs import JobRunner
from stackhull.lifecycle import records, redeploy
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.links import reconcile
from stackhull.links.reconcile import sync

BEFORE = """id: expprov
name: Expprov
group: manage
manifest_version: 1
containers:
  main: { image: example.com/expprov, tag: "1", runs_as: image, web_port: 8085 }
exposure: { default: internal, allowed: [internal] }
health: { docker: { container: main } }
"""
# what the update ships: the same app plus an exporter sidecar that serves the ``metrics`` capability
AFTER = BEFORE.replace("exposure:", """sidecars:
  exporter: { image: example.com/expprov-exporter, tag: "1", runs_as: image, essential: false }
exposure:""") + "provides: [{ capability: metrics, container: exporter, port: 8090, path: /metrics }]\n"
REFS = [{"kind": "scrape", "id": "expprov", "name": "http://expprov-exporter:8090/metrics"}]
WHY = ("expprov: its exporter container is not deployed yet (added by a StackHull update); "
       "redeploy expprov (cs redeploy expprov) and this syncs")


def define(rt, text):
    """Write ``expprov``'s manifest and make the registry read it, as the next StackHull version's wheel does."""
    (rt.root / "expprov" / "app.yml").write_text(text, encoding="utf-8")
    reload(rt, rt.root)


@pytest.fixture
def srt(life, tmp_path, monkeypatch):
    """``expprov`` deployed from its pre-update definition, and a ``metrics`` consumer; then the update lands."""
    root = tmp_path / "apps"
    shutil.copytree(FIXTURES / "linkmetrics", root / "linkmetrics")
    (root / "expprov").mkdir()
    (root / "expprov" / "app.yml").write_text(BEFORE, encoding="utf-8")
    monkeypatch.setattr(redeploy, "health_gate", lambda c, m, **kw: None)
    monkeypatch.setattr(redeploy, "run_phase", lambda *a, **kw: SimpleNamespace(ok=True, status="ok", message=""))
    rt = life.build()
    rt.root = root
    reload(rt, root)
    healthy(monkeypatch, reconcile)
    install(rt, "linkmetrics")
    records.upsert_app(rt.db, "expprov", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(rt.db, "expprov", 1)
    records.set_desired_state(rt.db, "expprov", "running")
    redeploy_app(StubCtx(rt), "expprov")  # the old definition: only cs-expprov
    define(rt, AFTER)  # the update: nothing is redeployed
    return rt


def only(rt):
    (row,) = [r for r in rows(rt) if r["provider"] == "expprov"]
    return row


def test_a_sidecar_that_the_update_added_stops_the_link_at_a_checklist(srt):
    assert srt.docker.inspect_container("cs-expprov") is not None
    assert srt.docker.inspect_container("cs-expprov-exporter") is None
    (res,) = sync(LinkCtx(srt)).results
    assert (res.consumer, res.capability, res.provider, res.status) == ("linkmetrics", "metrics", "expprov", "checklist")
    row = only(srt)
    assert (row["status"], row["last_error"], row["fail_count"]) == ("checklist", WHY, 0)
    assert json.loads(row["managed_refs_json"]) == []  # nothing was ever written


def test_what_the_link_had_written_is_kept(srt):
    sync(LinkCtx(srt))
    with srt.db.transaction() as conn:
        conn.execute("UPDATE links SET managed_refs_json = ? WHERE provider = 'expprov'", (json.dumps(REFS),))
    sync(LinkCtx(srt))
    row = only(srt)
    assert row["status"] == "checklist" and json.loads(row["managed_refs_json"]) == REFS


def test_the_message_says_added_by_an_update_only_for_a_container_the_deployment_lacks(srt):
    redeploy_app(StubCtx(srt), "expprov")  # the exporter now has an image ref ...
    srt.docker.containers.pop("cs-expprov-exporter")  # ... but its container is gone (removed by hand)
    sync(LinkCtx(srt))
    assert only(srt)["last_error"] == WHY.replace(" (added by a StackHull update)", "")


def test_the_redeploy_creates_the_exporter_and_the_requeued_sync_goes_ok(srt):
    sync(LinkCtx(srt))
    srt.runner = JobRunner(srt)  # not started: jobs stay queued
    redeploy_app(StubCtx(srt), "expprov")
    assert srt.docker.inspect_container("cs-expprov-exporter") is not None
    job = reconcile.on_app_healthy(srt, "expprov")  # what the redeploy's health gate calls
    assert job is not None
    params = srt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job,)).fetchone()[0]
    assert json.loads(params) == {"app": "expprov"}
    (res,) = sync(LinkCtx(srt), {"app": "expprov"}).results
    row = only(srt)
    assert res.status == "ok" and row["status"] == "ok" and row["last_error"] is None
    assert json.loads(row["managed_refs_json"]) == REFS


def test_a_healthy_provider_with_no_such_link_queues_nothing(srt):
    srt.runner = JobRunner(srt)
    redeploy_app(StubCtx(srt), "expprov")
    assert reconcile.on_app_healthy(srt, "expprov") is None  # no row waits on it


def test_a_restarting_exporter_keeps_the_unchanged_path(srt):
    srt.docker.add_container("cs-expprov-exporter", project="cs-expprov", service="exporter", status="restarting")
    (res,) = sync(LinkCtx(srt)).results
    assert res.status == "ok" and only(srt)["last_error"] is None  # its health is the gate's business


def test_a_provider_whose_main_is_gone_is_left_to_the_health_check(srt):
    srt.docker.containers.pop("cs-expprov")
    (res,) = sync(LinkCtx(srt)).results
    assert res.status == "ok"  # the probe is stubbed healthy; "redeploy it" would not explain a missing app
    assert "not deployed yet" not in (only(srt)["last_error"] or "")


def test_a_main_provide_never_waits_on_a_sidecar(srt):
    define(srt, BEFORE + "provides: [{ capability: metrics, port: 8085, path: /metrics }]\n")
    (res,) = sync(LinkCtx(srt)).results
    assert res.status == "ok"


def test_the_redeploy_step_comes_before_the_consumers_precheck(srt, monkeypatch):
    """A "rotate api-key" step would be refused (409) while the provider is pending: redeploy it first."""
    rotate = ("checklist", "expprov: rotate api-key (Credentials -> api-key)", 0)
    seen = []
    monkeypatch.setattr(reconcile._Sync, "precheck", lambda self, row: seen.append(row["provider"]) or rotate)
    (res,) = sync(LinkCtx(srt)).results
    assert (res.status, only(srt)["last_error"], seen) == ("checklist", WHY, [])  # the precheck never ran
    redeploy_app(StubCtx(srt), "expprov")  # the operator's redeploy; its health gate requeues the link
    (res,) = sync(LinkCtx(srt), {"app": "expprov"}).results
    assert (res.status, only(srt)["last_error"], seen) == ("checklist", rotate[1], ["expprov"])  # now the rotate step
