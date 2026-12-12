"""The ``links.status`` doctor check and the sync job's summary of the links that did not sync."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _links_helpers import LinkCtx, healthy, link_runtime

from stackhull.core.checks import run_checks
from stackhull.lifecycle.hooks import LINK_DEFERRED
from stackhull.links import reconcile

ALL = ("linkprov", "linkapi", "linkfile")


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    yield runtime
    runtime.db.close()


def ctx(rt):
    return SimpleNamespace(db=rt.db)


def seed(rt, status, error=None, *, mode="auto"):
    """Store one link row in ``status`` (the unique triple is replaced when it exists)."""
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO links(consumer, capability, provider, status, last_error, mode) "
            "VALUES (?,?,?,?,?,?)",
            ("linkapi", "arr:tv", "linkprov", status, error, mode),
        )


def test_the_doctor_fails_on_an_error_link(rt):
    seed(rt, "error", "provider returned 500")
    res = reconcile.check_links(ctx(rt))
    assert res.status == "fail"
    assert "linkapi ← linkprov (arr:tv): error" in res.summary and res.hint


def test_the_check_is_registered_for_the_doctor(rt):
    seed(rt, "error")
    (res,) = run_checks(ctx(rt), phase="doctor", ids=[reconcile.CHECK])
    assert res.id == "links.status" and res.status == "fail"


def test_a_conflict_fails(rt):
    seed(rt, "conflict", "the slot is held by another entry")
    res = reconcile.check_links(ctx(rt))
    assert res.status == "fail" and "Take over" in res.hint


def test_an_exists_unmanaged_row_warns(rt):
    seed(rt, "exists-unmanaged", "an entry StackHull did not make")
    res = reconcile.check_links(ctx(rt))
    assert res.status == "warn" and "exists-unmanaged" in res.summary and "Take over" in res.hint


@pytest.mark.parametrize("status,error", [
    ("pending", LINK_DEFERRED),  # the consumer runs its v1 image until its first update
    ("pending", reconcile.JOIN_DEFERRED),  # the consumer's redeploy joins the shared VPN
    ("pending", None),  # created but not attempted yet: not a failure
    ("checklist", "waiting on the operator's plex-signin item"),
    ("inactive", None),  # a link turned off
    ("ok", None),
])  # fmt: skip
def test_the_intended_states_do_not_fail(rt, status, error):
    seed(rt, status, error)
    res = reconcile.check_links(ctx(rt))
    assert res is not None and res.status == "ok"


@pytest.mark.parametrize("status,error", [
    ("error", "provider returned 500"),
    ("pending", None),
    ("exists-unmanaged", "an entry StackHull did not make"),
])  # fmt: skip
def test_a_manual_link_is_not_checked(rt, status, error):
    seed(rt, status, error, mode="manual")  # the operator's own decision, not a fault
    assert reconcile.check_links(ctx(rt)).status == "ok"


def test_no_link_is_ok(rt):
    res = reconcile.check_links(ctx(rt))
    assert res.status == "ok" and "no auto link is configured" in res.summary


def test_a_deferral_is_matched_by_equality_not_by_its_prefix(rt):
    seed(rt, "pending", "deferred: something else entirely")
    assert reconcile.check_links(ctx(rt)).status == "fail"


def test_the_sync_summary_flags_a_link_that_did_not_sync(rt, monkeypatch):
    report = reconcile.SyncReport(results=[
        reconcile.LinkResult(1, "linkapi", "linkprov", "arr:tv", "auto", "error", 0, "provider returned 500"),
        reconcile.LinkResult(2, "linkapi", "linkprov", "arr:tv", "auto", "ok"),
        reconcile.LinkResult(3, "linkfile", "linkprov", "arr:tv", "auto", "deferred", 0, LINK_DEFERRED),
    ])  # fmt: skip
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope=None, **kw: report)
    job = LinkCtx(rt)
    reconcile._job(job, {"app": "linkapi"})  # the job's own summary
    assert "1 not ok" in job.text  # the deferred v1 link is intended, not a failure
    assert "warning: linkapi ← linkprov (arr:tv): error (provider returned 500)" in job.text


def test_the_sync_summary_of_a_clean_run_carries_no_warning(rt, monkeypatch):
    report = reconcile.SyncReport(results=[
        reconcile.LinkResult(1, "linkapi", "linkprov", "arr:tv", "auto", "ok"),
        reconcile.LinkResult(2, "linkfile", "linkprov", "arr:tv", "manual", "error", 0, "stale"),
    ])  # fmt: skip
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope=None, **kw: report)
    job = LinkCtx(rt)
    reconcile._job(job, {"app": "linkapi"})
    assert "0 not ok" in job.text and "warning:" not in job.text  # a manual link is not the sync's business
