"""Which ``sync`` scopes end a parked switch's ``degraded`` flag, and which never do."""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx, healthy, link_runtime, rows
from test_links_reconcile import ALL, failed, fake_phase, ok

from stackhull.lifecycle import switch_state
from stackhull.links import reconcile
from stackhull.links.reconcile import sync


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    runtime = link_runtime(state_dir, tmp_path, *ALL)
    healthy(monkeypatch, reconcile)
    yield runtime
    runtime.db.close()


def park(rt, apps):
    """A parked switch whose relink left ``apps`` degraded; returns its id."""
    sid = switch_state.create(rt.db, group="arr", from_app="a", to_app="b",
                              report={"degraded": True, "degraded_apps": list(apps)})  # fmt: skip
    switch_state.set_state(rt.db, sid, "parked")
    return sid


def degraded(rt, sid):
    r = switch_state.get(rt.db, sid).report
    return r["degraded"], r["degraded_apps"]


def only_fail(monkeypatch, app_id):
    """Every link hook of ``app_id`` fails; the others succeed."""
    fake_phase(monkeypatch, lambda app, phase: failed(RuntimeError("boom")) if app == app_id and phase.startswith("link_")
               else ok())  # fmt: skip


def test_an_app_scope_clears_that_app_and_keeps_the_others(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkapi", "linkfile"])
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert degraded(rt, sid) == (True, ["linkfile"])
    sync(LinkCtx(rt), {"app": "linkfile"})
    assert degraded(rt, sid) == (False, [])


def test_an_app_scope_does_not_clear_an_app_whose_link_errored(rt, monkeypatch):
    only_fail(monkeypatch, "linkapi")
    sid = park(rt, ["linkapi"])
    report = sync(LinkCtx(rt), {"app": "linkapi"})
    assert any(r.status == "error" for r in report.results)
    assert degraded(rt, sid) == (True, ["linkapi"])


def test_an_app_scope_sync_of_a_linked_peer_keeps_the_degraded_app(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkapi"])
    report = sync(LinkCtx(rt), {"app": "linkprov"})  # linkapi is in the results as a consumer, but was not re-checked whole
    assert {r.consumer for r in report.results} >= {"linkapi"}
    assert degraded(rt, sid) == (True, ["linkapi"])


def test_an_app_scope_clears_even_when_the_sync_had_no_results(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["ghost"])  # an app with no link row left: the sync result list is empty
    assert sync(LinkCtx(rt), {"app": "ghost"}).results == []
    assert degraded(rt, sid) == (False, [])


def test_an_app_scope_clears_the_provider_side_too(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkprov"])
    sync(LinkCtx(rt), {"app": "linkprov"})
    assert degraded(rt, sid) == (False, [])


def test_a_full_scope_clears_every_degraded_app_that_did_not_error_including_a_gone_one(rt, monkeypatch):
    only_fail(monkeypatch, "linkapi")
    sid = park(rt, ["linkapi", "linkfile", "ghost"])
    sync(LinkCtx(rt))
    assert degraded(rt, sid) == (True, ["linkapi"])  # linkfile synced and ghost is no longer installed


def test_a_full_scope_with_every_link_clean_clears_the_flag(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkapi", "ghost"])
    sync(LinkCtx(rt))
    assert degraded(rt, sid) == (False, [])


@pytest.mark.parametrize("scope", ["link_id", "provider", "capability"])
def test_a_partial_scope_clears_nothing(rt, monkeypatch, scope):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkapi", "linkfile", "linkprov"])
    reconcile._ensure_rows(rt, reconcile.desired_links(rt))  # the rows a first sync would create
    row = next(r for r in rows(rt) if r["consumer"] == "linkapi")
    sync(LinkCtx(rt), {scope: {"link_id": row["id"], "provider": "linkprov", "capability": row["capability"]}[scope]})
    assert degraded(rt, sid) == (True, ["linkapi", "linkfile", "linkprov"])


def test_a_partial_filter_wins_over_an_app_filter(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    sid = park(rt, ["linkapi"])
    sync(LinkCtx(rt), {"app": "linkapi", "provider": "linkprov"})  # _scope_rows picks the provider: not the whole app
    assert degraded(rt, sid) == (True, ["linkapi"])


def test_a_switch_that_is_not_parked_is_left_alone(rt, monkeypatch):
    fake_phase(monkeypatch, ok())
    running = switch_state.create(rt.db, group="arr", from_app="a", to_app="b",
                                  report={"degraded": True, "degraded_apps": ["linkapi"]})  # fmt: skip
    sync(LinkCtx(rt), {"app": "linkapi"})
    assert degraded(rt, running) == (True, ["linkapi"])  # only a parked switch carries the flag


def test_clear_degraded_is_one_transaction(rt):
    sid = park(rt, ["linkapi", "linkfile"])
    seen = []
    real = rt.db.transaction

    def spy():
        seen.append(1)
        return real()

    rt.db.transaction = spy
    switch_state.clear_degraded(rt.db, {"linkapi"})
    assert seen and degraded(rt, sid) == (True, ["linkfile"])
    switch_state.clear_degraded(rt.db, None, keep={"linkfile"})
    assert degraded(rt, sid) == (True, ["linkfile"])
    switch_state.clear_degraded(rt.db, None)
    assert degraded(rt, sid) == (False, [])
