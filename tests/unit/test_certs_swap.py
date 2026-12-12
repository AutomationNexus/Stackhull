"""WP-22a: the swap order, the consumer fan-out and the failure paths (TLS stubs on 127.0.0.1)."""

from __future__ import annotations

import json

import pytest
from _swap_helpers import NAMES, Ctx, build, first_version, renewal

from stackhull.certs import swap
from stackhull.certs.store import CertStore


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch)
    yield rt
    for stub in rt.all_stubs:
        stub.close()


def test_a_renewal_restarts_a_consumer_without_a_hook_and_hooks_the_other(rt):
    cs = first_version(rt)
    ctx = Ctx(rt)
    n = swap.run(ctx, "default", *renewal(rt), NAMES)
    assert n == 2 and swap.current_version(cs, "default") == 2
    assert "cs-stalwartlike" in rt.restarts and "cs-nocertports" in rt.restarts
    assert "cs-plexlike" not in rt.restarts  # its on_cert_renew hook handled the renewal
    assert "cert_renewed" in ctx.emitted and "cert_verify_failed" not in ctx.emitted


def test_a_renewal_leaves_an_operator_stopped_consumer_stopped(rt):
    first_version(rt)
    rt.docker.stop_container("cs-stalwartlike")
    ctx = Ctx(rt)
    swap.run(ctx, "default", *renewal(rt), NAMES)
    assert rt.restarts == ["cs-nocertports"]
    assert rt.docker.containers["cs-stalwartlike"].status != "running"
    assert any("stalwartlike is stopped" in line for line in ctx.lines)
    assert "cert_verify_failed" not in ctx.emitted


def test_the_first_certificate_emits_no_renewed_event_and_records_the_row(rt):
    ctx = Ctx(rt)
    n = swap.run(ctx, "default", *renewal(rt), NAMES)
    row = CertStore(rt).row("default")
    assert n == 1 and row["version"] == 1 and row["status"] == "active"
    assert "cert_renewed" not in ctx.emitted


def test_consumers_are_restarted_in_sorted_order_after_current_flips(rt):
    first_version(rt)
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert rt.restarts == ["cs-nocertports", "cs-stalwartlike"]


def test_the_swap_is_recorded_in_the_activity_log(rt):
    first_version(rt)
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    row = rt.db.connection().execute("SELECT * FROM activity WHERE action='cert.swapped'").fetchone()
    assert row["actor"] == "system" and row["target"] == "default"
    assert json.loads(row["detail_json"])["version"] == 2


def test_an_edge_that_keeps_the_old_leaf_reverts_and_removes_the_new_version(rt, monkeypatch):
    cs = first_version(rt)
    from stackhull.certs import store as store_mod

    monkeypatch.setattr(store_mod, "apply_edge", lambda ctx, **kw: None)  # Traefik never reloads
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match="edge does not serve"):
        swap.run(ctx, "default", *renewal(rt), NAMES)
    assert swap.current_version(cs, "default") == 1 and cs.row("default")["version"] == 1
    assert not cs.version_dir("default", 2).exists() and rt.restarts == []
    assert "cert_verify_failed" in ctx.emitted


def test_a_failed_first_issue_leaves_no_row(rt, monkeypatch):
    from stackhull.certs import store as store_mod

    monkeypatch.setattr(store_mod, "apply_edge", lambda ctx, **kw: None)
    monkeypatch.setattr(swap.edge, "apply_edge", lambda ctx, **kw: None)
    with pytest.raises(swap.SwapError):
        swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert CertStore(rt).row("default") is None


def test_a_consumer_that_keeps_the_old_leaf_fails_the_swap_but_the_others_finish(rt, monkeypatch):
    first_version(rt)
    real = rt.docker.restart_container

    def stale(name, timeout=30):  # stalwartlike restarts but keeps serving the old certificate
        out = real(name, timeout)
        if name == "cs-stalwartlike":
            rt.stubs["stalwartlike"].serve_version(CertStore(rt), "default", 1)
        return out

    monkeypatch.setattr(rt.docker, "restart_container", stale)
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match="stalwartlike"):
        swap.run(ctx, "default", *renewal(rt), NAMES)
    assert "cs-nocertports" in rt.restarts  # the fan-out continued past the failure
    assert swap.current_version(CertStore(rt), "default") == 2  # current stays on the new version
    assert "cert_verify_failed" in ctx.emitted


def test_an_unobserved_restart_names_the_app(rt, monkeypatch):
    from stackhull.docker.controller import RestartNotObserved

    first_version(rt)

    def refuse(name, timeout=30):
        raise RestartNotObserved(name)

    monkeypatch.setattr(rt.docker, "restart_container", refuse)
    with pytest.raises(swap.SwapError, match="restart not observed"):
        swap.run(Ctx(rt), "default", *renewal(rt), NAMES)


def test_the_lock_set_is_one_sorted_acquire_of_edge_traefik_and_consumers(rt):
    first_version(rt)
    assert swap.locks(rt) == ["edge", "app:nocertports", "app:plexlike", "app:stalwartlike", "app:traefik"]


def test_verify_all_is_read_only_and_reports_each_endpoint(rt):
    first_version(rt)
    rows = swap.verify_all(rt, "default")
    assert {r["endpoint"] for r in rows} >= {f"edge:{rt.settings.edge.https_port}"}
    assert all(r["state"] == "ok" for r in rows) and rt.restarts == []


def test_verify_all_flags_a_stale_endpoint(rt):
    cs = first_version(rt)
    rt.stubs["plexlike"].serve(*renewal(rt))
    bad = [r for r in swap.verify_all(rt, "default") if r["state"] != "ok"]
    assert [r["endpoint"].split(":")[0] for r in bad] == ["plexlike"]
    assert cs.row("default")["version"] == 1


def test_the_flip_comes_before_the_first_consumer_step(rt, monkeypatch):
    cs = first_version(rt)
    seen = []
    real = rt.docker.restart_container

    def spy(name, timeout=30):
        seen.append((name, swap.current_version(cs, "default")))
        return real(name, timeout)

    monkeypatch.setattr(rt.docker, "restart_container", spy)
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert seen and all(v == 2 for _, v in seen)


def test_success_emits_cert_renewed_once_and_keeps_a_relative_current_link(rt, monkeypatch):
    cs = first_version(rt)
    events = []
    monkeypatch.setattr(swap, "emit", lambda event, **kw: events.append(event))
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert events == ["cert_renewed"]
    assert swap.os.readlink(cs.root / "default" / "current") == "v2"


def test_a_third_version_prunes_down_to_two(rt):
    cs = first_version(rt)
    for _ in range(2):
        swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert [p.name for p in sorted((cs.root / "default").glob("v*"))] == ["v2", "v3"]


def test_resume_does_nothing_when_current_matches_the_row(rt):
    first_version(rt)
    assert swap.resume_interrupted(Ctx(rt)) == [] and rt.restarts == []


# -- WP-350: the consumer set is verified under the swap's locks -------------------------------------------------


def _growing_locks(rt, monkeypatch, *, forever=False):
    """``swap.locks`` where a consumer lands after each resolve, so the re-read under the locks sees it."""
    base, calls = swap.locks(rt), []

    def fake(_rt):
        calls.append(1)
        grown = len(calls) // 2 if forever else min(len(calls) // 2, 1)  # calls: resolve, verify, resolve, ...
        return [*base, *(f"app:zlate{i}" for i in range(grown))]

    monkeypatch.setattr(swap, "locks", fake)
    return calls


def test_the_swap_retakes_its_locks_when_a_consumer_appears_during_the_wait(rt, monkeypatch):
    first_version(rt)
    _growing_locks(rt, monkeypatch)
    held = []
    ctx = Ctx(rt)
    real = ctx.locked
    ctx.locked = lambda *names: held.append(names) or real(*names)
    with swap.locked(ctx):
        pass
    assert len(held) == 2 and "app:zlate0" not in held[0] and "app:zlate0" in held[1]


def test_the_swap_refuses_cleanly_when_the_consumers_keep_changing(rt, monkeypatch):
    first_version(rt)
    _growing_locks(rt, monkeypatch, forever=True)
    ran = []
    with pytest.raises(swap.SwapError, match="kept changing"), swap.locked(Ctx(rt)):
        ran.append(1)
    assert not ran


def test_the_safety_net_job_verifies_its_consumers_under_the_locks(rt, monkeypatch):
    first_version(rt)
    _growing_locks(rt, monkeypatch)
    from stackhull.core import locks

    seen = []
    monkeypatch.setattr(swap, "safety_net", lambda ctx, params=None: seen.append(set(locks.held())))
    swap._safety_net_job(Ctx(rt), {})
    assert len(seen) == 1 and {"edge", "app:traefik"} <= seen[0]  # the body runs under the swap's locks (audit B)


def test_a_consumer_attached_after_the_lock_set_is_skipped_not_restarted(rt, monkeypatch):
    """WP-350: an install attaches an app after the swap resolved its locks; the swap leaves it to the install."""
    from stackhull.core import locks

    first_version(rt)
    hooks = []
    real = swap.run_phase
    monkeypatch.setattr(swap, "run_phase", lambda ctx, app, phase, *a, **kw: hooks.append(app) or real(ctx, app, phase, *a, **kw))
    held = ["edge", "app:traefik", "app:nocertports"]  # stalwartlike and plexlike are consumers it never locked
    ctx = Ctx(rt)
    with locks.acquire(*held, timeout=5, paths=rt.paths):
        swap.run(ctx, "default", *renewal(rt), NAMES)
    assert "cs-nocertports" in rt.restarts  # a locked consumer still renews
    assert "cs-stalwartlike" not in rt.restarts and "cs-plexlike" not in rt.restarts
    assert "plexlike" not in hooks and "stalwartlike" not in hooks  # no renew hook for an unlocked app
    assert "joined the consumers after the swap took its locks" in ctx.text
    row = rt.db.connection().execute("SELECT detail_json FROM activity WHERE action='cert.swapped'").fetchone()
    assert json.loads(row["detail_json"])["consumers"]["stalwartlike"] == "skipped"  # operators can see it
