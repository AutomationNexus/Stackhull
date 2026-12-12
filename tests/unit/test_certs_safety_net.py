"""The daily / on-start safety net - resume, verify, repair (no Docker, TLS stubs)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _swap_helpers import NAMES, Ctx, build, first_version, renewal

from stackhull.certs import swap
from stackhull.certs.store import CertStore
from stackhull.core import jobs
from stackhull.docker.controller import MANAGED_LABEL


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch)
    rt.docker.add_container("cs-traefik", labels={MANAGED_LABEL: "true"}, networks=[rt.settings.network.name])
    real = rt.docker.restart_container
    cs = CertStore(rt)

    def restart(name, timeout=30):
        out = real(name, timeout)
        if name == "cs-traefik":  # Traefik reloads whatever the row references
            rt.edge.serve_version(cs, "default", cs.row("default")["version"])
        return out

    rt.docker.restart_container = restart
    yield rt
    for stub in rt.all_stubs:
        stub.close()


def activities(rt, action):
    return rt.db.connection().execute("SELECT * FROM activity WHERE action=?", (action,)).fetchall()


def test_the_safety_net_never_starts_a_stopped_stale_consumer(rt):
    first_version(rt)
    rt.docker.stop_container("cs-nocertports")
    rt.docker.containers["cs-nocertports"].started_at = "2000-01-01T00:00:00Z"  # before current/ flipped
    rt.restarts.clear()
    swap.safety_net(Ctx(rt))
    assert rt.restarts == [] and rt.docker.containers["cs-nocertports"].status != "running"


def test_a_consumer_without_a_bridge_address_is_repaired_not_a_crash(rt):
    cs = first_version(rt)
    rt.docker.containers["cs-stalwartlike"].networks[rt.settings.network.name] = {}
    rt.restarts.clear()
    with pytest.raises(swap.SwapError, match="stalwartlike"):
        swap.safety_net(Ctx(rt))
    assert "cs-stalwartlike" in rt.restarts and swap.current_version(cs, "default") is not None


def test_a_healthy_install_is_left_alone(rt):
    first_version(rt)
    swap.safety_net(Ctx(rt))
    assert rt.restarts == [] and activities(rt, "cert.consumer_repaired") == []


def test_an_old_leaf_on_the_edge_costs_one_traefik_restart(rt):
    first_version(rt)
    rt.edge.serve(*renewal(rt))
    swap.safety_net(Ctx(rt))
    assert rt.restarts == ["cs-traefik"]


def test_a_consumer_serving_an_old_leaf_gets_its_step_and_an_activity_row(rt):
    first_version(rt)
    rt.stubs["stalwartlike"].serve(*renewal(rt))
    swap.safety_net(Ctx(rt))
    assert "cs-stalwartlike" in rt.restarts
    rows = activities(rt, "cert.consumer_repaired")
    assert [r["target"] for r in rows] == ["stalwartlike"] and rows[0]["actor"] == "system"


def test_a_consumer_without_ports_is_restarted_when_it_started_before_the_flip(rt):
    first_version(rt)
    rt.docker.containers["cs-nocertports"].started_at = "2020-01-01T00:00:00.000000000Z"
    swap.safety_net(Ctx(rt))
    assert rt.restarts == ["cs-nocertports"]


def test_an_interrupted_swap_is_finished_first_and_the_failed_row_cleared(rt):
    cs = first_version(rt)
    crt, key = renewal(rt)
    n = cs.write_version("default", crt, key, NAMES)
    cs.point(Ctx(rt), "default", n)  # the process died here: the row says v2, current says v1
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET status='failed', last_error='SwapError: x' WHERE name='default'")
    assert swap.current_version(cs, "default") == 1
    swap.safety_net(Ctx(rt))
    row = cs.row("default")
    assert swap.current_version(cs, "default") == 2 and row["status"] == "active" and row["last_error"] is None


def test_a_skipped_consumer_keeps_a_prior_swap_error_visible(rt):
    """A consumer skipped by the swap may be stale, so the safety net must not clear the row's error."""
    from stackhull.core import locks

    first_version(rt)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET status='failed', last_error='SwapError: x' WHERE name='default'")
    with locks.acquire("edge", timeout=5, paths=rt.paths):  # a swap holds edge; every consumer was attached later
        swap.safety_net(Ctx(rt))
    assert CertStore(rt).row("default")["last_error"] == "SwapError: x"


def test_an_error_that_is_not_a_swap_error_stays_on_the_row(rt):
    first_version(rt)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE certs SET status='failed', last_error='CertJobError: dns' WHERE name='default'")
    swap.safety_net(Ctx(rt))
    assert CertStore(rt).row("default")["last_error"] == "CertJobError: dns"


def test_a_repair_that_does_not_work_raises_and_keeps_the_error(rt, monkeypatch):
    first_version(rt)
    rt.stubs["stalwartlike"].serve(*renewal(rt))
    real = rt.docker.restart_container
    monkeypatch.setattr(rt.docker, "restart_container",
                        lambda name, timeout=30: real(name, timeout) if name != "cs-stalwartlike" else None)  # fmt: skip
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match="stalwartlike"):
        swap.safety_net(ctx)
    assert "cert_verify_failed" in ctx.emitted


def test_the_job_kind_is_single_flight_and_scheduled_daily():
    kind = jobs._KINDS["cert.safety_net"]
    assert kind.single_flight
    sched = SimpleNamespace(calls=[])
    sched.register = lambda name, when, fn: sched.calls.append(name)
    swap.register_schedule(sched)
    assert sched.calls == ["certs.safety_net"]


def test_queueing_while_one_is_pending_returns_none():
    rt = SimpleNamespace(runner=SimpleNamespace(submit=lambda *a, **k: (_ for _ in ()).throw(jobs.JobConflict("x"))))
    assert swap.queue_safety_net(rt) is None


def test_the_net_is_queued_at_daemon_start_as_the_system():
    calls = []
    rt = SimpleNamespace(runner=SimpleNamespace(submit=lambda kind, params, **kw: calls.append((kind, kw["actor"]))))
    swap.start_safety_net(rt)
    assert calls == [("cert.safety_net", "system")]
