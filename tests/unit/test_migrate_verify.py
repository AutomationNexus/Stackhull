"""Step 11, verify (every check is faked at the step's seams)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cutover_helpers import build_world

from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s11_verify as v


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = build_world(life, tmp_path, monkeypatch)
    w.checks = {"ipv6.probe.musl": "ok", "ipv6.probe.glibc": "ok"}
    w.rows, w.probe_ok, w.route = [], True, None
    w.rt.check_context = object()
    w.rt.registry = SimpleNamespace(get=lambda aid: SimpleNamespace(id=aid, v1=None, health=SimpleNamespace(timeout=120)))
    monkeypatch.setattr(v, "run_checks", lambda ctx, phase, ids: [SimpleNamespace(id=i, status=w.checks[i]) for i in ids])
    w.probes, w.now = [], [0.0]

    def probe(app, rt, restarts):  # ``probe_ok`` is a bool, or a callable of the probe count so far
        w.probes.append((app.id, w.now[0]))
        ok = w.probe_ok(len(w.probes)) if callable(w.probe_ok) else w.probe_ok
        return SimpleNamespace(ok=ok, fatal=False, detail="10.0.0.9:6767: ConnectionRefusedError")

    monkeypatch.setattr(v.health, "probe_once", probe)
    monkeypatch.setattr(v, "_clock", lambda: w.now[0])  # a fake clock: no test really sleeps
    monkeypatch.setattr(v, "_sleep", lambda s: w.now.__setitem__(0, w.now[0] + s))
    monkeypatch.setattr(v.reconcile, "rows", lambda rt: w.rows)
    monkeypatch.setattr(v, "CertStore", lambda rt: object())
    monkeypatch.setattr(v.swap, "current_version", lambda store, name: None)

    def routes(env, leaf):
        if w.route:
            raise StepError(w.route)

    monkeypatch.setattr(v.edge, "_check_routes", routes)
    w.led.set_app("alpha", "configured")
    return w


def failed(x):
    return x.led.data["facts"]["verify"]["failed"]


def test_everything_fine_passes_and_logs(x):
    v.do(x.env)
    assert failed(x) == [] and "fine" in x.ctx.text


def test_every_probe_app_link_and_route_failure_is_listed_together(x):
    x.checks["ipv6.probe.musl"] = "fail"
    x.probe_ok = False
    x.rows = [{"consumer": "alpha", "status": "broken"}, {"consumer": "beta", "status": "ok"}]
    x.route = "route_cert"
    with pytest.raises(StepError) as ei:
        v.do(x.env)
    assert ei.value.code == "verify_failed"
    assert failed(x) == ["ipv6.probe.musl", "app.alpha", "link.alpha.broken", "route.route_cert"]
    assert "verify: failed" in x.ctx.text


@pytest.mark.parametrize("status", ["ok", "checklist", "inactive"])
def test_link_states_that_pass(x, status):
    x.rows = [{"consumer": "alpha", "status": status}]
    v.do(x.env)


def test_only_configured_apps_are_probed(x):
    x.probe_ok = False
    x.led.set_app("alpha", "reverted")
    v.do(x.env)


def test_verify_has_no_undo_and_makes_no_docker_call(x):
    assert v.STEP.undo is None
    v.do(x.env)
    assert len(x.docker.calls) == x.mark


def test_a_deferred_link_passes_a_real_error_still_fails(x):
    from stackhull.lifecycle.hooks import LINK_DEFERRED

    x.rows = [{"consumer": "maintainerr", "status": "pending", "last_error": LINK_DEFERRED}]
    v.do(x.env)
    assert failed(x) == []
    x.rows += [{"consumer": "profilarr", "status": "error", "last_error": "radarr returned 401"},
               {"consumer": "sonarr", "status": "pending", "last_error": None}]  # fmt: skip
    with pytest.raises(StepError):
        v.do(x.env)
    assert failed(x) == ["link.profilarr.error", "link.sonarr.pending"]


def test_an_app_healthy_at_the_first_probe_is_probed_once_and_never_waits(x):
    v.do(x.env)
    assert x.probes == [("alpha", 0.0)] and "waiting for" not in x.ctx.text


def test_an_app_a_link_hook_just_restarted_is_waited_for(x):  # bazarr, 13 s after its restart
    x.probe_ok = lambda n: n > 3  # refused three times, then up
    v.do(x.env)
    assert failed(x) == [] and "verify: waiting for alpha (starting)" in x.ctx.text
    assert len(x.probes) == 4 and x.probes[-1][1] == 2 * v.health.POLL_S  # the gate's poll, on the fake clock
    assert "verify: alpha is healthy after 4s" in x.ctx.text
    assert "10.0.0.9" not in x.ctx.text  # names and classes only


def test_an_app_still_down_at_its_health_timeout_fails(x):
    x.probe_ok = False
    with pytest.raises(StepError):
        v.do(x.env)
    assert failed(x) == ["app.alpha"] and "verify: alpha is still not healthy" in x.ctx.text
    assert 120 <= x.now[0] < 120 + v.health.POLL_S + 1  # the app's own health.timeout, not a second policy


def test_starting_apps_share_one_wait_counted_from_the_first_app_probe(x):
    x.led.set_app("beta", "configured")
    x.probe_ok = False
    with pytest.raises(StepError):
        v.do(x.env)
    assert failed(x) == ["app.alpha", "app.beta"]
    assert x.now[0] < 120 + 2 * v.health.POLL_S  # beta's budget was already spent while alpha was waited for
