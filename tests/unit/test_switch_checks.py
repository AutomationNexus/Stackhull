"""The ``switch.relink_degraded`` doctor check."""

from __future__ import annotations

from types import SimpleNamespace

from test_switch_job import env, go, row, server  # noqa: F401  (fixtures)

from stackhull.lifecycle import switch_checks, switch_state
from stackhull.links import reconcile


def ctx(rt):
    return SimpleNamespace(db=rt.db, registry=rt.registry)


def test_the_check_warns_for_a_degraded_switch_and_is_quiet_otherwise(env, monkeypatch):  # noqa: F811
    rt = env.rt
    assert switch_checks.check_relink_degraded(ctx(rt)).status == "ok"
    monkeypatch.setattr(reconcile, "on_app_installed", lambda c, a, **kw: (_ for _ in ()).throw(RuntimeError("x")))
    go(env)
    r = row(rt)
    assert r.report["degraded"] is True
    res = switch_checks.check_relink_degraded(ctx(rt))
    assert res.status == "warn" and "newdesk" in res.summary
    switch_state.set_report(rt.db, r.id, {k: v for k, v in r.report.items() if k not in ("degraded", "degraded_apps")})
    assert switch_checks.check_relink_degraded(ctx(rt)).status == "ok"  # an old row has no flag
    switch_state.set_report(rt.db, r.id, {**r.report, "degraded": True, "degraded_apps": ["newdesk"]})
    switch_state.clear_degraded(rt.db, {"newdesk"})
    assert switch_checks.check_relink_degraded(ctx(rt)).status == "ok"


def test_the_hint_names_each_degraded_app(env):  # noqa: F811
    rt = env.rt
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="a", to_app="newdesk",
                              report={"degraded": True, "degraded_apps": ["newdesk"]})  # fmt: skip
    switch_state.set_state(rt.db, sid, "parked")
    one = switch_checks.check_relink_degraded(ctx(rt))
    assert one.status == "warn" and one.hint.startswith("run cs links sync newdesk, or roll the switch back")
    switch_state.set_report(rt.db, sid, {"degraded": True, "degraded_apps": ["zpeer", "newdesk"]})
    two = switch_checks.check_relink_degraded(ctx(rt))
    assert two.hint.startswith("run cs links sync newdesk and cs links sync zpeer, or roll the switch back")
