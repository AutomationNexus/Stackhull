"""Staged sign-in: the setup-state probe, the switch job and the one-time policy row."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _panel_helpers import install

from stackhull.lifecycle import edge, login_guard, login_policy, records
from stackhull.notify import events


@pytest.fixture(autouse=True)
def _clean():
    login_guard.LAST.clear()
    login_guard.SETUP_LAST.clear()
    yield
    login_guard.LAST.clear()
    login_guard.SETUP_LAST.clear()


# -- the probe ---------------------------------------------------------------------------------------


def test_a_declarative_setup_check_answers_on_off_and_unknown(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    answers = {"status": 403}
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: (answers["status"], {}))
    assert login_guard.setup_state(ctx, "staged") == "on"
    answers["status"] = 200  # a 2xx that is not the expected answer: the setup is still open
    assert login_guard.setup_state(ctx, "staged") == "off"
    for status in (401, 500):
        answers["status"] = status
        assert login_guard.setup_state(ctx, "staged") == "unknown"  # fail closed
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: None)
    assert login_guard.setup_state(ctx, "staged") == "unknown"


def test_a_setup_hook_answers_from_its_result(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    orig = papi.rt.registry.get
    hooked = orig("staged").model_copy(update={"setup_check": "hook"})
    monkeypatch.setattr(papi.rt.registry, "get", lambda app_id: hooked if app_id == "staged" else orig(app_id))
    out = {"v": SimpleNamespace(ok=True, value="on")}
    monkeypatch.setattr(login_guard, "run_phase", lambda *a, **k: out["v"])
    assert login_guard.setup_state(ctx, "staged") == "on"
    out["v"] = SimpleNamespace(ok=True, value="off")
    assert login_guard.setup_state(ctx, "staged") == "off"
    for bad in (
        SimpleNamespace(ok=False, value="on"),
        SimpleNamespace(ok=True, value="maybe"),
        SimpleNamespace(ok=True, value=None),
    ):
        out["v"] = bad
        assert login_guard.setup_state(ctx, "staged") == "unknown"

    def boom(*a, **k):
        raise TimeoutError("hook")

    monkeypatch.setattr(login_guard, "run_phase", boom)
    assert login_guard.setup_state(ctx, "staged") == "unknown"


def test_a_deferred_setup_check_is_not_judged(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    monkeypatch.setattr(login_guard, "v1_cutover",
                        lambda rt, m: SimpleNamespace(skip_hooks=("setup_check",)))
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: (403, {}))
    assert login_guard.setup_state(ctx, "staged") == "deferred"


def test_the_setup_answer_is_recorded_only_on_request_and_never_as_a_login_answer(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: (403, {}))
    login_guard.setup_state(ctx, "staged")
    assert login_guard.SETUP_LAST == {}
    login_guard.setup_state(ctx, "staged", record=True)
    assert login_guard.SETUP_LAST == {"staged": "on"} and login_guard.LAST == {}


def test_the_setup_check_job_records_its_answer(papi, monkeypatch):
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: (403, {}))
    job = papi.rt.runner.run_inline(login_guard.SETUP_CHECK_KIND, {"app": "staged"}, app_id="staged",
                                    actor="operator")  # fmt: skip
    assert job.status == "succeeded" and login_guard.SETUP_LAST["staged"] == "on"
    assert login_guard.LAST == {}


def test_a_staged_app_is_ready_only_when_setup_is_finished(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    for state in ("off", "unknown"):
        monkeypatch.setattr(login_guard, "setup_state", lambda *a, state=state, **k: state)
        monkeypatch.setattr(login_guard, "login_state", lambda *a, **k: pytest.fail("no login probe before setup"))
        assert login_guard.own_login_ready(ctx, "staged") == state


def test_a_staged_app_with_a_declared_login_check_needs_both(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    orig = papi.rt.registry.get
    both = orig("staged").model_copy(update={"login_check": "hook"})
    monkeypatch.setattr(papi.rt.registry, "get", lambda app_id: both if app_id == "staged" else orig(app_id))
    seen = []
    monkeypatch.setattr(login_guard, "setup_state", lambda *a, **k: "on")
    monkeypatch.setattr(login_guard, "login_state", lambda *a, **k: seen.append(1) or "off")
    assert login_guard.own_login_ready(ctx, "staged") == "off" and seen == [1]


def test_an_app_outside_the_policy_answers_with_its_login_state(papi, monkeypatch):
    ctx = SimpleNamespace(runtime=papi.rt)
    monkeypatch.setattr(login_guard, "setup_state", lambda *a, **k: pytest.fail("not a staged app"))
    monkeypatch.setattr(login_guard, "login_state", lambda *a, **k: "off")
    assert login_guard.own_login_ready(ctx, "login") == "off"


def test_the_app_login_ready_event_is_in_the_catalogue():
    spec = events.EVENTS["app_login_ready"]
    assert (spec.severity, spec.default_on, spec.fields) == ("info", False, ("app",))


# -- the switch job ----------------------------------------------------------------------------------


@pytest.fixture
def world(papi, monkeypatch):
    """A fixture runtime whose edge switch, setup/login probes and notifications are recorded."""
    w = SimpleNamespace(edge=[], events=[], setups=[], logins=[], setup="off", login="off", lines=[])
    w.text = lambda: "\n".join(w.lines)

    def fake_edge(ctx, app_id, *, exposure=None, auth=None):
        w.edge.append((app_id, auth))
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = ? WHERE id = ?", (auth, app_id))

    monkeypatch.setattr(edge, "set_app_edge", fake_edge)
    monkeypatch.setattr(login_policy.events, "emit", lambda ev, **kw: w.events.append((ev, kw)))

    def fake_setup(ctx, app_id, *, record=False):
        w.setups.append(app_id)
        return w.setup

    def fake_login(ctx, app_id, *, record=True):
        w.logins.append(app_id)
        return w.login

    monkeypatch.setattr(login_guard, "setup_state", fake_setup)
    monkeypatch.setattr(login_guard, "login_state", fake_login)
    w.rt = papi.rt
    w.rows = lambda: login_policy.rows(w.rt)
    w.run = lambda app="staged": papi.rt.runner.run_inline(
        login_policy.KIND, {"app": app}, actor="system", on_event=lambda e: _keep(w, e))
    yield w


def _keep(w, event):
    if event.type == "log":
        w.lines.append(str(event.data.get("line") or ""))


def up(w, mode="sso", *, stage=None):
    """Install ``staged`` as the install job would: a first install on SSO gets its pending policy row."""
    m = install(w.rt, "staged", auth_mode=mode)
    if stage is None:
        stage = mode == m.sso_mode
    if stage:
        login_policy.stage_first_install(w.rt, m, mode)
    w.rt.docker.add_container("cs-staged", project="cs-staged", service="main")


def activity(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = 'app.auth_mode'")]


@pytest.mark.parametrize("state", ["off", "unknown"])
def test_an_unfinished_setup_stays_behind_the_sign_in(world, state):
    up(world)
    world.setup = state
    world.run()
    assert world.edge == [] and records.get_app(world.rt.db, "staged").auth_mode == "sso"
    assert world.rows() == {"staged": {"state": "unconfirmed", "detail": f"setup check: {state}"}}
    assert activity(world.rt) == [] and world.events == [] and world.logins == []
    assert "its own login is not confirmed" in world.text()


def test_a_finished_setup_switches_once_and_notifies(world):
    up(world)
    world.setup = "on"
    assert world.run().status == "succeeded"
    assert world.edge == [("staged", "app")]
    assert records.get_app(world.rt.db, "staged").auth_mode == "app"
    assert world.rows() == {"staged": {"state": "switched", "detail": "setup finished"}}
    (row,) = activity(world.rt)
    detail = json.loads(row["detail_json"])
    assert (row["actor"], detail) == ("system", {"from": "sso", "to": "app", "reason": "setup finished"})
    assert world.events == [("app_login_ready", {"app": "staged"})]
    assert world.logins == []  # no login_check declared: setup alone decided
    world.edge.clear()
    world.events.clear()
    world.run()
    assert world.edge == [] and world.events == [] and len(activity(world.rt)) == 1


def test_a_declared_login_check_must_be_on_as_well(world, monkeypatch):
    up(world)
    orig = world.rt.registry.get
    both = orig("staged").model_copy(update={"login_check": "hook"})
    monkeypatch.setattr(world.rt.registry, "get", lambda app_id: both if app_id == "staged" else orig(app_id))
    world.setup, world.login = "on", "off"
    world.run()
    assert world.edge == [] and world.logins == ["staged"]
    assert world.rows() == {"staged": {"state": "unconfirmed", "detail": "login check: off"}}
    world.login = "on"
    world.run()
    assert world.edge == [("staged", "app")]
    assert world.rows()["staged"] == {"state": "switched", "detail": "setup finished"}


def test_a_deferred_setup_check_stays_pending(world):
    up(world)
    world.setup = "deferred"
    world.run()
    assert world.rows() == {"staged": {"state": "pending", "detail": "setup check deferred on its v1 image"}}
    assert world.edge == []


def test_an_installed_app_on_its_own_login_is_kept_and_never_judged(world):
    up(world, mode="app")
    world.setup = "on"
    world.run()
    assert world.rows() == {"staged": {"state": "kept", "detail": "stored mode 'app' left alone"}}
    assert world.edge == [] and world.setups == [] and activity(world.rt) == []


def test_an_installed_app_on_sso_is_kept_and_never_restaged(world):
    """An upgrade must not treat an operator's own SSO choice as a first install."""
    up(world, stage=False)
    world.setup = "on"
    world.run()
    assert world.rows() == {"staged": {"state": "kept", "detail": "stored mode 'sso' left alone"}}
    assert world.edge == [] and world.setups == [] and activity(world.rt) == []


def test_the_schedule_sees_a_staged_app_with_work(world):
    up(world)
    assert login_policy._needed(world.rt) is True
    login_policy._set(world.rt, "staged", login_policy.SWITCHED, "setup finished")
    assert login_policy._needed(world.rt) is False
