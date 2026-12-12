"""The login guard job, its post-install listener and the ``edge.app_login_off`` check."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _panel_helpers import install

from stackhull.core.checks import CheckContext
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import edge, login_guard, records


@pytest.fixture(autouse=True)
def _clean():
    login_guard.LAST.clear()
    yield
    login_guard.LAST.clear()


@pytest.fixture
def world(papi, monkeypatch):
    """``set_app_edge`` calls, emitted events and a settable login answer."""
    w = SimpleNamespace(edge=[], events=[], status=403)

    def fake(ctx, app_id, *, exposure=None, auth=None):
        w.edge.append((app_id, auth))
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = ? WHERE id = ?", (auth, app_id))

    monkeypatch.setattr(edge, "set_app_edge", fake)
    monkeypatch.setattr(login_guard.events, "emit", lambda ev, **kw: w.events.append((ev, kw)))
    monkeypatch.setattr(login_guard, "http_get", lambda *a, **k: None if w.status is None else (w.status, {}))
    w.rt = papi.rt
    w.guard = lambda app=None: papi.rt.runner.run_inline(login_guard.KIND, {"app": app} if app else {}, actor="system")
    return w


def audit(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = 'app.auth_mode'")]


def test_guard_switches_back_when_off(world):
    install(world.rt, "login", auth_mode="app")
    world.status = 200
    assert world.guard().status == "succeeded"
    assert world.edge == [("login", "sso")]
    assert records.get_app(world.rt.db, "login").auth_mode == "sso"
    rows = audit(world.rt)
    assert len(rows) == 1 and rows[0]["actor"] == "system" and "login_off" in str(rows[0]["detail_json"])
    assert world.events == [("app_login_off", {"app": "login"})]


def test_the_guard_falls_back_to_the_first_sso_mode(world):
    """With both variants allowed, the fallback is the strict sign-in, never the opt-in bypass."""
    install(world.rt, "twosso", auth_mode="app")
    world.status = 200
    world.guard()
    assert world.edge == [("twosso", "sso")]
    assert records.get_app(world.rt.db, "twosso").auth_mode == "sso"


@pytest.mark.parametrize("status", [403, None])
def test_on_and_unknown_change_nothing(world, status):
    install(world.rt, "login", auth_mode="app")
    world.status = status
    world.guard()
    assert world.edge == [] and world.events == [] and audit(world.rt) == []
    assert login_guard.LAST["login"] == ("on" if status == 403 else "unknown")


def test_a_mode_switched_during_the_probe_is_left_alone(world, monkeypatch):
    """The operator chose another mode while the login probe ran: the guard must not overwrite it."""
    install(world.rt, "login", auth_mode="app")

    def probe(ctx, app_id):
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = 'none' WHERE id = ?", (app_id,))
        return "off"

    monkeypatch.setattr(login_guard, "login_state", probe)
    assert world.guard().status == "succeeded"
    assert world.edge == [] and world.events == [] and audit(world.rt) == []
    assert records.get_app(world.rt.db, "login").auth_mode == "none"


def test_only_app_mode_installed_apps_are_checked(world):
    install(world.rt, "login", auth_mode="sso")
    world.status = 200
    world.guard()
    assert login_guard.LAST == {} and world.edge == []


def test_an_app_locked_to_app_is_never_checked(world):
    install(world.rt, "onlyapp", auth_mode="app")
    world.status = 200
    world.guard()
    assert login_guard.LAST == {} and world.edge == []


def test_an_app_with_a_running_job_is_skipped(world):
    install(world.rt, "login", auth_mode="app")
    world.rt.runner.submit("app.redeploy", {"app": "login"}, app_id="login", actor="operator")  # queued, never started
    world.status = 200
    world.guard()
    assert world.edge == [] and login_guard.LAST == {}


def staged_row(world, state="switched"):
    world.rt.db.connection().execute(
        "INSERT INTO login_policy(app_id, state, detail, updated_at) VALUES (?,?,?,?)",
        ("staged", state, None, "2026-01-01T00:00:00Z"))  # fmt: skip


def test_a_staged_app_installed_before_its_policy_row_is_left_alone(world, monkeypatch):
    """Staged sign-in keeps installed hosts inert: only the switch's own row may move an app back behind the sign-in."""
    install(world.rt, "staged", auth_mode="app")
    calls = []
    monkeypatch.setattr(login_guard, "setup_state", lambda *a, **k: calls.append(1) or "off")
    world.guard()
    assert world.edge == [] and calls == [] and login_guard.LAST == {}


def test_a_switched_staged_app_with_a_finished_setup_is_not_flipped(world, monkeypatch):
    install(world.rt, "staged", auth_mode="app")
    staged_row(world)
    monkeypatch.setattr(login_guard, "setup_state", lambda *a, **k: "on")
    world.guard()
    assert world.edge == [] and login_guard.LAST == {}


def test_a_switched_staged_app_whose_setup_reopened_goes_back_behind_the_sign_in(world, monkeypatch):
    install(world.rt, "staged", auth_mode="app")
    staged_row(world)
    monkeypatch.setattr(login_guard, "setup_state", lambda *a, **k: "off")
    world.guard()
    assert world.edge == [("staged", "sso")]
    assert records.get_app(world.rt.db, "staged").auth_mode == "sso"
    assert login_guard.LAST == {}  # a setup answer never feeds the login doctor
    assert world.events == [("app_login_off", {"app": "staged"})]


def test_a_login_policy_app_keeps_its_old_guard_path(world, monkeypatch):
    """Staged sign-in only gates apps with ``install_auth``; the older ``login_policy`` path is unchanged."""
    install(world.rt, "policy", auth_mode="app")
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id, *, record=True: "off")
    world.guard()
    assert world.edge == [("policy", "sso")] and login_guard.LAST == {}


def test_a_hook_login_check_and_its_failures(world, monkeypatch):
    install(world.rt, "hooked", auth_mode="app")
    out = {"v": SimpleNamespace(ok=True, value="off")}
    monkeypatch.setattr(login_guard, "run_phase", lambda *a, **k: out["v"])
    world.guard()
    assert world.edge == [("hooked", "sso")]
    install(world.rt, "hooked", auth_mode="app")
    for bad in (SimpleNamespace(ok=False, value=None), SimpleNamespace(ok=True, value="maybe")):
        out["v"] = bad
        world.edge.clear()
        world.guard()
        assert login_guard.LAST["hooked"] == "unknown" and world.edge == []

    def boom(*a, **k):
        raise TimeoutError("hook")

    monkeypatch.setattr(login_guard, "run_phase", boom)
    world.guard()
    assert login_guard.LAST["hooked"] == "unknown"


def test_the_post_install_listener_checks_only_the_installed_app(world, monkeypatch):
    install(world.rt, "login", auth_mode="app")
    install(world.rt, "hooked", auth_mode="app")
    job = world.rt.runner.submit("app.install", {"app": "login"}, app_id="login", actor="operator")
    jid = getattr(job, "id", job)
    sub = []
    monkeypatch.setattr(world.rt.runner, "submit", lambda *a, **k: sub.append((a, k)))
    listener = login_guard._after_install(world.rt)
    listener(JobEvent(jid, "log", {}))
    listener(JobEvent(jid, "status", {"status": "failed"}))
    assert sub == []
    listener(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == [((login_guard.KIND, {"app": "login"}), {"actor": "system"})]


def test_the_schedule_registers_the_guard(world):
    got = {}
    login_guard.register_schedule(SimpleNamespace(register=lambda name, every, fn: got.update(n=name, e=every)))
    assert got["n"] == login_guard.KIND
    assert login_guard.EVERY_S == 900


def check(rt):
    return login_guard.check_login(CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, db=rt.db))


def test_doctor_check_fails_on_off_warns_on_unknown(world):
    install(world.rt, "login", auth_mode="app")
    install(world.rt, "hooked", auth_mode="app")
    assert check(world.rt).status == "ok"
    login_guard.LAST.update(login="unknown", hooked="on")
    r = check(world.rt)
    assert (r.status, r.data["unknown"]) == ("warn", ["login"])
    login_guard.LAST["hooked"] = "off"
    r = check(world.rt)
    assert r.status == "fail" and r.data == {"off": ["hooked"], "unknown": ["login"]}
    assert "hooked" in r.summary


def test_the_login_check_sends_the_manifests_host_header(monkeypatch):
    """A manifest's ``login_check.host`` reaches ``http_get`` (Paperless refuses any other Host)."""
    seen = []

    def fake_get(rt, name, port, path, host=None):
        seen.append(host)
        return 302, {"location": "/accounts/login/"}

    monkeypatch.setattr(login_guard, "http_get", fake_get)
    m = SimpleNamespace(
        id="paperless", http_port=8000,
        login_check=SimpleNamespace(path="/", expect=(302,), location="/accounts/login/", host="localhost:8000"),
    )  # fmt: skip
    assert login_guard._declared(SimpleNamespace(), m) == "on"
    assert seen == ["localhost:8000"]


def test_the_security_doc_names_exactly_the_apps_the_guard_cannot_cover():
    """The apps whose manifest allows no StackHull sign-in mode are the ones the guard skips (and the doc lists)."""
    import re
    from pathlib import Path

    from stackhull.apps.registry import Registry

    locked = sorted(m.id for m in Registry.load().all() if all(a == "app" for a in m.auth_allowed))
    doc = (Path(__file__).resolve().parents[2] / "docs" / "security.md").read_text(encoding="utf-8")
    listed = re.search(r"allows its own login only \(([^)]*)\)", doc)
    assert listed is not None and sorted(x.strip() for x in listed.group(1).split(",")) == locked
    assert "15 minutes" in doc and "the guard skips it" in doc
