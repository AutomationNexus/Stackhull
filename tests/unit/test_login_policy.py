"""The login-default policy, the per-app "start behind StackHull sign-in, switch once verified" rule and its checks.

The registry half runs over the whole bundled catalog; the job half uses the fixture apps (``policy`` is the only one
with ``login_policy: true``) and a fake ``set_app_edge``/``login_state``, so every branch of the state machine is
reached without a daemon or an app.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from _panel_helpers import install

from stackhull.apps import checklist
from stackhull.apps.manifest import parse_manifest
from stackhull.apps.registry import (
    LAN_LOGIN_EXCEPTIONS,
    LOGIN_DEFAULT_EXCEPTIONS,
    Registry,
    RegistryError,
)
from stackhull.core.checks import CheckContext
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import edge, exposure_default, login_guard, login_policy, records

BUNDLED = Registry.load()
POLICY_APPS = ("audiobookshelf", "bazarr", "better-ccflare", "cleanuparr", "immich", "jackett", "jellyfin", "lidarr",
               "profilarr", "prowlarr", "radarr", "snappymail", "sonarr", "stash", "tautulli",
               "uptime-kuma", "whisparr")  # fmt: skip


# -- the registry rule (the catalog is rejected on a violation) --------------------------------------


def test_every_bundled_app_with_its_own_login_defaults_to_it():
    for m in BUNDLED.all():
        if m.own_login and "app" in m.auth_allowed and m.id not in LOGIN_DEFAULT_EXCEPTIONS:
            assert m.auth.default == "app", f"{m.id}: {m.auth.default!r}"


def test_every_bundled_app_without_its_own_login_keeps_its_sso_mode():
    for m in BUNDLED.all():
        if not m.own_login:
            assert m.auth.default == m.sso_mode, f"{m.id}: {m.auth.default!r} != {m.sso_mode!r}"


def test_no_bundled_app_with_a_web_port_and_no_login_allows_a_lan_port():
    for m in BUNDLED.all():
        if m.http_port and not m.own_login and m.id not in LAN_LOGIN_EXCEPTIONS:
            assert "lan" not in m.exposure.allowed, f"{m.id} still allows lan"


def test_every_login_policy_app_has_its_own_login_and_starts_behind_the_cs_sign_in():
    assert tuple(m.id for m in BUNDLED.all() if m.login_policy) == POLICY_APPS
    for m in BUNDLED.all():
        if m.login_policy:
            assert m.own_login and "app" in m.auth_allowed and m.auth.default == "app"
            assert m.install_auth_mode == m.sso_mode != "app", f"{m.id}: a first install must render {m.sso_mode!r}"


def test_the_exceptions_carry_their_reasons():
    assert set(LOGIN_DEFAULT_EXCEPTIONS) == {"adguard", "rustdesk"}
    assert "no web UI" in LOGIN_DEFAULT_EXCEPTIONS["rustdesk"]
    assert "sign-in limiter" in LOGIN_DEFAULT_EXCEPTIONS["adguard"]
    assert LAN_LOGIN_EXCEPTIONS == {}


def test_creates_admin_is_CS_setting_the_login_up_itself():
    """The panel's "(StackHull creates the admin)": the manifest holds the ``admin_password`` secret."""
    for app_id in ("sonarr", "radarr", "stash", "uptime-kuma", "snappymail"):
        assert BUNDLED.get(app_id).creates_admin, app_id
    for app_id in ("seerr", "wizarr"):  # the first Plex sign-in / setup page makes the admin
        assert not BUNDLED.get(app_id).creates_admin, app_id
    assert not BUNDLED.get("better-ccflare").creates_admin  # its first btr- key is the operator's (binding STOP)


def test_snappymail_is_a_policy_app_so_a_failed_harvest_is_not_silent(bundled):
    """Its login is StackHull's harvested first admin; without the policy a lost harvest would go unnoticed."""
    m = bundled.registry.get("snappymail")
    assert m.login_policy and (m.install_auth_mode, m.sso_mode) == ("sso", "sso")
    install(bundled, "snappymail", exposure="domain", auth_mode="sso")
    login_policy._set(bundled, "snappymail", login_policy.UNCONFIRMED, "login check: unknown")
    r = check_policy(bundled)
    assert (r.status, r.data["unconfirmed"]) == ("warn", ["snappymail"])
    assert "StackHull sign-in stays on" in r.summary
    assert checklist.login_unconfirmed(bundled, "snappymail") is True


def test_the_install_summary_and_a_stack_member_carry_the_login_facts(bundled):
    from stackhull.api.routers import stacks as stacks_api
    from stackhull.lifecycle import preview

    manifest = bundled.registry.get("sonarr")
    sonarr = preview.install_sections(bundled, manifest)["auth"]
    assert sonarr["mode"] == manifest.sso_mode == "sso+bypass"
    assert sonarr["login_policy"] is True and sonarr["creates_admin"] is True
    seerr = preview.install_sections(bundled, bundled.registry.get("seerr"))["auth"]
    # a staged install: its first account does not exist yet, so it starts behind the StackHull sign-in
    assert seerr["mode"] == "sso" and seerr["login_policy"] is True and seerr["creates_admin"] is False
    members = {m["id"]: m for s in stacks_api.list_stacks(bundled)["stacks"] for m in s["members"]}
    assert members["sonarr"]["own_login"] and members["sonarr"]["login_policy"]
    assert members["sonarr"]["install_auth_mode"] == "sso+bypass" and members["sonarr"]["creates_admin"]
    assert members["seerr"]["install_auth_mode"] == "sso" and members["seerr"]["creates_admin"] is False


def manifest(text: str):
    """Parse one inline manifest (the shape every entry of the fixture template has)."""
    return parse_manifest(
        "id: probe\nname: Probe\ngroup: manage\nmanifest_version: 1\n"
        "containers:\n  main:\n    image: example.com/probe\n    tag: '1'\n    runs_as: image\n    web_port: 8080\n"
        "health: { http: { container: main, port: 1, path: / }, timeout: 3 }\n"
        "exposure: { default: internal, allowed: [internal] }\n" + text,
        "probe/app.yml",
    )


def with_auth(m, **fields):
    """Override ``auth`` fields on an already-valid manifest (the parse-time checks are not the subject here)."""
    return m.model_copy(update={"auth": m.auth.model_copy(update=fields)})


def test_an_own_login_app_that_defaults_to_sso_is_named():
    m = with_auth(manifest("own_login: true\nauth: { default: app, allowed: [sso, app] }\n"
                           "login_check: { path: /v, expect: [403] }\n"), default="sso")  # fmt: skip
    (msg,) = list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={}))
    assert "auth.default must be app" in msg


def test_a_no_login_app_that_defaults_to_another_mode_is_named():
    m = with_auth(manifest("auth: { default: sso }\n"), allowed=("sso+bypass", "sso"), default="sso")
    (msg,) = list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={}))
    assert "auth.default must be its SSO mode 'sso+bypass'" in msg


def test_a_web_app_with_no_login_that_allows_lan_is_named():
    m = manifest("auth: { default: sso }\nexposure: { default: lan, allowed: [lan] }\n")
    (msg,) = list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={}))
    assert "exposure.allowed must not include lan" in msg


def test_a_login_policy_without_its_own_login_is_named():
    m = manifest("auth: { default: sso }\n").model_copy(update={"login_policy": True})
    (msg,) = list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={}))
    assert "login_policy needs its own login and 'app' allowed" in msg


def test_a_login_policy_with_no_sso_mode_to_start_behind_is_named():
    """It would install straight on ``app`` with no transitional gate for ``login_policy`` to open."""
    m = manifest("own_login: true\nauth: { default: app, allowed: [app] }\n").model_copy(update={"login_policy": True})
    assert m.sso_mode is None
    (msg,) = list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={}))
    assert "login_policy needs a non-app SSO mode to start behind" in msg


def test_a_login_policy_with_no_sso_mode_fails_the_registry_load(tmp_path):
    d = tmp_path / "catalog" / "probe"
    d.mkdir(parents=True)
    (d / "app.yml").write_text(
        "id: probe\nname: Probe\ngroup: manage\nmanifest_version: 1\n"
        "containers:\n  main:\n    image: example.com/probe\n    tag: '1'\n    runs_as: image\n    web_port: 8080\n"
        "health: { http: { container: main, port: 1, path: / }, timeout: 3 }\n"
        "exposure: { default: internal, allowed: [internal] }\n"
        "own_login: true\nauth: { default: app, allowed: [app] }\nlogin_policy: true\n",
        encoding="utf-8",
    )
    with pytest.raises(RegistryError, match="login_policy: needs a non-app SSO mode in auth.allowed to start behind"):
        Registry.load(tmp_path / "catalog")


def test_each_exception_silences_its_rule():
    bad = with_auth(manifest("login_check: hook\n"),
                    default="sso", allowed=("sso", "app")).model_copy(update={"own_login": True})
    assert list(Registry._login_policy_problems({"probe": bad}, exceptions={"probe": "why"}, lan_exceptions={})) == []
    lan = manifest("auth: { default: sso }\nexposure: { default: lan, allowed: [lan] }\n")
    assert list(Registry._login_policy_problems({"probe": lan}, exceptions={}, lan_exceptions={"probe": "why"})) == []


def test_a_web_less_app_is_not_held_to_the_lan_rule():
    m = parse_manifest(
        "id: probe\nname: Probe\ngroup: manage\nmanifest_version: 1\n"
        "containers:\n  main:\n    image: example.com/probe\n    tag: '1'\n    runs_as: image\n"
        "health: { http: { container: main, port: 1, path: / }, timeout: 3 }\n"
        "exposure: { default: lan, allowed: [lan] }\nauth: { default: sso }\n",
        "probe/app.yml",
    )
    assert m.http_port is None
    assert list(Registry._login_policy_problems({"probe": m}, exceptions={}, lan_exceptions={})) == []


# -- a first install renders the SSO mode ------------------------------------------------------------


def test_a_first_install_renders_the_sso_mode(world):
    m = world.rt.registry.get("policy")
    assert (m.auth.default, m.sso_mode, m.install_auth_mode) == ("app", "sso", "sso")
    assert exposure_default.placement(m, world.rt.settings, None, None)[1] == "sso"
    assert exposure_default.placement(m, world.rt.settings, None, {"auth_mode": "app"})[1] == "app"


def test_an_app_without_the_policy_keeps_its_manifest_default(world):
    assert world.rt.registry.get("login").install_auth_mode == "app"


# -- the job: new install, check passes / fails --------------------------------------------------------


def test_a_verified_own_login_moves_the_app_to_it_once(world):
    up(world)
    world.status = "on"
    assert world.run().status == "succeeded"
    assert world.edge == [("policy", "app")]
    assert records.get_app(world.rt.db, "policy").auth_mode == "app"
    assert world.rows() == {"policy": {"state": "switched", "detail": "own login verified"}}
    (row,) = activity(world.rt)
    assert (row["actor"], row["target"]) == ("system", "policy")
    detail = json.loads(row["detail_json"])
    assert detail == {"from": "sso", "to": "app", "reason": "own login verified"}
    # the row is the once-per-host flag: a second run never judges the app again
    world.edge.clear()
    world.run()
    assert world.edge == [] and len(activity(world.rt)) == 1


def test_a_stored_bypass_row_also_moves_to_the_apps_own_login(world):
    """An installed host kept ``sso+bypass``; it is one of the app's SSO variants, so the policy still judges it."""
    up(world, mode="sso+bypass", app="policybypass")
    world.status = "on"
    assert world.run(app="policybypass").status == "succeeded"
    assert world.edge == [("policybypass", "app")]
    assert records.get_app(world.rt.db, "policybypass").auth_mode == "app"
    assert world.rows() == {"policybypass": {"state": "switched", "detail": "own login verified"}}
    (row,) = activity(world.rt)
    # the activity row and the log name the mode actually stored, not the app's first SSO mode
    assert json.loads(row["detail_json"]) == {"from": "sso+bypass", "to": "app", "reason": "own login verified"}
    assert "moved from sso+bypass to app" in world.text()


@pytest.mark.parametrize("state", ["off", "unknown"])
def test_an_unconfirmed_login_stays_behind_the_cs_sign_in(world, state):
    up(world)
    world.status = state
    world.run()
    assert world.edge == [] and records.get_app(world.rt.db, "policy").auth_mode == "sso"
    assert world.rows() == {"policy": {"state": "unconfirmed", "detail": f"login check: {state}"}}
    assert activity(world.rt) == []
    assert "its own login is not confirmed" in world.text()
    r = check_policy(world.rt)
    assert (r.status, r.data["unconfirmed"]) == ("warn", ["policy"])
    assert checklist.login_unconfirmed(world.rt, "policy") is True


def test_the_checklist_shows_the_unconfirmed_item_first(world):
    up(world)
    world.status = "off"
    world.run()
    m = world.rt.registry.get("policy")
    first = checklist.items(world.rt, m)[0]
    assert first["id"] == checklist.LOGIN_UNCONFIRMED and first["done"] is False
    assert "StackHull sign-in stays on" in first["title"]
    world.status = "on"
    world.edge.clear()
    world.run()
    assert checklist.login_unconfirmed(world.rt, "policy") is False


def test_a_deferred_login_check_stays_pending(world):
    up(world)
    world.status = "deferred"
    world.run()
    assert world.rows() == {"policy": {"state": "pending", "detail": "login check deferred on its v1 image"}}
    assert world.edge == []


def test_a_failed_switch_is_unconfirmed_and_logged(world, monkeypatch):
    up(world)
    world.status = "on"

    def boom(*a, **k):
        raise RuntimeError("edge")

    monkeypatch.setattr(edge, "set_app_edge", boom)
    world.run()
    assert records.get_app(world.rt.db, "policy").auth_mode == "sso"
    assert world.rows() == {"policy": {"state": "unconfirmed", "detail": "the switch failed: RuntimeError"}}
    assert "the switch to its own login failed" in world.text()
    assert activity(world.rt) == []


def test_a_mode_switched_during_the_probe_is_left_alone(world, monkeypatch):
    """The operator chose another mode while the login probe ran: the policy must not overwrite it."""
    up(world)

    def probe(ctx, app_id, *, record=True):
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = 'none' WHERE id = ?", (app_id,))
        return "on"

    monkeypatch.setattr(login_guard, "login_state", probe)
    world.run()
    assert world.edge == [] and activity(world.rt) == []
    assert records.get_app(world.rt.db, "policy").auth_mode == "none"
    assert world.rows() == {"policy": {"state": "pending", "detail": None}}


# -- the job: an installed app from before the policy ---------------------------------------------------


def test_an_installed_app_on_its_old_sso_mode_is_a_candidate(world):
    up(world)
    world.status = "on"
    world.run()
    assert world.edge == [("policy", "app")]


def test_an_operator_choice_is_kept_and_never_retried(world):
    up(world, mode="app")
    world.status = "on"
    world.run()
    assert world.edge == [] and activity(world.rt) == []
    assert world.rows() == {"policy": {"state": "kept", "detail": "stored mode 'app' left alone"}}
    # moving to the old sso mode later does not reopen the row: the policy ran once per host
    world.rt.db.connection().execute("UPDATE apps SET auth_mode = 'sso' WHERE id = 'policy'")
    world.run()
    assert world.edge == [] and world.rows()["policy"]["state"] == "kept"


def test_a_stopped_app_is_left_pending_and_retried(world):
    up(world)
    world.rt.docker.containers["cs-policy"].status = "exited"
    world.status = "on"
    world.run()
    assert world.rows() == {"policy": {"state": "pending", "detail": "not running"}}
    assert world.edge == [] and world.probes == []
    world.rt.docker.containers["cs-policy"].status = "running"
    world.run()
    assert world.edge == [("policy", "app")] and world.probes == ["policy"]


def test_an_app_with_a_running_job_is_left_pending(world):
    up(world)
    world.rt.runner.submit("app.redeploy", {"app": "policy"}, app_id="policy", actor="operator")  # queued
    world.status = "on"
    world.run()
    assert world.rows() == {"policy": {"state": "pending", "detail": None}}
    assert world.edge == [] and world.probes == []


def test_an_app_without_the_policy_is_never_enrolled(world):
    up(world, mode="sso", app="login")
    world.status = "on"
    world.run()
    assert world.rows() == {} and world.probes == []


def test_a_narrowed_run_judges_only_that_app(world):
    up(world)
    world.status = "on"
    world.run(app="elsewhere")  # not installed: nothing to do
    assert world.rows() == {} and world.probes == []


# -- the triggers and the doctor checks ----------------------------------------------------------------


def test_the_post_install_listener_judges_only_that_app(world, monkeypatch):
    up(world)
    job = world.rt.runner.submit("app.install", {"app": "policy"}, app_id="policy", actor="operator")
    jid = getattr(job, "id", job)
    sub = []
    monkeypatch.setattr(world.rt.runner, "submit", lambda *a, **k: sub.append((a, k)))
    listener = login_policy._after_install(world.rt)
    listener(JobEvent(jid, "log", {}))
    listener(JobEvent(jid, "status", {"status": "failed"}))
    assert sub == []
    listener(JobEvent(jid, "status", {"status": "succeeded"}))
    assert sub == [((login_policy.KIND, {"app": "policy"}), {"actor": "system"})]


def test_the_schedule_retries_every_fifteen_minutes():
    got = {}
    login_policy.register_schedule(SimpleNamespace(register=lambda name, every, fn: got.update(n=name, e=every)))
    assert got["n"] == login_policy.KIND and login_policy.EVERY_S == 900


def test_startup_enrolls_and_judges_every_installed_app(world, monkeypatch):
    sub = []
    monkeypatch.setattr(world.rt.runner, "submit", lambda *a, **k: sub.append((a, k)))
    listeners = []
    monkeypatch.setattr(world.rt.runner, "add_listener", listeners.append)
    login_policy.start_triggers(world.rt)
    assert sub == [((login_policy.KIND, {}), {"actor": "system"})] and len(listeners) == 1


def test_the_policy_check_is_quiet_without_a_database_or_for_a_final_row(world):
    up(world)
    world.status = "on"
    world.run()
    assert check_policy(world.rt).status == "ok"
    bare = CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None)
    assert login_policy.check_policy(bare).status == "ok"
    login_policy._set(world.rt, "policy", login_policy.UNCONFIRMED, "why")
    records.mark_removed(world.rt.db, "policy")
    assert check_policy(world.rt).status == "ok"  # not installed any more: nothing to say


def test_the_policy_check_names_every_unconfirmed_app(world):
    up(world)
    up(world, mode="sso", app="login")
    login_policy._set(world.rt, "policy", login_policy.UNCONFIRMED, "why")
    login_policy._set(world.rt, "login", login_policy.UNCONFIRMED, "why")
    r = check_policy(world.rt)
    assert (r.status, r.data["unconfirmed"]) == ("warn", ["login", "policy"])
    assert "login, policy" in r.summary and "StackHull sign-in stays on" in r.summary
    assert "turn the StackHull sign-in off by hand" in r.hint


# -- the LAN grandfather check -------------------------------------------------------------------------


def lan_check(rt):
    return login_policy.check_lan_without_login(
        CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, db=rt.db, registry=rt.registry))  # fmt: skip


def test_the_lan_check_warns_for_an_installed_app_without_its_own_login(bundled):
    install(bundled, "heimdall", exposure="lan", auth_mode="sso")
    r = lan_check(bundled)
    assert (r.status, r.data["apps"]) == ("warn", ["heimdall"])
    assert "Heimdall is on a LAN port, which skips StackHull sign-in" in r.summary
    assert "move it to your domain" in r.summary


def test_the_lan_check_is_quiet_for_an_app_with_its_own_login_or_no_web_port(bundled):
    install(bundled, "sonarr", exposure="lan", auth_mode="app")
    install(bundled, "traefik", exposure="lan", auth_mode="sso")  # no web port: the rule does not apply
    assert lan_check(bundled).status == "ok"


def test_the_lan_check_is_ok_without_a_database_or_a_registry(bundled):
    bare = CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None)
    assert login_policy.check_lan_without_login(bare).status == "ok"
    no_registry = CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, db=bundled.db)
    assert login_policy.check_lan_without_login(no_registry).status == "ok"


def test_a_removed_custom_app_is_not_judged(bundled):
    records.upsert_app(bundled.db, "gone", options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(bundled.db, "gone", 1)
    assert lan_check(bundled).status == "ok"  # RegistryError: nothing to warn about


# -- helpers -------------------------------------------------------------------------------------------


@pytest.fixture
def world(papi, monkeypatch):
    """A fixture runtime whose edge switch and login probe are recorded and settable."""
    login_guard.LAST.clear()
    w = SimpleNamespace(edge=[], probes=[], status="on", lines=[])
    w.text = lambda: "\n".join(w.lines)

    def fake_edge(ctx, app_id, *, exposure=None, auth=None):
        w.edge.append((app_id, auth))
        ctx.runtime.db.connection().execute("UPDATE apps SET auth_mode = ? WHERE id = ?", (auth, app_id))

    def fake_probe(ctx, app_id, *, record=True):
        w.probes.append(app_id)
        return w.status

    monkeypatch.setattr(edge, "set_app_edge", fake_edge)
    monkeypatch.setattr(login_guard, "login_state", fake_probe)
    w.rt = papi.rt
    w.rows = lambda: login_policy.rows(w.rt)
    w.run = lambda app=None: papi.rt.runner.run_inline(
        login_policy.KIND, {"app": app} if app else {}, actor="system", on_event=lambda e: _keep(w, e))
    yield w
    login_guard.LAST.clear()


def _keep(w, event):
    if event.type == "log":
        w.lines.append(str(event.data.get("line") or ""))


def up(w, mode="sso", *, app="policy"):
    """Install ``app`` at ``mode`` with its main container running."""
    install(w.rt, app, auth_mode=mode)
    w.rt.docker.add_container(f"cs-{app}", project=f"cs-{app}", service="main")


def activity(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = 'app.auth_mode'")]


def check_policy(rt):
    return login_policy.check_policy(
        CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None, db=rt.db))  # fmt: skip
