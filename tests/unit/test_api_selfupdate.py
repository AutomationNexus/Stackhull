"""``/api/system/self-update`` (acceptance 13: admin or local token; a wheel only from the host)."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull import __version__
from stackhull.api.routers import self_update as route
from stackhull.core.jobs import JobConflict
from stackhull.updates import selfupdate as su

PATH = "/api/system/self-update"
NEWER = "99.0.0"


@pytest.fixture
def api(cli, monkeypatch, cheap_hash):
    a = make_api(cli)
    a.submitted = []

    def submit(kind, params, *, app_id=None, actor):
        a.submitted.append((kind, dict(params), actor))
        return 7

    monkeypatch.setattr(a.rt.runner, "submit", submit)
    monkeypatch.setattr(su, "latest_version", lambda timeout=5.0: NEWER)
    monkeypatch.setitem(route._LATEST, "at", 0.0)
    monkeypatch.setitem(route._LATEST, "version", None)
    return a


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def test_status_reports_versions_and_that_an_update_is_available(api):
    body = api.client().get(PATH, params={"refresh": "true"}).json()
    assert {k: body[k] for k in ("current", "latest", "update_available", "in_progress", "last", "target", "bump")} == {
        "current": __version__, "latest": NEWER, "update_available": True, "in_progress": False, "last": None,
        "target": NEWER, "bump": "major"}  # fmt: skip
    assert body["auto_update"] == {"enabled": False, "blocked": None, "reason": None}
    assert body["preview"]["state"] == "not_checked" and "after the update" in body["preview"]["reason"]
    assert body["whats_new"] is None and body["rollback"]["available"] is False


def test_an_unreachable_pypi_leaves_latest_empty(api, monkeypatch):
    def down(timeout=5.0):
        raise OSError("offline")

    monkeypatch.setattr(su, "latest_version", down)
    body = api.client().get(PATH, params={"refresh": "true"}).json()
    assert body["latest"] is None and body["update_available"] is False


def test_status_carries_the_last_result(api):
    su._save(api.rt.paths, "20261023T100000Z", **{"from": "1.0.0", "to": "1.1.0", "state": "rolled_back", "reason": "timeout"})
    last = api.client().get(PATH).json()["last"]
    assert last == {"ts": "20261023T100000Z", "state": "rolled_back", "version_from": "1.0.0", "version_to": "1.1.0",
                    "reason": "timeout", "kind": "update", "auto": False}  # fmt: skip


def test_without_credentials_both_routes_are_401(api):
    anon = api.client(token=False)
    assert anon.get(PATH).status_code == 401
    assert anon.post(PATH, json={}).status_code == 401


def test_route_queues_the_job_for_the_local_token_which_may_name_a_wheel(api):
    r = api.client().post(PATH, json={"version": NEWER, "wheel": "/srv/cs.whl", "find_links": "/srv/wheels"})
    assert r.status_code == 202 and r.json()["job_id"] == 7 and r.headers["location"] == "/api/jobs/7"
    kind, params, actor = api.submitted[0]
    assert (kind, actor) == (su.KIND, "operator")
    assert params == {"ts": r.json()["ts"], "version": NEWER, "wheel": "/srv/cs.whl", "find_links": "/srv/wheels"}


def test_route_lets_a_session_update_but_refuses_a_wheel_from_it(api, browser):
    ok = browser.post(PATH, {"version": NEWER})
    assert ok.status_code == 202 and api.submitted[0][2] == "admin"
    for body in ({"wheel": "/srv/cs.whl"}, {"find_links": "/srv/wheels"}, {"version": NEWER, "wheel": "/x"}):
        r = browser.post(PATH, body)
        assert r.status_code == 403 and r.json()["code"] == "forbidden"
    assert len(api.submitted) == 1


def test_a_session_mutation_needs_the_csrf_token(api, browser):
    assert browser.request("POST", PATH, json={}, csrf=False).status_code == 403
    assert not api.submitted


def test_bad_bodies_are_422(api):
    c = api.client()
    assert c.post(PATH, json={"version": "latest; rm -rf /"}).status_code == 422
    assert c.post(PATH, json={"find_links": "/srv/wheels"}).status_code == 422  # no wheel to resolve against
    assert c.post(PATH, json={"surprise": 1}).status_code == 422
    assert not api.submitted


def test_a_running_migration_and_a_run_in_progress_are_409(api, monkeypatch):
    monkeypatch.setattr(su, "migration_running", lambda root=None: True)
    r = api.client().post(PATH, json={})
    assert r.status_code == 409 and "migration" in r.json()["message"]
    monkeypatch.setattr(su, "migration_running", lambda root=None: False)
    su._save(api.rt.paths, "20261023T100000Z", state="running")
    assert api.client().post(PATH, json={}).status_code == 409
    assert not api.submitted


def test_a_second_queued_job_is_409(api, monkeypatch):
    def busy(*a, **k):
        raise JobConflict("self_update")

    monkeypatch.setattr(api.rt.runner, "submit", busy)
    assert api.client().post(PATH, json={}).status_code == 409


def test_an_unreadable_result_file_does_not_fail_get(api):
    su._save(api.rt.paths, "20261023T100000Z", state="ok", **{"from": "1.0.0", "to": "1.1.0"})
    (api.rt.paths.selfupdate / "20261023T110000Z.json").write_text("{not json", encoding="utf-8")
    r = api.client().get(PATH)
    assert r.status_code == 200 and r.json()["in_progress"] is False and r.json()["last"]["ts"] == "20261023T100000Z"
    assert api.client().post(PATH, json={}).status_code == 202


def test_a_session_update_needs_a_recent_reauth_and_the_local_token_counts_as_one(api, monkeypatch):
    """Forcing an upgrade is sensitive; the host CLI's local token stays accepted."""
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    r = b.post(PATH, {"version": NEWER})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.submitted == []
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post(PATH, {"version": NEWER}).status_code == 202
    assert api.client().post(PATH, json={"version": NEWER}).status_code == 202


def test_turning_automatic_self_updates_on_or_moving_the_window_needs_a_recent_reauth(api, monkeypatch):
    """F-234a 1: the manager would install its own code unattended; turning it off needs no re-auth."""
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    for patch in ({"self_update_auto": True}, {"window": "01:00-02:00"}):
        r = b.request("PUT", "/api/settings/updates", json=patch)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), patch
    assert api.rt.store.get("updates").self_update_auto is False and api.rt.store.get("updates").window is None
    assert b.request("PUT", "/api/settings/updates", json={"self_update_auto": False, "window": None}).status_code == 200
    assert b.request("PUT", "/api/settings/updates", json={"schedule": "12h"}).status_code == 200
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    r = b.request("PUT", "/api/settings/updates", json={"self_update_auto": True, "window": "01:00-02:00"})
    assert r.status_code == 200
    clock.advance(seconds=400)
    assert b.request("PUT", "/api/settings/updates", json={"self_update_auto": True}).status_code == 200  # no change
    assert b.request("PUT", "/api/settings/updates", json={"self_update_auto": False}).status_code == 200
    assert api.rt.store.get("updates").self_update_auto is False
    assert api.client().put("/api/settings/updates", json={"self_update_auto": True}).status_code == 200  # local token


# --- a request that can only fail is refused up front, so no failed job is recorded --------------------


def test_already_up_to_date_is_409_after_asking_pypi_again_and_queues_nothing(api, monkeypatch):
    asked = []

    def same(timeout=5.0):
        asked.append(1)
        return __version__

    monkeypatch.setattr(su, "latest_version", same)
    r = api.client().post(PATH, json={})
    assert r.status_code == 409 and "already up to date" in r.json()["message"]
    assert api.submitted == [] and len(asked) == 2  # the cached answer is re-asked before refusing


def test_a_stale_cache_does_not_refuse_a_new_release(api, monkeypatch):
    monkeypatch.setitem(route._LATEST, "version", __version__)
    monkeypatch.setitem(route._LATEST, "at", float("inf"))  # the cache says "up to date"; PyPI has a newer one
    assert api.client().post(PATH, json={}).status_code == 202
    assert len(api.submitted) == 1


def test_a_version_not_above_the_running_one_is_409(api):
    r = api.client().post(PATH, json={"version": __version__})
    assert r.status_code == 409 and "not higher" in r.json()["message"]
    assert api.submitted == []


def test_an_unreachable_pypi_still_queues_the_job(api, monkeypatch):
    def down(timeout=5.0):
        raise OSError("down")

    monkeypatch.setattr(su, "latest_version", down)
    assert api.client().post(PATH, json={}).status_code == 202


# --- the pinned target, the manual rollback, what's new -----------------------------------------

from stackhull.updates import release_notes, selfrollback  # noqa: E402

ROLLBACK = PATH + "/rollback"
SEEN = PATH + "/whats-new/seen"


def test_an_update_without_a_version_installs_exactly_the_target_shown(api):
    r = api.client().post(PATH, json={})
    assert r.status_code == 202 and api.submitted[0][1] == {"ts": r.json()["ts"], "version": NEWER}


def ready(**kw):
    return selfrollback.Preview(available=True, to_version="1.0.0", from_version=__version__, db_restore=True,
                                changed_since={"jobs": 1, "activity": 2}, update_ts="20261023T100000Z",
                                warning="the pre-update copy is restored", **kw)  # fmt: skip


def test_a_rollback_needs_confirm_and_a_refused_one_is_409_with_the_reason(api, monkeypatch):
    monkeypatch.setattr(selfrollback, "preview", lambda rt, opt, **kw: selfrollback.Preview(
        refused_reason="an app switch ran since the update; a rollback cannot undo that"))  # fmt: skip
    c = api.client()
    assert c.post(ROLLBACK, json={}).status_code == 422
    assert c.post(ROLLBACK, json={"confirm": True, "surprise": 1}).status_code == 422
    r = c.post(ROLLBACK, json={"confirm": True})
    assert r.status_code == 409 and "an app switch ran" in r.json()["message"] and api.submitted == []


def test_a_confirmed_rollback_queues_the_self_update_kind_with_the_rollback_action(api, monkeypatch):
    monkeypatch.setattr(selfrollback, "preview", lambda rt, opt, **kw: ready())
    r = api.client().post(ROLLBACK, json={"confirm": True})
    assert r.status_code == 202 and r.json()["to_version"] == "1.0.0" and "restored" in r.json()["warning"]
    kind, params, actor = api.submitted[0]
    assert (kind, actor, params) == (su.KIND, "operator", {"ts": r.json()["ts"], "action": "rollback", "confirm": True})


def test_a_rollback_while_a_self_update_job_holds_the_kind_is_409(api, monkeypatch):
    monkeypatch.setattr(selfrollback, "preview", lambda rt, opt, **kw: ready())

    def busy(*a, **k):
        raise JobConflict("self_update")

    monkeypatch.setattr(api.rt.runner, "submit", busy)
    assert api.client().post(ROLLBACK, json={"confirm": True}).status_code == 409


def test_a_session_rollback_needs_a_recent_reauth_and_credentials(api, monkeypatch):
    monkeypatch.setattr(selfrollback, "preview", lambda rt, opt, **kw: ready())
    assert api.client(token=False).post(ROLLBACK, json={"confirm": True}).status_code == 401
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    r = b.post(ROLLBACK, {"confirm": True})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.submitted == []
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post(ROLLBACK, {"confirm": True}).status_code == 202


def test_the_status_carries_the_rollback_preview(api, monkeypatch):
    monkeypatch.setattr(selfrollback, "preview", lambda rt, opt, **kw: ready())
    rb = api.client().get(PATH).json()["rollback"]
    assert rb["available"] is True and rb["db_restore"] is True and rb["changed_since"] == {"jobs": 1, "activity": 2}

    def boom(rt, opt, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(selfrollback, "preview", boom)
    rb = api.client().get(PATH).json()["rollback"]
    assert rb["available"] is False and "could not check" in rb["refused_reason"]


def test_whats_new_after_an_update_is_shown_until_marked_seen(api, monkeypatch):
    notes = release_notes.parse(f"## {__version__}\n- new here\n## 0.0.1\n- ancient\n")
    monkeypatch.setattr(release_notes, "packaged", lambda: notes)
    su._save(api.rt.paths, "20261023T100000Z", **{"from": "0.0.1", "to": __version__, "state": "ok"})
    new = api.client().get(PATH).json()["whats_new"]
    assert new == {"from_version": "0.0.1", "to_version": __version__, "seen": False, "risk": None,
                   "notes": [{"version": __version__, "text": "- new here", "risk": None}]}  # fmt: skip
    assert api.client().post(SEEN).json() == {"version": __version__, "seen": True}
    assert api.client().get(PATH).json()["whats_new"]["seen"] is True
    su._save(api.rt.paths, "20261023T100000Z", reverted="20261024T100000Z")
    assert api.client().get(PATH).json()["whats_new"] is None


def test_whats_new_is_none_when_the_packaged_notes_hold_nothing_for_the_span(api, monkeypatch):
    notes = release_notes.parse("## 0.0.1\n- ancient\n")  # nothing for the running version (a local build)
    monkeypatch.setattr(release_notes, "packaged", lambda: notes)
    su._save(api.rt.paths, "20261023T100000Z", **{"from": "0.0.1", "to": __version__, "state": "ok"})
    assert api.client().get(PATH).json()["whats_new"] is None


def test_a_preview_is_read_only_when_asked(api, monkeypatch):
    asked = []
    monkeypatch.setattr(release_notes, "preview", lambda v, r, **kw: asked.append(v) or ([release_notes.Note(v, "- x")], None))
    monkeypatch.setattr(release_notes, "cached_preview", lambda v, r: None)
    assert api.client().get(PATH, params={"refresh": "true"}).json()["preview"]["state"] == "not_checked" and asked == []
    pre = api.client().get(PATH, params={"preview": "true"}).json()["preview"]
    assert pre == {"state": "ready", "reason": None, "risk": None,
                   "notes": [{"version": NEWER, "text": "- x", "risk": None}]} and asked == [NEWER]  # fmt: skip
    monkeypatch.setattr(release_notes, "preview", lambda v, r, **kw: (None, "no wheel to read the notes from"))
    pre = api.client().get(PATH, params={"preview": "true"}).json()["preview"]
    assert pre["state"] == "unavailable" and "appear after the update" in pre["reason"]
