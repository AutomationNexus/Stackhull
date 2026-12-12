"""The ``/api/backups`` routes."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin
from test_updates_check import OLD, deploy

from stackhull.backups import run

ROUTES = [("GET", "/api/backups"), ("POST", "/api/backups/run")]
FIELDS = {"id", "status", "apps", "path", "size", "started_at", "finished_at", "pinned", "retention_class",
          "encrypted", "key_id"}  # fmt: skip


@pytest.fixture
def api(cli):
    api = make_api(cli, apps={"a": {}, "b": {}})
    # The default is now on; these cases were written for the off state and the
    # encryption-switch tests below change it themselves.
    api.rt.store.update("backups", {"encrypt": False}, actor="operator")
    deploy(api.rt, "a", {"main": ("example.test/a", "1", OLD)})
    return api


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def put_set(rt, set_id, **kw):
    row = {"ts": "2026-01-01T00:00:00Z", "scope": "a", "path": "/x/" + set_id, "size": 5, "status": "ok", **kw}
    run._upsert(rt, set_id, **row)


def test_list_has_exactly_the_fields_newest_first(api):
    put_set(api.rt, "20260101T000000Z-aaaa", pinned=1, retention_class="pinned")
    put_set(api.rt, "20260102T000000Z-bbbb", status="incomplete")
    rows = api.client().get("/api/backups").json()
    assert [r["id"] for r in rows] == ["20260102T000000Z-bbbb", "20260101T000000Z-aaaa"]
    assert all(set(r) == FIELDS for r in rows)
    assert rows[1]["pinned"] is True and rows[1]["retention_class"] == "pinned" and rows[1]["size"] == 5
    assert rows[0]["apps"] is None and rows[0]["finished_at"] is None


def test_run_returns_202_and_coalesces(api):
    c = api.client()
    first = c.post("/api/backups/run", json={})
    again = c.post("/api/backups/run", json={"apps": ["a"], "pinned": True})
    assert first.status_code == 202 and first.json()["job_id"] == again.json()["job_id"]
    assert first.headers["location"] == f"/api/jobs/{first.json()['job_id']}"
    assert [j.kind for j in api.rt.runner.list(status="queued")] == [run.KIND]


def test_run_passes_the_app_list_and_flags(api):
    r = api.client().post("/api/backups/run", json={"apps": ["a"], "pinned": True, "label": "pre-x"})
    raw = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],)).fetchone()[0]
    params = json.loads(raw)
    assert params["apps"] == ["a"] and params["pinned"] is True and params["label"] == "pre-x"


def test_run_404s_for_unknown_and_not_installed_apps_and_422s_extras(api):
    c = api.client()
    assert c.post("/api/backups/run", json={"apps": ["nope"]}).status_code == 404
    assert c.post("/api/backups/run", json={"apps": ["b"]}).status_code == 404  # known, never installed
    assert c.post("/api/backups/run", json={"other": 1}).status_code == 422
    assert api.rt.runner.list(status="queued") == []


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


def test_a_mutation_without_csrf_is_403_and_with_csrf_is_202(browser):
    r = browser.request("POST", "/api/backups/run", csrf=False, json={})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    assert browser.request("POST", "/api/backups/run", json={}).status_code == 202


# -- restore --------------------------------------------------------------------------

SET = "20260101T000000Z-aaaa"


def test_restore_preview_and_apply_404_for_an_unknown_set_or_app(api):
    c = api.client()
    for tail in ("preview", "apply"):
        assert c.post(f"/api/backups/{SET}/restore/{tail}", json={"app": "a"}).status_code == 404
        assert c.post(f"/api/backups/{SET}/restore/{tail}", json={}).status_code == 422
        assert c.post(f"/api/backups/{SET}/restore/{tail}", json={"app": "a", "x": 1}).status_code == 422
    assert api.rt.runner.list(status="queued") == []


def test_restore_apply_queues_a_job_and_preview_returns_names_only(api, monkeypatch):
    from stackhull.backups import restore

    pv = {"set_id": SET, "app": "a", "installed": True, "archive": "apps/a.tar.gz", "sha256_ok": True, "size": 1,
          "free": 2, "excluded": [], "images_now": {}, "images_backup": {}, "restarts": [],
          "rotated_secrets": ["a_password"], "warnings": [], "encrypted": False, "key_id": None}  # fmt: skip
    monkeypatch.setattr(restore, "preview_app", lambda rt, s, a, **kw: pv)
    monkeypatch.setattr(restore, "restore_app", lambda rt, s, a, actor="operator", **kw: 41)
    c = api.client()
    r = c.post(f"/api/backups/{SET}/restore/preview", json={"app": "a"})
    assert r.status_code == 200 and r.json() == pv
    r = c.post(f"/api/backups/{SET}/restore/apply", json={"app": "a"})
    assert r.status_code == 202 and r.json()["job_id"] == 41
    assert r.headers["location"] == "/api/jobs/41"


def test_an_encrypted_set_is_409_on_preview_and_apply(api, monkeypatch):
    from stackhull.backups import restore

    def refuse(rt, s, a, actor="operator", **kw):
        raise restore.EncryptedSet(restore.ENCRYPTED)

    monkeypatch.setattr(restore, "preview_app", refuse)
    monkeypatch.setattr(restore, "restore_app", refuse)
    c = api.client()
    for tail in ("preview", "apply"):
        r = c.post(f"/api/backups/{SET}/restore/{tail}", json={"app": "a"})
        assert (r.status_code, r.json()["code"]) == (409, "conflict")


@pytest.mark.usefixtures("cheap_hash")
def test_restore_apply_needs_a_recent_reauth_but_preview_does_not(api, monkeypatch):
    from _auth_helpers import freeze

    from stackhull.backups import restore

    monkeypatch.setattr(restore, "preview_app", lambda rt, s, a, **kw: {
        "set_id": s, "app": a, "installed": True, "archive": "x", "sha256_ok": True, "size": 1, "free": 1,
        "excluded": [], "images_now": {}, "images_backup": {}, "restarts": [], "rotated_secrets": [],
        "warnings": [], "encrypted": False, "key_id": None})  # fmt: skip
    monkeypatch.setattr(restore, "restore_app", lambda rt, s, a, actor="operator", **kw: 5)
    clock = freeze(monkeypatch)
    setup_admin(api)
    browser = Browser(api)
    assert browser.login().status_code == 200
    assert browser.post(f"/api/backups/{SET}/restore/apply", {"app": "a"}).status_code == 202
    clock.advance(seconds=400)
    r = browser.post(f"/api/backups/{SET}/restore/apply", {"app": "a"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert browser.post(f"/api/backups/{SET}/restore/preview", {"app": "a"}).status_code == 200


# -- the encryption switch ------------------------------------------------------------

import logging  # noqa: E402

from stackhull.backups import keys  # noqa: E402

URL = "/api/backups/encryption"


def key_path(api):
    return keys.key_file(api.rt.paths.root)


def activity_rows(api, action=None):
    rows = api.rt.db.connection().execute("SELECT * FROM activity").fetchall()
    return " ".join(str(tuple(r)) for r in rows if action is None or r["action"] == action)


@pytest.mark.usefixtures("cheap_hash")
def test_the_switch_needs_a_fresh_reauth(api, monkeypatch):
    from _auth_helpers import freeze

    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    r = b.request("PUT", URL, json={"encrypt": True})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert api.rt.store.get("backups").encrypt is False and not key_path(api).exists()


def test_switching_on_shows_the_recovery_key_once_and_off_keeps_the_key(api, caplog):
    c = api.client()
    with caplog.at_level(logging.DEBUG):
        r = c.put(URL, json={"encrypt": True})
        body = r.json()
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store" and body["encrypt"] is True
        key = key_path(api).read_bytes()
        assert keys.parse_recovery(body["recovery_key"]) == key and body["key_id"] == keys.key_id(key)
        assert api.rt.store.get("backups").encrypt is True
        again = c.put(URL, json={"encrypt": True}).json()
        assert again == {"encrypt": True, "key_id": body["key_id"], "recovery_key": None}
        off = c.put(URL, json={"encrypt": False}).json()
        assert off == {"encrypt": False, "key_id": body["key_id"], "recovery_key": None}
        assert key_path(api).read_bytes() == key and api.rt.store.get("backups").encrypt is False
        on = c.put(URL, json={"encrypt": True}).json()
        assert on["key_id"] == body["key_id"] and keys.parse_recovery(on["recovery_key"]) == key
    seen = [body["recovery_key"], body["recovery_key"].replace("-", ""), key.hex()]
    assert body["key_id"] in activity_rows(api, "backups.encryption")
    assert not any(s in activity_rows(api) or s in caplog.text for s in seen)
    api.rt.db.connection().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = b"".join(p.read_bytes() for p in api.rt.paths.root.glob("cs.db*"))
    assert raw and not any(s.encode() in raw for s in seen) and key not in raw


def test_the_switch_leaves_the_setting_alone_when_the_key_cannot_be_made(api, monkeypatch):
    def boom(state):
        raise OSError("disk full")

    monkeypatch.setattr(keys, "ensure", boom)
    r = api.client().put(URL, json={"encrypt": True})
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert api.rt.store.get("backups").encrypt is False
